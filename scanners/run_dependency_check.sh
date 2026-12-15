#!/bin/sh
# OWASP Dependency-Check · SCA solo para Java y .NET (donde aporta sobre Trivy:
# resuelve paquetes NuGet/Maven por huella y evidencia). Para npm, Go y Python basta
# Trivy: ambos coincidían solo en 37 de 404 CVE y el resto era duplicado de lecturas.
. "$(dirname "$0")/lib.sh"
sm_begin Dependency_Check "el repositorio no tiene proyectos Java ni .NET" || exit 0

if [ -z "${NVD_API_KEY:-}" ]; then
    # Sin llave, la descarga de la base NVD tarda horas y termina fallando: se corta aquí.
    SM_FAIL_REASON="falta NVD_API_KEY: Dependency-Check no puede actualizar la base NVD sin llave"
    sm_end
    exit 0
fi
docker volume create owasp_db_data >/dev/null 2>&1
# Si hay repositorio de semilla (Actions lo exporta), un volumen vacío se rellena con la base
# NVD diaria y la actualización posterior es incremental. Jenkins conserva su volumen: no cambia.
[ -n "${SM_NVD_SEED_REPO:-}" ] && sh "$(dirname "$0")/nvd_seed.sh" owasp_db_data "$SM_NVD_SEED_REPO" "$DC_VERSION"

# ── Resolución de dependencias Maven ────────────────────────────────────────
# Dependency-Check identifica librerías por sus archivos compilados; un pom.xml sin resolver casi no
# le dice nada. Si hay pom.xml, un contenedor Maven desechable copia los jars de runtime a una
# carpeta temporal (el repo no se modifica) y esa carpeta se escanea junto al código.
# Tope de tiempo: SM_MVN_TIMEOUT segundos (600 por defecto); al vencer se escanean los jars ya copiados.
# SM_DC_RESOLVE=0 lo desactiva. Si Maven falla, se escanea lo que haya y se deja constancia en el log.
DEPS_DIR="$WORK_DIR/deps_mvn"
rm -rf "$DEPS_DIR"; mkdir -p "$DEPS_DIR"
SCAN_DEPS=""
if [ "${SM_DC_RESOLVE:-1}" = "1" ]; then
    TOP_POMS=$(cd "$SRC_DIR" && find . -name pom.xml -not -path '*/node_modules/*' -not -path '*/target/*' \
        -not -path '*/.git/*' -not -path './devsecops/*' | sed 's#^\./##' | awk -F/ '{print NF" "$0}' | sort -n | cut -d' ' -f2- \
        | awk '{d=$0; sub(/[^\/]*$/,"",d); for(k in K){ if (K[k]=="" || index(d,K[k])==1) next_=1 } if(!next_){K[++n]=d; print} next_=0}' | head -5)
    if [ -n "$TOP_POMS" ]; then
        JV=$(cd "$SRC_DIR" && for p in $TOP_POMS; do grep -hoE '<(java\.version|maven\.compiler\.(release|source)|release)>[0-9.]+<' "$p"; done \
            | head -1 | sed -E 's/.*>([0-9.]+)<.*/\1/; s/^1\.//')
        case "${JV:-21}" in
            [0-9]|10|11) JDK=11 ;;
            12|13|14|15|16|17) JDK=17 ;;
            *) JDK=21 ;;
        esac
        MVN_IMG="${MAVEN_IMAGE_BASE:-maven:3.9-eclipse-temurin}-$JDK"
        sm_log "resolviendo dependencias Maven con $MVN_IMG (pom: $(echo $TOP_POMS | tr '\n' ' '))"
        for POM in $TOP_POMS; do
            SCAN_MEM=3g docker_scan "$MVN_IMG" "$DEPS_DIR" /deps timeout "${SM_MVN_TIMEOUT:-600}" mvn -B -ntp -fae -T 4 -f "/scan/$POM" \
                dependency:copy-dependencies -DoutputDirectory=/deps -DincludeScope=runtime \
                -DskipTests -Dmaven.test.skip=true 2>&1 | grep -E "ERROR|BUILD|Reactor Summary" | tail -6
        done
        NJ=$(find "$DEPS_DIR" -name '*.jar' | wc -l)
        sm_log "dependencias resueltas: $NJ jar(s)"
        [ "$NJ" -gt 0 ] && SCAN_DEPS="--scan /deps"
    fi
fi
ARGS="--scan /scan $SCAN_DEPS --exclude **/devsecops/** --exclude **/.github/** --exclude **/node_modules/** \
 --exclude **/vendor/** --exclude **/dist/** --exclude **/build/** --exclude **/target/**"
NVD=""
[ -n "${NVD_API_KEY:-}" ] && NVD="--nvdApiKey ${NVD_API_KEY} --nvdApiDelay 6000 --nvdMaxRetryCount 10"
# Dependency-Check es una JVM: tope de 4 GB y heap explícito de 3 GB.
export DS_FLAGS="-e JAVA_OPTS=-Xmx3g -v owasp_db_data:/usr/share/dependency-check/data"
SCAN_MEM=4g
[ -n "$SCAN_DEPS" ] && export DS_EXTRA_CP="$DEPS_DIR:/deps"
set -f
# shellcheck disable=SC2086
docker_scan "owasp/dependency-check:${DC_VERSION}" "$W" /out $ARGS \
    --format JSON --format SARIF --out /out --project "$REPO_NAME" $NVD \
    --disableAssembly --disableOssIndex --disableCentral --failOnCVSS 11 2>&1 | tail -12
set +f
unset DS_FLAGS SCAN_MEM DS_EXTRA_CP
rm -rf "$DEPS_DIR"
sm_publish json "$W/dependency-check-report.json"
sm_publish sarif "$W/dependency-check-report.sarif"
SM_FAIL_REASON="Dependency-Check no produjo reporte (revise la NVD API key y el acceso a la base NVD)"
sm_end
exit 0

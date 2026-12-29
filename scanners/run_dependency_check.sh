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

. "$(dirname "$0")/resolve_deps.sh"
sm_resolve_deps
ARGS="--scan /scan $SCAN_DEPS --exclude **/devsecops/** --exclude **/.github/** --exclude **/node_modules/** \
 --exclude **/vendor/** --exclude **/dist/** --exclude **/build/** --exclude **/target/**"
# --nvdValidForHours 0: actualiza la base NVD en CADA corrida (por defecto DC espera 4 h desde la
# última revisión). Así Jenkins y Actions miran la NVD al mismo minuto y dan los mismos CVE.
NVD=""
[ -n "${NVD_API_KEY:-}" ] && NVD="--nvdApiKey ${NVD_API_KEY} --nvdApiDelay 6000 --nvdMaxRetryCount 10 --nvdValidForHours 0"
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

# shellcheck shell=sh
# ═══════════════════════════════════════════════════════════════════════════
# scanners/lib.sh — Funciones comunes de los scanners (POSIX sh: corre igual con
# dash en Jenkins y con bash en GitHub Actions).
#
# CONTRATO DE ENTRADA (variables de entorno que exporta el pipeline):
#   SRC_DIR     checkout del repositorio a escanear
#   OUT_BASE    {REPO}_Cybersecurity_Reports_{CODE} (ruta absoluta; se crea)
#   REPO_NAME   nombre del repositorio
#   DOC_CODE    código de la ejecución (CYBER-{SIGLAS}-{BUILD})
#   WORK_DIR    (opcional) carpeta temporal; por defecto junto a OUT_BASE
#   SM_ENGINES  (opcional) "auto" (por defecto) o lista "semgrep,gitleaks,..."
#
# SALIDA: un JSON por motor en {REPO}_Json_{CODE}/ y, si el motor lo emite, un
# SARIF en {REPO}_Sarif_{CODE}/. El estado de cada motor (ok / skipped / failed)
# queda en OUT_BASE/.run/<Motor>.tsv, que leen el gate, los PDF y el Excel.
# Un scanner NUNCA hace fallar el pipeline (modo auditoría): termina con 0.
# ═══════════════════════════════════════════════════════════════════════════

SM_ROOT="$(cd "$(dirname "$0")/.." && { pwd -W 2>/dev/null || pwd; })"
# shellcheck disable=SC1091
[ -f "$SM_ROOT/versions.env" ] && . "$SM_ROOT/versions.env"

: "${SRC_DIR:?falta SRC_DIR}" "${OUT_BASE:?falta OUT_BASE}"
: "${REPO_NAME:?falta REPO_NAME}" "${DOC_CODE:?falta DOC_CODE}"
WORK_DIR="${WORK_DIR:-$(dirname "$OUT_BASE")/.sm_work}"
TOOLS_DIR="$WORK_DIR/tools"
JSON_DIR="$OUT_BASE/${REPO_NAME}_Json_${DOC_CODE}"
SARIF_DIR="$OUT_BASE/${REPO_NAME}_Sarif_${DOC_CODE}"
TAB="$(printf '\t')"
mkdir -p "$JSON_DIR" "$SARIF_DIR" "$OUT_BASE/.run" "$TOOLS_DIR/empty_out" "$WORK_DIR/out"
# /out se crea en el contenedor con el dueño y modo de esta carpeta (docker cp). Las imágenes que no corren
# como root (Dependency-Check, uid 1000) necesitan poder escribir ahí aunque el runner use otro uid.
chmod 777 "$TOOLS_DIR/empty_out" 2>/dev/null

# Rutas que no son código de la aplicación. UNA sola lista para todos los motores.
#   devsecops/   en estos repos contiene código de GitHub Actions (no se analiza)
SM_EXCL_DIRS="devsecops .github .git node_modules vendor .venv venv site-packages __pycache__ dist build target .next obj coverage"

sm_log() { printf '[%s] %s\n' "${SM_TOOL:-scanner}" "$*"; }

# ── jq ─────────────────────────────────────────────────────────────────────
sm_ensure_jq() {
    if command -v jq >/dev/null 2>&1; then JQ="$(command -v jq)"; return 0; fi
    if [ ! -x "$TOOLS_DIR/jq" ]; then
        curl -sSL -o "$TOOLS_DIR/jq" \
            "https://github.com/jqlang/jq/releases/download/${JQ_VERSION}/jq-linux-amd64" \
            && chmod +x "$TOOLS_DIR/jq"
    fi
    JQ="$TOOLS_DIR/jq"
}
sm_ensure_jq

# ── Estado de cada motor ───────────────────────────────────────────────────
# sm_status <Clave> <ok|skipped|failed> [motivo]
# Un archivo por motor (.run/<Clave>.tsv): así los pipelines que corren cada motor en un
# job distinto pueden juntar sus carpetas sin que un manifiesto pise a otro.
sm_status() {
    mkdir -p "$OUT_BASE/.run"
    printf '%s\t%s\t%s\n' "$1" "$2" "${3:-}" > "$OUT_BASE/.run/$1.tsv"
}

# ── Detección de tecnologías (excluye dependencias de terceros) ────────────
# sm_has <patrón de nombre de archivo>
sm_has() {
    ( cd "$SRC_DIR" && find . -maxdepth 6 -type f -name "$1" \
        -not -path './.git/*' -not -path './devsecops/*' -not -path './.github/*' \
        -not -path '*/node_modules/*' -not -path '*/vendor/*' \
        -print -quit 2>/dev/null | grep -q . )
}
sm_dockerfiles() {
    ( cd "$SRC_DIR" && find . -type f \
        -not -path './.git/*' -not -path './devsecops/*' -not -path './.github/*' \
        -not -path '*/node_modules/*' -not -path '*/vendor/*' 2>/dev/null \
      | grep -iE '(^|/)(dockerfile|containerfile)([.-][^/]*)?$|[.]dockerfile$' \
      | grep -ivE '[.](md|txt|json|ya?ml|log|bak|orig|tpl|example|sample)$' | sort )
}
sm_has_k8s() {
    ( cd "$SRC_DIR" && find . -type f \( -name '*.yaml' -o -name '*.yml' \) \
        -not -path './.git/*' -not -path './devsecops/*' -not -path './.github/*' \
        -not -path '*/node_modules/*' -not -path '*/vendor/*' 2>/dev/null \
      | head -400 | xargs grep -lE '^kind:[[:space:]]*(Deployment|StatefulSet|DaemonSet|Pod|Service|Ingress|CronJob|Job|NetworkPolicy)' 2>/dev/null \
      | grep -q . ) || sm_has 'Chart.yaml'
}
sm_has_compose() { sm_has 'docker-compose*.y*ml' || sm_has 'compose.y*ml'; }

# Devuelve 0 si el motor <Clave> debe correr. En modo auto aplica la detección; con
# una lista explícita (SM_ENGINES=semgrep,gitleaks) corre lo pedido sin detectar.
sm_engine_selected() {
    key="$1"
    # Lista normalizada: acepta comas y/o un motor por línea, ignora espacios y comentarios (#).
    # Vacío/auto = todos; todo comentado = ninguno.
    _raw="${SM_ENGINES:-auto}"
    _list=$(printf '%s\n' "$_raw" | sed 's/#.*//' | tr 'A-Z' 'a-z' | tr -s ' \t\r\n,' ',' | sed 's/^,//;s/,$//')
    if [ -z "$(printf '%s' "$_raw" | tr -d ' \t\r\n')" ]; then _list=auto
    elif [ -z "$_list" ]; then _list=none; fi
    if [ "$_list" != auto ]; then
        _k=$(echo "$key" | tr 'A-Z' 'a-z' | tr '_' '-')
        case ",$_list," in *",$_k,"*) ;; *) return 1 ;; esac
    fi
    # Estar en la lista no basta: el motor solo corre si aplica al repo (igual que en Actions).
    case "$key" in
        Semgrep|Gitleaks|Trivy|SonarQube) return 0 ;;
        Dependency_Check) sm_has pom.xml || sm_has 'build.gradle*' || sm_has '*.csproj' \
                          || sm_has '*.sln' || sm_has packages.config ;;
        Govulncheck) sm_has go.mod ;;
        KICS) [ -n "$(sm_dockerfiles)" ] || sm_has_compose || sm_has_k8s || sm_has '*.tf' ;;
        Hadolint) [ -n "$(sm_dockerfiles)" ] ;;
        Checkov|Tflint) sm_has '*.tf' ;;
        *) return 0 ;;
    esac
}

# sm_begin <Clave> <motivo-si-no-aplica>: prepara el motor. Si no aplica, registra
# "skipped" y devuelve 1 (el scanner debe terminar con `exit 0`).
sm_begin() {
    SM_KEY="$1"; SM_TOOL="$1"
    if ! sm_engine_selected "$SM_KEY"; then
        sm_status "$SM_KEY" skipped "${2:-el repositorio no contiene lo que este motor analiza}"
        sm_log "no aplica: ${2:-sin archivos relevantes}"
        return 1
    fi
    W="$WORK_DIR/out/$SM_KEY"
    rm -rf "$W"; mkdir -p "$W"
    return 0
}

# sm_publish <ext> <archivo-origen>: copia a la carpeta final con el nombre institucional.
sm_publish() {
    ext="$1"; src="$2"
    [ -s "$src" ] || return 1
    case "$ext" in
        json)  cp -f "$src" "$JSON_DIR/${REPO_NAME}_${SM_KEY}_Report_${DOC_CODE}.json" ;;
        sarif) cp -f "$src" "$SARIF_DIR/${REPO_NAME}_${SM_KEY}_Report_${DOC_CODE}.sarif" ;;
    esac
}

# sm_end: cierra el motor. ok si hay JSON publicado; failed (con motivo) si no.
sm_end() {
    out="$JSON_DIR/${REPO_NAME}_${SM_KEY}_Report_${DOC_CODE}.json"
    if [ -s "$out" ]; then
        sm_status "$SM_KEY" ok
        sm_log "OK ($(wc -c < "$out") bytes)"
    else
        sm_status "$SM_KEY" failed "${SM_FAIL_REASON:-el motor no produjo reporte}"
        sm_log "ERROR: ${SM_FAIL_REASON:-el motor no produjo reporte}"
    fi
    return 0
}

# ── Ejecución de un contenedor sin bind mounts ─────────────────────────────
# Jenkins corre dentro de un contenedor y habla con el Docker del host: un
# `-v $WORKSPACE:/scan` montaría una ruta del HOST que no existe. Con `docker cp`
# (código hacia dentro, resultados hacia fuera) funciona igual en Jenkins, en un
# runner de GitHub Actions y en un PC. Este es el mismo mecanismo en todos lados.
#
#   docker_scan <imagen> <dir_salida_host> <ruta_salida_contenedor> [args...]
# Variable opcional DS_FLAGS: flags extra de `docker create` (volúmenes, env, --entrypoint).
docker_scan() {
    IMAGE="$1"; HOST_OUT="$2"; CONT_OUT="$3"; shift 3
    mkdir -p "$HOST_OUT"
    if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
        sm_log "descargando $IMAGE ..."
        docker pull "$IMAGE" 2>&1 | tail -2
        docker image inspect "$IMAGE" >/dev/null 2>&1 || { sm_log "ERROR: no se pudo descargar $IMAGE"; return 1; }
    fi
    case "$IMAGE" in
        semgrep/*) SCAN_MEM=5g ;;
        *gitleaks*) SCAN_MEM="${SM_GITLEAKS_MEM:-6g}" ;;  # historiales con logs enormes superan 3 GB
        *) SCAN_MEM="${SCAN_MEM:-3g}" ;;
    esac
    # shellcheck disable=SC2086
    CID=$(docker create --memory "$SCAN_MEM" --memory-swap "$SCAN_MEM" ${DS_FLAGS:-} "$IMAGE" "$@" 2>&1)
    case "$CID" in
        *[!0-9a-f]*|"") sm_log "ERROR al crear el contenedor de $IMAGE: $(echo "$CID" | tail -3)"; return 1 ;;
    esac
    # Sin barra final: docker CREA /scan (con "src/." el destino debería existir).
    if ! docker cp "$SRC_DIR" "$CID:/scan" >/dev/null 2>&1; then
        sm_log "ERROR: no se pudo copiar el código al contenedor"
        docker rm -v "$CID" >/dev/null 2>&1; return 1
    fi
    docker cp "$TOOLS_DIR/empty_out" "$CID:$CONT_OUT" >/dev/null 2>&1
    # DS_EXTRA_CP="<dir-host>:<ruta-contenedor>": copia una carpeta adicional (p. ej. dependencias resueltas).
    if [ -n "${DS_EXTRA_CP:-}" ]; then
        docker cp "${DS_EXTRA_CP%%:*}" "$CID:${DS_EXTRA_CP#*:}" >/dev/null 2>&1 \
            || sm_log "ADVERTENCIA: no se pudo copiar ${DS_EXTRA_CP%%:*} al contenedor"
    fi
    docker start -a "$CID" 2>&1
    RC=$?
    if [ "$(docker inspect -f '{{.State.OOMKilled}}' "$CID" 2>/dev/null)" = "true" ]; then
        sm_log "ERROR: el contenedor de $IMAGE se quedó sin memoria (tope ${SCAN_MEM}); suba SCAN_MEM o reduzca el alcance"
    fi
    CP_ERR=$(docker cp "$CID:$CONT_OUT/." "$HOST_OUT/" 2>&1)
    [ -z "$CP_ERR" ] || sm_log "ADVERTENCIA al extraer resultados: $(echo "$CP_ERR" | tail -2)"
    docker rm -v "$CID" >/dev/null 2>&1
    return $RC
}

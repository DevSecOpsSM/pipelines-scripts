#!/bin/sh
# SonarQube · análisis + descarga de resultados (solo vulnerabilidades y hotspots
# cuentan para el veredicto; bugs y code smells van aparte, ver sonarqube_to_pdf_report.py).
#
# Variables propias de este motor:
#   SONAR_HOST_URL        URL del servidor (ej. http://sonarqube:9000)
#   SONAR_TOKEN           token de análisis (nunca en la línea de comandos)
#   SONAR_PROJECT_KEY     clave del proyecto (por defecto REPO_NAME)
#   BRANCH_NAME BUILD_NUMBER COMMIT_SHA REPO_URL
#   SONAR_WAIT_SECONDS    espera máxima al Compute Engine (600)
#   SONAR_DOCKER_NETWORK  red del contenedor .NET (shared-net en Jenkins; vacío = por defecto)
#   SONAR_SCANNER_BIN     (opcional) carpeta bin de un SonarScanner fijo
. "$(dirname "$0")/lib.sh"
sm_begin SonarQube || exit 0
SONAR_WAIT_SECONDS="${SONAR_WAIT_SECONDS:-600}"
SONAR_PROJECT_KEY="${SONAR_PROJECT_KEY:-$REPO_NAME}"
FLAG_OK="$W/.sonar_scan_ok"; FLAG_WHY="$W/.sonar_skip_reason"; FLAG_ST="$W/.sonar_server_status"
SONAR_EXCL="devsecops/**,Jenkinsfile,**/.github/**,**/node_modules/**,**/vendor/**,**/.venv/**,**/venv/**,**/site-packages/**,**/__pycache__/**,**/.next/**,**/obj/**,**/dist/**,**/target/**,**/build/**,**/*.min.js,**/*.min.css,**/coverage/**,**/*.exe,**/__debug_bin*"

if [ -z "${SONAR_HOST_URL:-}" ] || [ -z "${SONAR_TOKEN:-}" ]; then
    echo "SonarQube: faltan SONAR_HOST_URL o SONAR_TOKEN." > "$FLAG_WHY"
fi

# ── Clave real del proyecto, sin distinguir mayúsculas ─────────────────────
# SonarQube no admite dos claves que solo difieran en ellas ("A similar key already
# exists"). Si otro pipeline ya creó "LP-back-api", aquí se usa esa. El token viaja
# por stdin (curl -K -), no como argumento visible en la lista de procesos.
if [ ! -s "$FLAG_WHY" ]; then
    REAL=$(printf 'user = "%s:"\n' "$SONAR_TOKEN" \
        | curl -s --max-time 20 -K - "${SONAR_HOST_URL}/api/projects/search?ps=500&q=${SONAR_PROJECT_KEY}" \
        | "$JQ" -r --arg k "$SONAR_PROJECT_KEY" '[.components[]? | select((.key | ascii_downcase) == ($k | ascii_downcase)) | .key][0] // empty' 2>/dev/null)
    if [ -n "$REAL" ] && [ "$REAL" != "$SONAR_PROJECT_KEY" ]; then
        sm_log "clave ajustada a la ya existente: $SONAR_PROJECT_KEY -> $REAL"
        SONAR_PROJECT_KEY="$REAL"
    fi
fi

# ── Estado del servidor ────────────────────────────────────────────────────
SQ_STATUS=""
if [ ! -s "$FLAG_WHY" ]; then
    DEADLINE=$(( $(date +%s) + SONAR_WAIT_SECONDS ))
    while :; do
        SQ_STATUS=$(curl -s --max-time 20 "${SONAR_HOST_URL}/api/system/status" | "$JQ" -r '.status // empty' 2>/dev/null)
        case "$SQ_STATUS" in
            STARTING|RESTARTING|DB_MIGRATION_RUNNING)
                if [ "$(date +%s)" -lt "$DEADLINE" ]; then sm_log "servidor en estado ${SQ_STATUS}: espera 15 s"; sleep 15; continue; fi ;;
        esac
        break
    done
    sm_log "estado del servidor: ${SQ_STATUS:-SIN RESPUESTA VÁLIDA}"
    echo "${SQ_STATUS:-SIN_RESPUESTA}" > "$FLAG_ST"
    case "$SQ_STATUS" in
        UP) ;;
        DB_MIGRATION_NEEDED) echo "SonarQube se actualizó y espera la migración de su base de datos; no se escaneará." > "$FLAG_WHY" ;;
        "") echo "api/system/status no devolvió el estado de un SonarQube; no se escaneará." > "$FLAG_WHY" ;;
        *) echo "SonarQube no está operativo (estado ${SQ_STATUS}); no se escaneará." > "$FLAG_WHY" ;;
    esac
fi

# ── Repositorios .NET: SonarScanner for .NET (begin → build → end) ─────────
# El scanner genérico NO analiza C# y, publicado sobre un proyecto con análisis bueno,
# lo SOBRESCRIBE con uno vacío (LP-back-api: 13.364 líneas → 16). Un repo .NET nunca
# pasa por el genérico. Si falla antes de 'end' no se publica nada.
ES_DOTNET=$(cd "$SRC_DIR" && find . -maxdepth 6 -type f -not -path './.git/*' -not -path './node_modules/*' 2>/dev/null | grep -iE '[.](sln|csproj)$' | head -1)
if [ -n "$ES_DOTNET" ] && [ ! -s "$FLAG_WHY" ]; then
    sm_log "repositorio .NET (${ES_DOTNET}): SonarScanner for .NET en contenedor"
    DN_IMAGE="mcr.microsoft.com/dotnet/sdk:${DOTNET_SDK_VERSION}"
    DN_RC=99
    docker image inspect "$DN_IMAGE" >/dev/null 2>&1 || { sm_log "descargando $DN_IMAGE"; docker pull "$DN_IMAGE" 2>&1 | tail -2; }
    DN_ENV="$WORK_DIR/dotnet.env"
    ( umask 077; printf '%s\n' "SONAR_TOKEN=${SONAR_TOKEN}" "SONAR_KEY=${SONAR_PROJECT_KEY}" "SONAR_VERSION=${BUILD_NUMBER:-0}" "SONAR_URL=${SONAR_HOST_URL}" "SONAR_EXCL=${SONAR_EXCL}" > "$DN_ENV" )
    NET=""; [ -z "${SONAR_DOCKER_NETWORK:-}" ] || NET="--network ${SONAR_DOCKER_NETWORK}"
    # shellcheck disable=SC2086
    CID=$(docker create $NET --memory 4g --memory-swap 4g --env-file "$DN_ENV" "$DN_IMAGE" bash /dotnet_scan.sh 2>&1)
    rm -f "$DN_ENV"
    case "$CID" in
        *[!0-9a-f]*|"") sm_log "ERROR al crear el contenedor: $(echo "$CID" | tail -3)" ;;
        *)
            docker cp "$SRC_DIR" "$CID:/scan" >/dev/null 2>&1
            docker cp "$SM_ROOT/scanners/sonar_dotnet_inner.sh" "$CID:/dotnet_scan.sh" >/dev/null 2>&1
            docker start -a "$CID" > "$WORK_DIR/dotnet-scan.log" 2>&1
            DN_RC=$?
            tail -40 "$WORK_DIR/dotnet-scan.log"
            mkdir -p "$SRC_DIR/.scannerwork"
            docker cp "$CID:/scan/.sonarqube/out/.sonar/report-task.txt" "$SRC_DIR/.scannerwork/report-task.txt" >/dev/null 2>&1
            docker rm -v "$CID" >/dev/null 2>&1
            rm -f "$WORK_DIR/dotnet-scan.log" ;;
    esac
    if [ "$DN_RC" = "0" ] && [ -f "$SRC_DIR/.scannerwork/report-task.txt" ]; then
        echo OK > "$FLAG_OK"
    else
        case "$DN_RC" in
            91) M="no se pudo instalar dotnet-sonarscanner (sin acceso a NuGet)" ;;
            92) M="SonarQube rechazó el inicio del análisis (servidor o token)" ;;
            93) M="falló la restauración de paquetes NuGet del repositorio" ;;
            94) M="falló la compilación del repositorio (el análisis de C# necesita compilar)" ;;
            95) M="falló el envío del análisis a SonarQube" ;;
            96) M="no se encontró ninguna solución .sln ni proyecto .csproj" ;;
            *)  M="el contenedor de análisis terminó con código ${DN_RC}" ;;
        esac
        printf '%s' "análisis .NET no completado: ${M}" > "$FLAG_WHY"
        sm_log "ERROR: ${M}. No se publica nada en SonarQube."
    fi
fi

# ── Scanner genérico (resto de lenguajes) ──────────────────────────────────
if [ -z "$ES_DOTNET" ] && [ ! -s "$FLAG_WHY" ]; then
    if [ -n "${SONAR_SCANNER_BIN:-}" ] && [ -x "${SONAR_SCANNER_BIN}/sonar-scanner" ]; then
        PATH="${SONAR_SCANNER_BIN}:$PATH"; export PATH
    else
        # Última versión publicada: así actualizar el servidor no rompe el pipeline
        # (un scanner fijo 6.2.1 contra un servidor 26.8 abortaba con "Socket closed").
        # Dos fuentes: la API de GitHub (60 consultas/hora anónimas) y, si se agota, la
        # redirección de /releases/latest.
        VER=$(curl -sSL --max-time 30 "https://api.github.com/repos/SonarSource/sonar-scanner-cli/releases/latest" | "$JQ" -r '.tag_name // empty' 2>/dev/null)
        [ -n "$VER" ] || VER=$(curl -sS -o /dev/null -w '%{redirect_url}' --max-time 30 "https://github.com/SonarSource/sonar-scanner-cli/releases/latest" | sed -E 's#.*/tag/##')
        case "$VER" in [0-9]*.[0-9]*) ;; *) VER="" ;; esac
        if [ -n "$VER" ] && [ ! -x "$HOME/.sonar/sonar-scanner-${VER}/bin/sonar-scanner" ]; then
            mkdir -p "$HOME/.sonar"
            if curl -sSfL --max-time 300 -o "$WORK_DIR/sonar-scanner.zip" \
                 "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${VER}-linux-x64.zip"; then
                rm -rf "$HOME/.sonar/sonar-scanner-${VER}-linux-x64" "$HOME/.sonar/sonar-scanner-${VER}"
                unzip -q -o "$WORK_DIR/sonar-scanner.zip" -d "$HOME/.sonar/"
                mv "$HOME/.sonar/sonar-scanner-${VER}-linux-x64" "$HOME/.sonar/sonar-scanner-${VER}"
            else
                sm_log "ADVERTENCIA: no se pudo descargar SonarScanner ${VER}"
            fi
            rm -f "$WORK_DIR/sonar-scanner.zip"
        fi
        if [ -z "$VER" ] || [ ! -x "$HOME/.sonar/sonar-scanner-${VER}/bin/sonar-scanner" ]; then
            VER=$(ls -1d "$HOME"/.sonar/sonar-scanner-*/ 2>/dev/null | sed -E 's#.*/sonar-scanner-##; s#/$##' | sort -V | tail -1)
            [ -z "$VER" ] || sm_log "sin acceso a la última versión; se usa la de la caché: ${VER}"
        fi
        PATH="$HOME/.sonar/sonar-scanner-${VER}/bin:$PATH"; export PATH
    fi
    sm_log "scanner en uso: $(command -v sonar-scanner || echo NINGUNO)"

    cd "$SRC_DIR" || exit 0
    INTENTO=1
    while [ "$INTENTO" -le 3 ]; do
        sm_log "intento ${INTENTO} de 3"
        rm -rf .scannerwork
        # El token lo lee el scanner de SONAR_TOKEN (no va en la línea de comandos).
        # NO se usa sonar.branch.name (exige Developer Edition). La cobertura no
        # aplica: el servidor la excluye con sonar.coverage.exclusions.
        # maxspace: el analizador JS/TS de repos grandes necesita >1,3 GB y sin tope
        # el kernel lo mata ("Connection refused" gRPC).
        # El sonar-project.properties del repo se ignora: el pipeline fija fuentes y exclusiones
        # (con sonar.tests del repo + sonar.sources=. Sonar falla "can't be indexed twice").
        : > "$W/sm-empty.properties"
        sonar-scanner -Dproject.settings="$W/sm-empty.properties" \
            -Dsonar.projectKey="${SONAR_PROJECT_KEY}" -Dsonar.projectName="${SONAR_PROJECT_KEY}" \
            -Dsonar.projectVersion="${BUILD_NUMBER:-0}" -Dsonar.host.url="${SONAR_HOST_URL}" \
            -Dsonar.sources=. -Dsonar.sourceEncoding=UTF-8 -Dsonar.scm.provider=git \
            -Dsonar.javascript.node.maxspace=3072 -Dsonar.exclusions="${SONAR_EXCL}" \
            -Dsonar.qualitygate.wait=false 2>&1 | tail -20
        if [ -f .scannerwork/report-task.txt ]; then echo OK > "$FLAG_OK"; break; fi
        sm_log "el intento ${INTENTO} no se completó"
        INTENTO=$((INTENTO + 1))
        [ "$INTENTO" -le 3 ] && sleep 20
    done
    cd - >/dev/null || true
    if [ ! -f "$FLAG_OK" ]; then
        echo "el escaneo de SonarQube no se completó tras 3 intentos" > "$FLAG_WHY"
    fi
fi

# ── Espera del Compute Engine y descarga ───────────────────────────────────
# Solo un SUCCESS del Compute Engine autoriza a consultar la API: una tarea
# IN_PROGRESS dejaría pasar 0 hallazgos que se leerían como "código limpio".
CE_STATUS="NO_TASK"
TASK_FILE="$SRC_DIR/.scannerwork/report-task.txt"
if [ -f "$FLAG_OK" ] && [ -f "$TASK_FILE" ]; then
    TASK_URL=$(grep ceTaskUrl "$TASK_FILE" | cut -d'=' -f2-)
    DEADLINE=$(( $(date +%s) + SONAR_WAIT_SECONDS ))
    while [ "$(date +%s)" -lt "$DEADLINE" ]; do
        CE_STATUS=$(printf 'user = "%s:"\n' "$SONAR_TOKEN" | curl -sf --max-time 20 -K - "$TASK_URL" | "$JQ" -r '.task.status' 2>/dev/null)
        sm_log "Compute Engine: ${CE_STATUS:-SIN_RESPUESTA} (quedan $(( DEADLINE - $(date +%s) )) s)"
        case "$CE_STATUS" in SUCCESS|FAILED|CANCELED) break ;; esac
        sleep 5
    done
    if [ "$CE_STATUS" != "SUCCESS" ]; then
        rm -f "$FLAG_OK"
        echo "estado del Compute Engine: ${CE_STATUS}" > "$FLAG_WHY"
    fi
fi

OUTJSON="$JSON_DIR/${REPO_NAME}_SonarQube_Report_${DOC_CODE}.json"
if [ -f "$FLAG_OK" ]; then
    python3 "$SM_ROOT/reports/sonarqube_to_pdf_report.py" --mode api --json-only \
        --sonar-url "$SONAR_HOST_URL" --token "$SONAR_TOKEN" --project-key "$SONAR_PROJECT_KEY" \
        --json-out "$OUTJSON" 2>&1 | tail -5
    # Un envío válido puede traer sarif? SonarQube Community no exporta SARIF: no hay carpeta Sarif.
    SM_FAIL_REASON="no se pudieron descargar los resultados de SonarQube"
    sm_end
else
    # No se publica el último análisis exitoso (de días atrás) como si fuera de este
    # commit: se deja un JSON de "no evaluado" con el motivo.
    MOTIVO="$(cat "$FLAG_WHY" 2>/dev/null)"
    "$JQ" -n --arg why "$MOTIVO" '{projectKey:"",sonarUrl:"",measures:{},issues:[],hotspots:[],qualityGate:{},
        scanError: ("El analisis de SonarQube no se completo en esta ejecucion (" + $why + "). No hay datos atribuibles a este commit; la ausencia de hallazgos NO significa que el codigo este limpio.")}' > "$OUTJSON"
    sm_status SonarQube failed "$MOTIVO"
    sm_log "ERROR: ${MOTIVO}"
fi
exit 0

pipeline {
    agent any

    options {
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '30'))
        timeout(time: 3, unit: 'HOURS')
        // Dos corridas simultáneas del mismo repo compartirían los volúmenes de
        // caché de Trivy/Dependency-Check y el mismo projectKey de SonarQube.
        disableConcurrentBuilds()
    }

    triggers {
        githubPush()
    }

    parameters {
        string(name: 'REPO_URL',
               defaultValue: 'https://github.com/Simon-Movilidad/REPO.git',
               description: 'URL del repositorio a escanear')
        string(name: 'GIT_CREDENTIALS',
               defaultValue: 'github-token',
               description: 'ID de la credencial de Jenkins con acceso al repositorio')
        string(name: 'BRANCH_NAME',
               defaultValue: 'main',
               description: 'Rama a escanear (el double check corre sobre main)')
        string(name: 'SCRIPTS_REPO_URL',
               defaultValue: 'https://github.com/williamromero-web/devsecops_scripts.documentation.git',
               description: 'Repositorio central de scripts de reporte')
        string(name: 'SONAR_PROJECT_KEY_SUFFIX',
               defaultValue: '',
               description: 'Sufijo del projectKey en SonarQube. Vacío = se comparte el ' +
                            'proyecto con GitHub Actions (la última corrida gana). Un sufijo ' +
                            'como "-jenkins" da un proyecto propio al double check, pero crea ' +
                            'un proyecto SIN historial: SonarQube deja de poder comparar contra ' +
                            'el análisis anterior y su Compute Engine pasa de 5 segundos a ' +
                            'varios minutos por corrida. Community Build no soporta análisis ' +
                            'por rama, así que no hay una tercera opción.')
        string(name: 'SONAR_SCANNER_TOOL',
               defaultValue: '',
               description: 'Opcional. Vacío (recomendado) = la etapa usa siempre la ÚLTIMA ' +
                            'versión publicada de SonarScanner, resuelta en cada corrida: ' +
                            'actualizar el servidor SonarQube no rompe el pipeline. Solo si se ' +
                            'escribe aquí el nombre de un SonarScanner declarado en la ' +
                            'configuración global de Jenkins se usa ese, con su versión fija.')
    }

    environment {
        SONAR_HOST_URL_LOCAL = 'http://sonarqube:9000'
        SONAR_TOKEN          = credentials('sonar-token')
        NVD_API_KEY          = credentials('NVD-API-Key')

        // ── Versiones fijadas ───────────────────────────────────────────────
        // Sin pinning, una publicación upstream desincroniza silenciosamente
        // este pipeline respecto de su gemelo en GitHub Actions.
        KICS_VERSION      = 'v2.1.11'
        GITLEAKS_VERSION  = '8.18.2'
        TRIVY_VERSION     = '0.58.1'
        CHECKOV_VERSION   = '3.2.334'
        HADOLINT_VERSION  = 'v2.12.0'
        SEMGREP_VERSION   = '1.97.0'
        // SDK con el que se compilan los repos .NET para el análisis de Sonar. El 10.0
        // compila también proyectos net6.0/net8.0 (los paquetes de referencia se bajan de NuGet).
        DOTNET_SDK_VERSION = '10.0'
        DC_VERSION        = '11.1.0'
        JQ_VERSION        = 'jq-1.7.1'

        // Tiempo máximo de espera a que el Compute Engine de SonarQube procese
        // el análisis. Si se agota, la etapa se marca NO EVALUADO en lugar de
        // reportar cero hallazgos. Subir este valor no acelera nada: si el
        // servidor tarda de forma sistemática, el cuello está en la memoria
        // asignada a SONAR_CE_JAVAADDITIONALOPTS.
        SONAR_WAIT_SECONDS = '600'
    }

    stages {

        // ═══════════════════════════════════════════════════════════════════
        // 1 · PREPARACIÓN
        // ═══════════════════════════════════════════════════════════════════
        stage('Preparación y checkout') {
            steps {
                cleanWs()
                script {
                    // ── Identidad del análisis, derivada del REPO_URL ────────
                    // El nombre del repo va dentro del código del documento: eso
                    // garantiza unicidad entre tareas distintas de Jenkins aunque
                    // ambas vayan por su build #1.
                    env.REPO_NAME  = sh(
                        script: "basename -s .git '${params.REPO_URL}'",
                        returnStdout: true).trim()
                    env.SRC_DIR    = "${WORKSPACE}/src"
                    // Los parametros se exportan de forma explicita: en los bloques sh
                    // llegaban vacios y los reportes salian con "rama N/D" y URL
                    // "No informada" (el stage inicial si los veia por params.*).
                    env.REPO_URL    = params.REPO_URL
                    env.BRANCH_NAME = params.BRANCH_NAME
                    env.SONAR_PROJECT_KEY =
                        "${env.REPO_NAME}${params.SONAR_PROJECT_KEY_SUFFIX}"

                    echo "Repositorio : ${env.REPO_NAME}"
                    echo "Rama        : ${params.BRANCH_NAME}"
                    echo "Sonar key   : ${env.SONAR_PROJECT_KEY}"
                }

                // El código a escanear vive en src/ para poder excluir con
                // precisión el directorio de reportes y las herramientas.
                dir('src') {
                    checkout([
                        $class: 'GitSCM',
                        branches: [[name: params.BRANCH_NAME]],
                        extensions: [
                            [$class: 'CloneOption', depth: 0, noTags: false, shallow: false],
                            [$class: 'CleanBeforeCheckout', deleteUntrackedNestedRepositories: true]
                        ],
                        userRemoteConfigs: [[
                            credentialsId: params.GIT_CREDENTIALS,
                            url: params.REPO_URL
                        ]]
                    ])
                }

                script {
                    // returnStatus en lugar de dejar que falle: un repositorio
                    // recien creado y sin commits haria abortar el pipeline
                    // completo antes de escanear nada.
                    env.COMMIT_SHA = sh(
                        script: "cd '${env.SRC_DIR}' && git rev-parse HEAD 2>/dev/null || true",
                        returnStdout: true).trim()
                    if (!env.COMMIT_SHA) {
                        env.COMMIT_SHA = 'no disponible'
                        echo 'ADVERTENCIA: no se pudo determinar el commit ' +
                             '(¿repositorio sin commits?). El análisis continúa.'
                    }
                    echo "Commit      : ${env.COMMIT_SHA}"
                }

                // Utilidades del pipeline
                sh '''
                    set -e
                    mkdir -p tools
                    if [ ! -x tools/jq ]; then
                        curl -sSL -o tools/jq \
                            "https://github.com/jqlang/jq/releases/download/${JQ_VERSION}/jq-linux-amd64"
                        chmod +x tools/jq
                    fi
                    tools/jq --version
                '''

                // Repositorio central de scripts (reportes PDF, quality gate)
                dir('devsecops_tools') {
                    git branch: 'main',
                        credentialsId: params.GIT_CREDENTIALS,
                        url: params.SCRIPTS_REPO_URL
                }

                sh '''
                    python3 -m pip install --quiet --break-system-packages \
                        reportlab Pillow 2>/dev/null || \
                    python3 -m pip install --quiet reportlab Pillow
                    echo "Dependencias de reporte instaladas."
                '''

                script {
                    // ── Código de la ejecución ───────────────────────────────
                    // CYBER-{SIGLAS_REPO}-{BUILD}. Nombra la carpeta raíz, cada
                    // subcarpeta y cada archivo del artefacto, así que un ZIP
                    // descomprimido nunca se confunde con el de otra corrida.
                    //
                    // Se calcula llamando a la MISMA función que usan los
                    // generadores de PDF, en vez de reimplementar aquí la regla
                    // de las siglas: si las dos versiones se separaran, los
                    // scripts buscarían los JSON en carpetas que el pipeline
                    // nunca creó y los ocho reportes saldrían vacíos.
                    env.DOC_CODE = sh(
                        script: """
                            cd '${WORKSPACE}/devsecops_tools' && python3 -c \
                              'import sys; from sm_report_style import build_run_code; \
                               print(build_run_code(sys.argv[1], sys.argv[2]))' \
                              '${env.REPO_NAME}' '${env.BUILD_NUMBER}'
                        """, returnStdout: true).trim()

                    if (!env.DOC_CODE) {
                        error('No se pudo calcular el código de la ejecución. ' +
                              'Sin él las rutas del artefacto quedarían sin ' +
                              'identificar y los reportes no encontrarían su JSON.')
                    }

                    env.REPORT_DIR =
                        "${env.REPO_NAME}_Cybersecurity_Reports_${env.DOC_CODE}"

                    echo "Código      : ${env.DOC_CODE}"
                    echo "Reportes    : ${env.REPORT_DIR}"
                }

                // Estructura de salida completa
                sh '''
                    set -e
                    for TOOL in KICS Dependency_Check Trivy Checkov Gitleaks \
                                Hadolint Semgrep SonarQube Reports; do
                        mkdir -p "${REPORT_DIR}/${REPO_NAME}_${TOOL}_${DOC_CODE}"
                    done
                    echo "Estructura de reportes creada."
                '''

                // ── Helper de escaneo en contenedor ──────────────────────────
                // Jenkins corre DENTRO de un contenedor y habla con el daemon
                // Docker del host. Por eso `docker run -v ${WORKSPACE}/src:/scan`
                // NO funciona: la ruta se resuelve en el HOST, donde no existe,
                // y Docker monta un directorio vacío. El escáner no ve nada y
                // el reporte tampoco vuelve al workspace — falla en silencio.
                //
                // La solución es copiar el código hacia dentro y los resultados
                // hacia fuera con `docker cp`, que sí atraviesa la frontera del
                // contenedor. Es el mismo patrón que usaba la pipeline anterior.
                writeFile file: 'tools/dockerscan.sh', text: '''#!/bin/sh
# docker_scan <imagen> <dir_salida_host> <ruta_salida_contenedor> [args...]
#
#   1. crea el contenedor sin arrancarlo
#   2. copia el código fuente a /scan y un /out vacío
#   3. lo ejecuta
#   4. extrae /out de vuelta al workspace
#   5. elimina el contenedor
docker_scan() {
    IMAGE="$1"; HOST_OUT="$2"; CONT_OUT="$3"; shift 3

    mkdir -p "$HOST_OUT" "${WORKSPACE}/tools/empty_out"

    # Descarga explicita: si falla (sin red, limite de Docker Hub, tag
    # inexistente) el motivo queda en el log en lugar de degenerar en un
    # "no se pudo crear el contenedor" sin explicacion.
    if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
        echo "[docker_scan] Descargando $IMAGE ..."
        if ! docker pull "$IMAGE" 2>&1 | tail -3; then
            echo "[docker_scan] ERROR: no se pudo descargar $IMAGE"
            return 1
        fi
    fi

    # Tope de memoria por escáner. Los escáneres son contenedores hermanos en el host
    # (no cuentan dentro del límite de Jenkins): sin tope, uno desbocado podía dejar sin
    # memoria a SonarQube o al propio Jenkins. Los topes dejan margen sobre lo que cada
    # herramienta necesita (Semgrep se limita a sí mismo con --max-memory 4000 MB), y
    # memory-swap igual al tope evita que un escáner empuje al host al swap.
    case "$IMAGE" in
        semgrep/*)           SCAN_MEM=5g ;;
        checkmarx/kics*)     SCAN_MEM=3g ;;
        aquasec/trivy*)      SCAN_MEM=3g ;;
        bridgecrew/checkov*) SCAN_MEM=3g ;;
        *)                   SCAN_MEM=3g ;;
    esac
    CID=$(docker create --memory "$SCAN_MEM" --memory-swap "$SCAN_MEM" "$IMAGE" "$@" 2>&1)
    case "$CID" in
        *[!0-9a-f]*|"")
            echo "[docker_scan] ERROR al crear el contenedor de $IMAGE:"
            echo "$CID" | tail -5
            return 1
            ;;
    esac

    # Sin la barra final: así docker CREA el directorio destino. Con "src/." el
    # destino tendría que existir de antemano, y en un contenedor recién creado
    # (aún sin arrancar) no se puede hacer mkdir.
    if ! docker cp "${SRC_DIR}" "$CID:/scan" 2>&1 | tail -3; then
        echo "[docker_scan] ERROR: no se pudo copiar el codigo al contenedor."
        docker rm -v "$CID" >/dev/null 2>&1
        return 1
    fi
    docker cp "${WORKSPACE}/tools/empty_out" "$CID:${CONT_OUT}" >/dev/null 2>&1

    docker start -a "$CID" 2>&1
    RC=$?

    # La copia de VUELTA es el punto donde el patron docker cp puede fallar en
    # silencio y dejar el reporte vacio sin ninguna senal en el log.
    CP_ERR=$(docker cp "$CID:${CONT_OUT}/." "$HOST_OUT/" 2>&1)
    if [ -n "$CP_ERR" ]; then
        echo "[docker_scan] ADVERTENCIA al extraer resultados de $IMAGE:"
        echo "$CP_ERR" | tail -3
    fi

    docker rm -v "$CID" >/dev/null 2>&1
    return $RC
}
'''
                sh 'mkdir -p tools/empty_out && chmod +x tools/dockerscan.sh'

                // ── Análisis de SonarQube para repositorios .NET ─────────────
                // El scanner genérico NO analiza C#: sin compilar solo ve el Dockerfile
                // (LP-back-api: 16 líneas en vez de 13.364). El análisis de C# exige
                // SonarScanner for .NET: begin → build → end. Se ejecuta dentro del
                // contenedor del SDK de .NET (la EC2 no necesita .NET instalado) y este
                // script es lo que corre allí. Si falla ANTES de 'end' no se publica nada:
                // un análisis a medias no sobrescribe el bueno.
                writeFile file: 'tools/dotnet_scan.sh', text: '''#!/bin/bash
# Variables: SONAR_KEY, SONAR_VERSION, SONAR_URL, SONAR_TOKEN, SONAR_EXCL
# Salidas: 90 sin /scan | 91 no instala el scanner | 92 begin fallo (servidor/token)
#          93 restore fallo | 94 build fallo | 95 end fallo | 96 sin .sln ni .csproj
set -u
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export PATH="$PATH:/root/.dotnet/tools"
cd /scan || exit 90
echo "[dotnet] SDK $(dotnet --version)"

# Objetivo de compilación: la solución de menor profundidad; si no hay .sln, el .csproj de menor profundidad.
pick() { find . -type f -name "$1" -not -path '*/node_modules/*' -not -path './.git/*' 2>/dev/null | awk -F/ '{print NF" "$0}' | sort -n | head -1 | cut -d' ' -f2-; }
TARGET=$(pick '*.sln')
[ -n "$TARGET" ] || TARGET=$(pick '*.csproj')
[ -n "$TARGET" ] || { echo "[dotnet] ERROR: no hay .sln ni .csproj"; exit 96; }
echo "[dotnet] objetivo de compilacion: $TARGET"

echo "[dotnet] instalando dotnet-sonarscanner..."
dotnet tool install --global dotnet-sonarscanner > /tmp/tool.log 2>&1 || { tail -5 /tmp/tool.log; exit 91; }

dotnet sonarscanner begin /k:"$SONAR_KEY" /n:"$SONAR_KEY" /v:"$SONAR_VERSION" /d:sonar.host.url="$SONAR_URL" /d:sonar.token="$SONAR_TOKEN" /d:sonar.exclusions="$SONAR_EXCL" || exit 92

echo "[dotnet] restore..."
dotnet restore "$TARGET" -v minimal || exit 93
echo "[dotnet] build..."
dotnet build "$TARGET" -c Release --no-restore -v minimal || exit 94

echo "[dotnet] end (sube el analisis)..."
dotnet sonarscanner end /d:sonar.token="$SONAR_TOKEN" || exit 95
echo "[dotnet] OK"
exit 0
'''
                sh 'chmod +x tools/dotnet_scan.sh'
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 2 · DETECCIÓN DE LENGUAJES (informativa)
        // ═══════════════════════════════════════════════════════════════════
        stage('Detección de tecnologías') {
            steps {
                script {
                    // Detección informativa: se excluyen los mismos paths que
                    // el resto del pipeline para no reportar tecnologías que
                    // solo existen en dependencias de terceros.
                    def has = { pattern ->
                        sh(script: """
                            cd '${env.SRC_DIR}' && find . -maxdepth 4 -name '${pattern}' \
                                -not -path './.git/*' \
                                -not -path './devsecops/*' \
                                -not -path './.github/*' \
                                -not -path './node_modules/*' \
                                -not -path './vendor/*' \
                                -print -quit 2>/dev/null | head -1
                        """, returnStdout: true).trim() ? 'SI' : 'NO'
                    }

                    env.HAS_DOCKER = has('Dockerfile*')
                    env.HAS_TF     = has('*.tf')

                    echo """
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  TECNOLOGÍAS DETECTADAS — ${env.REPO_NAME}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Go (go.mod)              : ${has('go.mod')}
  Node.js (package.json)   : ${has('package.json')}
  Python (requirements)    : ${has('requirements.txt')}
  Java (pom.xml/gradle)    : ${has('pom.xml')}
  C# (.csproj)             : ${has('*.csproj')}
  Dockerfile               : ${env.HAS_DOCKER}
  Terraform (.tf)          : ${env.HAS_TF}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 3 · SEMGREP — SAST  [MOTOR NUEVO · paridad con Actions]
        // ═══════════════════════════════════════════════════════════════════
        stage('Semgrep · SAST') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        set +e
                        # -f desactiva el globbing: los patrones --exclude=*.min.js
                        # deben llegar literales a Semgrep, no expandidos por el shell.
                        set -f
                        . "${WORKSPACE}/tools/dockerscan.sh"
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Semgrep_${DOC_CODE}"

                        # Semgrep corre en contenedor, igual que los otros motores.
                        # Instalado con pip sobre el agente reventaba al arrancar
                        # ("No module named 'pkg_resources'"): el agente trae Python
                        # 3.13, que ya no incluye setuptools, y una dependencia de
                        # Semgrep lo necesita. La imagen oficial trae su propio
                        # intérprete y elimina esa fragilidad.
                        RULES="--config p/owasp-top-ten --config p/secrets --config p/ci \
                               --config p/golang --config p/gosec --config p/security-audit \
                               --config p/r2c-security-audit --config p/insecure-transport"
                        EXCL="--exclude=devsecops --exclude=Jenkinsfile --exclude=.github \
                              --exclude=.git --exclude=node_modules --exclude=vendor \
                              --exclude=.venv --exclude=venv --exclude=dist \
                              --exclude=build --exclude=target \
                              --exclude=*.min.js --exclude=*.min.css"

                        docker_scan "semgrep/semgrep:${SEMGREP_VERSION}" "$OUT" /out \
                            semgrep scan $RULES $EXCL \
                            --json --output "/out/${REPO_NAME}_Semgrep_Report_${DOC_CODE}.json" \
                            --timeout 300 --max-memory 4000 /scan 2>&1 | tail -12

                        docker_scan "semgrep/semgrep:${SEMGREP_VERSION}" "$OUT" /out \
                            semgrep scan $RULES $EXCL \
                            --sarif --output "/out/${REPO_NAME}_Semgrep_Report_${DOC_CODE}.sarif" \
                            --timeout 300 --max-memory 4000 /scan >/dev/null 2>&1

                        # Respaldo: si la imagen no está disponible se intenta con
                        # pip, incluyendo setuptools para cubrir pkg_resources.
                        if [ ! -s "${OUT}/${REPO_NAME}_Semgrep_Report_${DOC_CODE}.json" ]; then
                            echo "Semgrep en contenedor no produjo salida; intentando con pip..."
                            python3 -m pip install --quiet --break-system-packages \
                                setuptools "semgrep==${SEMGREP_VERSION}" >/dev/null 2>&1
                            export PATH="$HOME/.local/bin:/usr/local/bin:$PATH"
                            if semgrep --version >/dev/null 2>&1; then
                                cd "${SRC_DIR}"
                                semgrep scan $RULES $EXCL \
                                    --json --output "${OUT}/${REPO_NAME}_Semgrep_Report_${DOC_CODE}.json" \
                                    --timeout 300 --max-memory 4000 . 2>&1 | tail -12
                                semgrep scan $RULES $EXCL \
                                    --sarif --output "${OUT}/${REPO_NAME}_Semgrep_Report_${DOC_CODE}.sarif" \
                                    --timeout 300 --max-memory 4000 . >/dev/null 2>&1
                            fi
                        fi

                        if [ -s "${OUT}/${REPO_NAME}_Semgrep_Report_${DOC_CODE}.json" ]; then
                            echo "Semgrep OK: $(wc -c < "${OUT}/${REPO_NAME}_Semgrep_Report_${DOC_CODE}.json") bytes"
                        else
                            echo "ERROR: Semgrep no se ejecutó. El análisis SAST NO se realizó."
                            echo '{"results":[],"errors":[{"message":"Semgrep no pudo ejecutarse; el analisis SAST no se realizo en esta corrida"}],"version":"0"}' \
                                > "${OUT}/${REPO_NAME}_Semgrep_Report_${DOC_CODE}.json"
                        fi
                        exit 0
                    '''
                }
            }
        }

        stage('Semgrep · Quality gate') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script { summarize('Semgrep') }
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 4 · GITLEAKS — SECRETOS (historial completo)
        // ═══════════════════════════════════════════════════════════════════
        stage('Gitleaks · Secretos') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        set +e
                        if [ ! -x tools/gitleaks ]; then
                            curl -sSL -o gl.tar.gz \
                              "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
                            tar -xzf gl.tar.gz gitleaks && mv gitleaks tools/ && rm -f gl.tar.gz
                        fi

                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Gitleaks_${DOC_CODE}"
                        RAW="${WORKSPACE}/gitleaks-raw.json"

                        # Sin --no-git: escanea el HISTORIAL COMPLETO. Los secretos
                        # que ya no están en el árbol de trabajo pero siguen en un
                        # commit se conservan y el reporte los marca como
                        # "SOLO EN HISTORIAL" — no se descartan.
                        #
                        # Sin --redact: el reporte muestra cada secreto tal como
                        # aparece en el código o en el commit, para que el equipo sepa
                        # exactamente qué credencial rotar. Consecuencia: el JSON y el
                        # SARIF de este artefacto contienen los secretos en claro.
                        "${WORKSPACE}/tools/gitleaks" detect \
                            --source "${SRC_DIR}" \
                            --report-format json \
                            --report-path "${RAW}" \
                            --exit-code 0 2>&1 | tail -10

                        [ -s "${RAW}" ] || echo '[]' > "${RAW}"

                        # Exclusiones institucionales aplicadas al resultado.
                        "${WORKSPACE}/tools/jq" '[ .[] | select(
                              ((.File // "") | startswith("devsecops")   | not)
                          and ((.File // "") != "Jenkinsfile")
                          and ((.File // "") | startswith(".github/workflows") | not)
                          and ((.File // "") | contains("node_modules")  | not)
                          and ((.File // "") | contains("/vendor/")      | not)
                        ) ]' "${RAW}" > "${OUT}/${REPO_NAME}_Gitleaks_Report_${DOC_CODE}.json" \
                          || cp "${RAW}" "${OUT}/${REPO_NAME}_Gitleaks_Report_${DOC_CODE}.json"

                        # SARIF nativo
                        "${WORKSPACE}/tools/gitleaks" detect \
                            --source "${SRC_DIR}" \
                            --report-format sarif \
                            --report-path "${OUT}/${REPO_NAME}_Gitleaks_Report_${DOC_CODE}.sarif" \
                            --exit-code 0 >/dev/null 2>&1
                        exit 0
                    '''
                }
            }
        }

        stage('Gitleaks · Quality gate') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script { summarize('Gitleaks') }
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 5 · TRIVY — SCA · SECRETOS · CONFIGURACIÓN
        // ═══════════════════════════════════════════════════════════════════
        stage('Trivy · Dependencias y configuración') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        set +e
                        . "${WORKSPACE}/tools/dockerscan.sh"
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Trivy_${DOC_CODE}"

                        # UN SOLO escaneo; los otros dos formatos se derivan de su
                        # JSON con `trivy convert`. Antes se escaneaba tres veces
                        # el mismo código —una por formato— y eso costaba 350 s de
                        # los 628 s del pipeline. Además, tres escaneos separados
                        # pueden diferir entre sí si la base de vulnerabilidades se
                        # actualiza entre uno y otro: derivando del mismo JSON, los
                        # tres artefactos describen exactamente el mismo análisis.
                        # --scanners vuln,secret,misconfig iguala la cobertura de
                        # Actions (antes Jenkins usaba solo vuln y era ciego a
                        # secretos y misconfiguración detectados por Trivy).
                        docker_scan "aquasec/trivy:${TRIVY_VERSION}" "$OUT" /out \
                            fs /scan \
                            --scanners vuln,secret,misconfig \
                            --severity CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN \
                            --skip-dirs /scan/devsecops \
                            --skip-dirs /scan/.github \
                            --skip-dirs /scan/node_modules \
                            --skip-dirs /scan/vendor \
                            --skip-dirs /scan/.venv \
                            --skip-dirs /scan/dist \
                            --skip-dirs /scan/build \
                            --skip-dirs /scan/target \
                            --skip-files /scan/Jenkinsfile \
                            --format json \
                            --output "/out/${REPO_NAME}_Trivy_Report_${DOC_CODE}.json" \
                            --timeout 15m 2>&1 | tail -6

                        # Para convertir, el JSON y la plantilla viajan al
                        # contenedor junto con el código (docker_scan copia SRC_DIR).
                        if [ -s "${OUT}/${REPO_NAME}_Trivy_Report_${DOC_CODE}.json" ]; then
                            cp "${OUT}/${REPO_NAME}_Trivy_Report_${DOC_CODE}.json" \
                               "${SRC_DIR}/.trivy-results.json"
                            curl -sSL -o "${SRC_DIR}/.trivy-html.tpl" \
                                https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/html.tpl

                            docker_scan "aquasec/trivy:${TRIVY_VERSION}" "$OUT" /out \
                                convert --format sarif \
                                --output "/out/${REPO_NAME}_Trivy_Report_${DOC_CODE}.sarif" \
                                /scan/.trivy-results.json 2>&1 | tail -4

                            docker_scan "aquasec/trivy:${TRIVY_VERSION}" "$OUT" /out \
                                convert --format template --template "@/scan/.trivy-html.tpl" \
                                --output "/out/${REPO_NAME}_Trivy_Report_${DOC_CODE}.html" \
                                /scan/.trivy-results.json 2>&1 | tail -4

                            rm -f "${SRC_DIR}/.trivy-results.json" "${SRC_DIR}/.trivy-html.tpl"

                            # Respaldo: si `convert` no está disponible en esta
                            # versión de Trivy, se vuelve al escaneo por formato.
                            if [ ! -s "${OUT}/${REPO_NAME}_Trivy_Report_${DOC_CODE}.sarif" ]; then
                                echo "trivy convert no produjo SARIF; se repite el escaneo."
                                docker_scan "aquasec/trivy:${TRIVY_VERSION}" "$OUT" /out \
                                    fs /scan --scanners vuln,secret,misconfig \
                                    --severity CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN \
                                    --skip-dirs /scan/devsecops --skip-dirs /scan/.github \
                                    --skip-dirs /scan/node_modules --skip-dirs /scan/vendor \
                                    --skip-files /scan/Jenkinsfile \
                                    --format sarif \
                                    --output "/out/${REPO_NAME}_Trivy_Report_${DOC_CODE}.sarif" \
                                    --timeout 15m >/dev/null 2>&1
                            fi
                        fi

                        if [ ! -s "${OUT}/${REPO_NAME}_Trivy_Report_${DOC_CODE}.json" ]; then
                            echo "ADVERTENCIA: Trivy no produjo resultados."
                            echo '{"Results":[]}' > "${OUT}/${REPO_NAME}_Trivy_Report_${DOC_CODE}.json"
                        fi
                        exit 0
                    '''
                }
            }
        }

        stage('Trivy · Quality gate') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script { summarize('Trivy') }
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 6 · OWASP DEPENDENCY-CHECK — SCA
        // ═══════════════════════════════════════════════════════════════════
        stage('OWASP Dependency-Check · SCA') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        set +e
                        . "${WORKSPACE}/tools/dockerscan.sh"
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Dependency_Check_${DOC_CODE}"

                        # La caché NVD vive en un volumen nombrado: los volúmenes
                        # sí funcionan en Docker-in-Docker (los gestiona el daemon),
                        # a diferencia de los bind mounts de rutas del workspace.
                        docker volume create owasp_db_data >/dev/null 2>&1

                        # Dependency-Check es una JVM: con tope de contenedor su heap por
                        # defecto sería el 25% del tope, así que se fija explícito (3 GB) dentro
                        # de un tope de 4 GB para que no quede más corto que antes.
                        CID=$(docker create \
                            --memory 4g --memory-swap 4g \
                            -e JAVA_OPTS="-Xmx3g" \
                            -v owasp_db_data:/usr/share/dependency-check/data \
                            "owasp/dependency-check:${DC_VERSION}" \
                            --scan /scan \
                            --exclude "**/devsecops/**" \
                            --exclude "**/.github/**" \
                            --exclude "**/Jenkinsfile" \
                            --exclude "**/node_modules/**" \
                            --exclude "**/vendor/**" \
                            --exclude "**/dist/**" \
                            --exclude "**/build/**" \
                            --format HTML --format JSON --format SARIF \
                            --out /out \
                            --project "${REPO_NAME}" \
                            --nvdApiKey "${NVD_API_KEY}" \
                            --nvdApiDelay 6000 \
                            --nvdMaxRetryCount 10 \
                            --disableAssembly \
                            --failOnCVSS 11 2>/dev/null)

                        if [ -n "$CID" ]; then
                            docker cp "${SRC_DIR}"                   "$CID:/scan" >/dev/null 2>&1
                            docker cp "${WORKSPACE}/tools/empty_out" "$CID:/out"  >/dev/null 2>&1
                            docker start -a "$CID" 2>&1 | tail -15
                            docker cp "$CID:/out/." "$OUT/" >/dev/null 2>&1
                            docker rm -v "$CID" >/dev/null 2>&1
                        else
                            echo "ERROR: no se pudo crear el contenedor de Dependency-Check."
                        fi

                        # Dependency-Check no permite fijar el nombre del archivo.
                        cd "$OUT"
                        [ -f dependency-check-report.json  ] && mv -f dependency-check-report.json  "${REPO_NAME}_Dependency_Check_Report_${DOC_CODE}.json"
                        [ -f dependency-check-report.html  ] && mv -f dependency-check-report.html  "${REPO_NAME}_Dependency_Check_Report_${DOC_CODE}.html"
                        [ -f dependency-check-report.sarif ] && mv -f dependency-check-report.sarif "${REPO_NAME}_Dependency_Check_Report_${DOC_CODE}.sarif"

                        if [ ! -s "${REPO_NAME}_Dependency_Check_Report_${DOC_CODE}.json" ]; then
                            echo "ADVERTENCIA: Dependency-Check no produjo reporte JSON."
                            echo '{"dependencies":[]}' > "${REPO_NAME}_Dependency_Check_Report_${DOC_CODE}.json"
                        fi
                        exit 0
                    '''
                }
            }
        }

        stage('OWASP Dependency-Check · Quality gate') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script { summarize('OWASP Dependency-Check') }
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 7 · KICS — IaC
        // ═══════════════════════════════════════════════════════════════════
        stage('KICS · Infraestructura como código') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        set +e
                        . "${WORKSPACE}/tools/dockerscan.sh"
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_KICS_${DOC_CODE}"

                        # KICS escribe el HTML y el SARIF pero NO el JSON cuando se
                        # le piden los tres formatos a la vez (verificado: el
                        # escaneo reporta 1612 hallazgos, "Generating Reports:
                        # Done", y en /out solo aparecen .html y .sarif).
                        #
                        # Por eso el JSON —única entrada del Quality Gate y de los
                        # PDF— se pide en una invocación propia, con nombre simple
                        # y sin puntos, igual que hacía la pipeline anterior.
                        docker_scan "checkmarx/kics:${KICS_VERSION}" "$OUT" /out \
                            scan --path /scan \
                            --exclude-paths "/scan/devsecops,/scan/Jenkinsfile,/scan/.github,/scan/node_modules,/scan/vendor,/scan/dist,/scan/build,/scan/target" \
                            --report-formats "json" \
                            --output-path /out \
                            --output-name "kics-report" \
                            --ignore-on-exit results 2>&1 | tail -14

                        echo "Tras el pase JSON, /out contiene: $(ls -A "$OUT" | tr '\\n' ' ')"

                        # Segundo pase para los formatos de presentación.
                        docker_scan "checkmarx/kics:${KICS_VERSION}" "$OUT" /out \
                            scan --path /scan \
                            --exclude-paths "/scan/devsecops,/scan/Jenkinsfile,/scan/.github,/scan/node_modules,/scan/vendor,/scan/dist,/scan/build,/scan/target" \
                            --report-formats "html,sarif" \
                            --output-path /out \
                            --output-name "kics-report" \
                            --ignore-on-exit results >/dev/null 2>&1

                        cd "$OUT"
                        echo "Archivos devueltos por KICS: $(ls -A . | tr '\\n' ' ')"

                        for EXT in json html sarif; do
                            DEST="${REPO_NAME}_KICS_Report_${DOC_CODE}.${EXT}"
                            if [ -s "kics-report.${EXT}" ]; then
                                mv -f "kics-report.${EXT}" "$DEST"
                            elif [ ! -s "$DEST" ]; then
                                # KICS ha cambiado convención de nombres entre
                                # versiones: se adopta cualquier archivo con la
                                # extensión esperada antes de darlo por perdido.
                                CAND=$(find . -maxdepth 2 -name "*.${EXT}" -type f -size +0 \
                                       ! -name "$DEST" 2>/dev/null | head -1)
                                [ -n "$CAND" ] && mv -f "$CAND" "$DEST"
                            fi
                        done

                        if [ ! -s "${REPO_NAME}_KICS_Report_${DOC_CODE}.json" ]; then
                            echo "ADVERTENCIA: KICS no produjo reporte JSON."
                            echo '{"queries":[],"severity_counters":{}}' \
                                > "${REPO_NAME}_KICS_Report_${DOC_CODE}.json"
                        else
                            echo "KICS JSON OK: $(wc -c < "${REPO_NAME}_KICS_Report_${DOC_CODE}.json") bytes"
                        fi
                        exit 0
                    '''
                }
            }
        }

        stage('KICS · Quality gate') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script { summarize('KICS') }
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 8 · CHECKOV — IaC · DOCKERFILE · SECRETOS
        // ═══════════════════════════════════════════════════════════════════
        stage('Checkov · Configuración segura') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        set +e
                        . "${WORKSPACE}/tools/dockerscan.sh"
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Checkov_${DOC_CODE}"

                        # Sin --framework: se evalúan todos los frameworks que
                        # Checkov detecte (Dockerfile, Kubernetes, secretos,
                        # Terraform si existe). El repositorio escaneado puede o
                        # no traer IaC; Checkov simplemente no reporta lo ausente.
                        docker_scan "bridgecrew/checkov:${CHECKOV_VERSION}" "$OUT" /out \
                            --directory /scan \
                            --skip-path "devsecops" \
                            --skip-path ".github" \
                            --skip-path "Jenkinsfile" \
                            --skip-path "node_modules" \
                            --skip-path "vendor" \
                            --skip-path "dist" \
                            --skip-path "build" \
                            --skip-path "target" \
                            --output json --output sarif \
                            --output-file-path /out \
                            --soft-fail 2>&1 | tail -10

                        cd "$OUT"
                        [ -f results_json.json  ] && mv -f results_json.json  "${REPO_NAME}_Checkov_Report_${DOC_CODE}.json"
                        [ -f results_sarif.sarif ] && mv -f results_sarif.sarif "${REPO_NAME}_Checkov_Report_${DOC_CODE}.sarif"

                        if [ ! -s "${REPO_NAME}_Checkov_Report_${DOC_CODE}.json" ]; then
                            echo "ADVERTENCIA: Checkov no produjo reporte JSON."
                            echo '{"results":{"failed_checks":[],"passed_checks":[]},"summary":{}}' \
                                > "${REPO_NAME}_Checkov_Report_${DOC_CODE}.json"
                        fi
                        exit 0
                    '''
                }
            }
        }

        stage('Checkov · Quality gate') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script { summarize('Checkov') }
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 9 · HADOLINT — DOCKERFILE  [MOTOR NUEVO · paridad con Actions]
        // ═══════════════════════════════════════════════════════════════════
        stage('Hadolint · Dockerfile') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        set +e
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Hadolint_${DOC_CODE}"

                        if [ ! -x tools/hadolint ]; then
                            curl -sSL -o tools/hadolint \
                              "https://github.com/hadolint/hadolint/releases/download/${HADOLINT_VERSION}/hadolint-Linux-x86_64"
                            chmod +x tools/hadolint
                        fi

                        cd "${SRC_DIR}"
                        # El filtro va por grep y no por -iname agrupado con
                        # paréntesis: en Linux la búsqueda distingue mayúsculas y
                        # un archivo llamado "dockerfile" quedaba fuera, pero los
                        # paréntesis escapados de find chocan con el escapado de
                        # Groovy dentro del Jenkinsfile. Con grep el patrón viaja
                        # entre comillas simples y llega intacto al shell.
                        # Cubre: Dockerfile, dockerfile, Dockerfile.algo,
                        # algo.dockerfile y Containerfile.
                        FILES=$(find . -type f \
                            -not -path "./.git/*" \
                            -not -path "./devsecops/*" \
                            -not -path "./.github/*" \
                            -not -path "./node_modules/*" \
                            -not -path "./vendor/*" \
                            | grep -iE '(^|/)(dockerfile|containerfile)([.-][^/]*)?$|[.]dockerfile$' \
                            | grep -ivE '[.](md|txt|json|ya?ml|log|bak|orig|tpl|example|sample)$' \
                            | sort)

                        if [ -z "$FILES" ]; then
                            echo "Sin Dockerfiles en el repositorio."
                            echo '[]' > "${OUT}/${REPO_NAME}_Hadolint_Report_${DOC_CODE}.json"
                            echo '{"version":"2.1.0","runs":[]}' > "${OUT}/${REPO_NAME}_Hadolint_Report_${DOC_CODE}.sarif"
                        else
                            echo "Dockerfiles analizados:"; echo "$FILES"
                            "${WORKSPACE}/tools/hadolint" --format json  $FILES \
                                > "${OUT}/${REPO_NAME}_Hadolint_Report_${DOC_CODE}.json"  2>/dev/null
                            "${WORKSPACE}/tools/hadolint" --format sarif $FILES \
                                > "${OUT}/${REPO_NAME}_Hadolint_Report_${DOC_CODE}.sarif" 2>/dev/null
                            [ -s "${OUT}/${REPO_NAME}_Hadolint_Report_${DOC_CODE}.json" ] || \
                                echo '[]' > "${OUT}/${REPO_NAME}_Hadolint_Report_${DOC_CODE}.json"
                        fi
                        exit 0
                    '''
                }
            }
        }

        stage('Hadolint · Quality gate') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script { summarize('Hadolint') }
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 10 · SONARQUBE
        // ═══════════════════════════════════════════════════════════════════
        stage('SonarQube · Análisis') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script {
                        // Por defecto no se fija ninguna versión de SonarScanner.
                        //
                        // El build #14 se rompió justamente por una versión fija: un
                        // scanner 6.2.1 contra un servidor 26.8 abortaba la subida con
                        // "Socket closed". Fijar la versión correcta solo aplaza el
                        // problema a la siguiente actualización del servidor. Con la
                        // última versión publicada no hay desfase: desde la 5.0 el
                        // scanner descarga su motor de análisis del propio servidor,
                        // así que un scanner reciente acompaña a cualquier servidor.
                        env.SONAR_SCANNER_BIN = ''
                        if (params.SONAR_SCANNER_TOOL?.trim()) {
                            try {
                                env.SONAR_SCANNER_BIN =
                                    tool(params.SONAR_SCANNER_TOOL.trim()) + '/bin'
                                echo "SonarScanner fijado por parámetro: " +
                                     "${params.SONAR_SCANNER_TOOL}"
                            } catch (Exception e) {
                                echo "El tool '${params.SONAR_SCANNER_TOOL}' no existe en " +
                                     "Jenkins (${e.message}). Se usará la última versión."
                            }
                        }

                        // La clave del proyecto se resuelve contra el servidor SIN distinguir
                        // mayúsculas. SonarQube no admite dos claves que solo difieran en ellas
                        // ("A similar key already exists") y otra pipeline (GitHub Actions) puede
                        // haber creado el proyecto como "LP-back-api" mientras aquí se deriva
                        // "lp-back-api" del nombre del repositorio: los tres intentos fallaban y
                        // el reporte salía NO EVALUADO. Si ya existe una clave equivalente se usa
                        // esa, y Jenkins y Actions publican en el mismo proyecto (la clave se
                        // actualiza en env para las etapas siguientes). El token viaja por stdin
                        // (curl -K -) y no como argumento visible en la lista de procesos.
                        def claveReal = sh(returnStdout: true, script: '''
                            set +e
                            printf 'user = "%s:"\\n' "${SONAR_TOKEN}" \\
                              | curl -s --max-time 20 -K - \\
                                  "${SONAR_HOST_URL_LOCAL}/api/projects/search?ps=500&q=${SONAR_PROJECT_KEY}" \\
                              | "${WORKSPACE}/tools/jq" -r --arg k "${SONAR_PROJECT_KEY}" \\
                                  '[.components[]? | select((.key | ascii_downcase) == ($k | ascii_downcase)) | .key][0] // empty' 2>/dev/null
                            exit 0
                        ''').trim()
                        if (claveReal && claveReal != env.SONAR_PROJECT_KEY) {
                            echo "Clave de SonarQube ajustada a la ya existente: " +
                                 "${env.SONAR_PROJECT_KEY} -> ${claveReal}"
                            env.SONAR_PROJECT_KEY = claveReal
                        }
                    }
                    sh '''
                        set +e
                        if [ -n "${SONAR_SCANNER_BIN}" ] && [ -x "${SONAR_SCANNER_BIN}/sonar-scanner" ]; then
                            export PATH="${SONAR_SCANNER_BIN}:$PATH"
                        else
                            # Última versión publicada. Dos fuentes: la API de GitHub
                            # limita las consultas anónimas a 60 por hora, y si se agota
                            # el cupo la redirección de /releases/latest da la misma
                            # respuesta sin pasar por la API. El listado de
                            # binaries.sonarsource.com no sirve: responde 403.
                            VER=$(curl -sSL --max-time 30 \
                                "https://api.github.com/repos/SonarSource/sonar-scanner-cli/releases/latest" \
                                | "${WORKSPACE}/tools/jq" -r '.tag_name // empty' 2>/dev/null)
                            if [ -z "$VER" ]; then
                                VER=$(curl -sS -o /dev/null -w '%{redirect_url}' --max-time 30 \
                                    "https://github.com/SonarSource/sonar-scanner-cli/releases/latest" \
                                    | sed -E 's#.*/tag/##')
                            fi
                            case "$VER" in
                                [0-9]*.[0-9]*) echo "Última versión publicada de SonarScanner: ${VER}" ;;
                                *) VER="" ;;
                            esac

                            if [ -n "$VER" ] && [ ! -x "$HOME/.sonar/sonar-scanner-${VER}/bin/sonar-scanner" ]; then
                                mkdir -p "$HOME/.sonar"
                                if curl -sSfL --max-time 300 -o /tmp/sonar-scanner.zip \
                                     "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${VER}-linux-x64.zip"; then
                                    rm -rf "$HOME/.sonar/sonar-scanner-${VER}-linux-x64" \
                                           "$HOME/.sonar/sonar-scanner-${VER}"
                                    unzip -q -o /tmp/sonar-scanner.zip -d "$HOME/.sonar/"
                                    mv "$HOME/.sonar/sonar-scanner-${VER}-linux-x64" \
                                       "$HOME/.sonar/sonar-scanner-${VER}"
                                else
                                    echo "ADVERTENCIA: no se pudo descargar SonarScanner ${VER}."
                                fi
                                rm -f /tmp/sonar-scanner.zip
                            fi

                            # Sin salida a GitHub o a SonarSource: la versión más
                            # reciente que ya esté en la caché del agente.
                            if [ -z "$VER" ] || [ ! -x "$HOME/.sonar/sonar-scanner-${VER}/bin/sonar-scanner" ]; then
                                VER=$(ls -1d "$HOME"/.sonar/sonar-scanner-*/ 2>/dev/null \
                                      | sed -E 's#.*/sonar-scanner-##; s#/$##' | sort -V | tail -1)
                                [ -n "$VER" ] && echo "Sin acceso a la última versión; se usa la de la caché: ${VER}"
                            fi
                            export PATH="$HOME/.sonar/sonar-scanner-${VER}/bin:$PATH"
                        fi
                        echo "Scanner en uso: $(command -v sonar-scanner || echo 'NINGUNO')"

                        cd "${SRC_DIR}"

                        # Reintentos: el escaneo se pierde por causas transitorias
                        # del servidor con frecuencia observable —un "Socket closed"
                        # a mitad de la subida basta para quedarse sin analisis en
                        # esa corrida—. Un solo intento deja el motor mudo aunque el
                        # codigo este perfectamente analizable.
                        #
                        # NO se usa sonar.branch.name: el análisis de ramas exige
                        # Developer Edition y en Community Build aborta el escaneo
                        # entero ("Validation of project failed"). Para no pisar los
                        # resultados que Actions publica desde la rama de corrección,
                        # el double check escribe en su propio projectKey.
                        # ── Estado del servidor antes de escanear ──────────────────
                        # El build #29 perdió los tres intentos con el mismo error
                        # ("GET /api/server/version failed with HTTP 404"): algo
                        # respondía en el puerto, pero no un SonarQube operativo, y
                        # el log solo decía "el intento no se completó". Ese endpoint
                        # sigue existiendo en la versión más reciente de SonarQube; lo
                        # que lo hace desaparecer es que el servidor no esté en modo
                        # normal, típicamente tras una actualización pendiente de migrar
                        # la base de datos. api/system/status responde en TODOS los
                        # modos y dice exactamente cuál es.
                        rm -f "${WORKSPACE}/.sonar_scan_ok" "${WORKSPACE}/.sonar_server_status" "${WORKSPACE}/.sonar_skip_reason"
                        SQ_STATUS=""
                        SQ_DEADLINE=$(( $(date +%s) + SONAR_WAIT_SECONDS ))
                        while :; do
                            SQ_STATUS=$(curl -s --max-time 20 "${SONAR_HOST_URL_LOCAL}/api/system/status" \
                                | "${WORKSPACE}/tools/jq" -r '.status // empty' 2>/dev/null)
                            case "$SQ_STATUS" in
                                STARTING|RESTARTING|DB_MIGRATION_RUNNING)
                                    if [ "$(date +%s)" -lt "$SQ_DEADLINE" ]; then
                                        echo "SonarQube en estado ${SQ_STATUS}: se espera 15 s..."
                                        sleep 15
                                        continue
                                    fi
                                    ;;
                            esac
                            break
                        done
                        echo "Estado del servidor SonarQube: ${SQ_STATUS:-SIN RESPUESTA VALIDA}"
                        echo "${SQ_STATUS:-SIN_RESPUESTA}" > "${WORKSPACE}/.sonar_server_status"

                        case "$SQ_STATUS" in
                            UP)
                                ;;
                            DB_MIGRATION_NEEDED)
                                echo "ERROR: SonarQube se actualizó y espera la migración de su base de datos."
                                echo "       Hasta completarla solo expone las APIs de mantenimiento, y el"
                                echo "       scanner recibe 404. Solución: abrir http://<host>:9090/setup e"
                                echo "       iniciar la actualización. No se escaneará en esta corrida."
                                ;;
                            "")
                                echo "ERROR: ${SONAR_HOST_URL_LOCAL}/api/system/status no devolvió el estado"
                                echo "       de un SonarQube. Revisar que el contenedor sonarqube esté arriba"
                                echo "       y que esa URL apunte a él. No se escaneará en esta corrida."
                                ;;
                            *)
                                echo "ERROR: SonarQube no está operativo (estado ${SQ_STATUS})."
                                echo "       No se escaneará en esta corrida."
                                ;;
                        esac

                        # Repositorios .NET: el scanner genérico NO analiza C# (solo ve el
                        # Dockerfile y deja unas 16 líneas) y, publicado en un proyecto que ya
                        # tiene un análisis bueno, lo SOBRESCRIBE con un resultado vacío:
                        # LP-back-api pasó de 13.364 líneas y 492 hallazgos a 16 y 0 el
                        # 25-nov-2026. Para estos repos se usa SonarScanner for .NET
                        # (begin, build, end) dentro del contenedor del SDK de .NET, en la
                        # misma red que SonarQube (shared-net). Nunca se usa el genérico.
                        # (grep con [.] y sin barra invertida: choca con el escapado de Groovy.)
                        ES_DOTNET=$(cd "${SRC_DIR}" && find . -maxdepth 6 -type f -not -path './.git/*' -not -path './node_modules/*' 2>/dev/null | grep -iE '[.](sln|csproj)$' | head -1)
                        if [ -n "$ES_DOTNET" ] && [ "$SQ_STATUS" = "UP" ]; then
                            echo "Repositorio .NET detectado (${ES_DOTNET}): análisis con SonarScanner for .NET en contenedor."
                            DN_IMAGE="mcr.microsoft.com/dotnet/sdk:${DOTNET_SDK_VERSION}"
                            DN_RC=99
                            if ! docker image inspect "$DN_IMAGE" >/dev/null 2>&1; then
                                echo "[dotnet] Descargando $DN_IMAGE ..."
                                docker pull "$DN_IMAGE" 2>&1 | tail -2
                            fi
                            # El token va por --env-file (archivo 600, borrado al crear el contenedor):
                            # en argumentos de docker quedaría visible en la lista de procesos.
                            DN_ENV="${WORKSPACE}/tools/dotnet.env"
                            ( umask 077; printf '%s\n' "SONAR_TOKEN=${SONAR_TOKEN}" "SONAR_KEY=${SONAR_PROJECT_KEY}" "SONAR_VERSION=${BUILD_NUMBER}" "SONAR_URL=${SONAR_HOST_URL_LOCAL}" "SONAR_EXCL=devsecops/**,Jenkinsfile,**/.github/**,**/node_modules/**,**/vendor/**,**/.venv/**,**/venv/**,**/site-packages/**,**/__pycache__/**,**/.next/**,**/dist/**,**/coverage/**,**/*.min.js,**/*.min.css" > "$DN_ENV" )
                            CID=$(docker create --network shared-net --memory 4g --memory-swap 4g --env-file "$DN_ENV" "$DN_IMAGE" bash /dotnet_scan.sh 2>&1)
                            rm -f "$DN_ENV"
                            case "$CID" in
                                *[!0-9a-f]*|"")
                                    echo "[dotnet] ERROR al crear el contenedor:"; echo "$CID" | tail -3 ;;
                                *)
                                    # Sin barra final: docker CREA /scan (ver tools/dockerscan.sh).
                                    docker cp "${SRC_DIR}" "$CID:/scan" >/dev/null 2>&1
                                    docker cp "${WORKSPACE}/tools/dotnet_scan.sh" "$CID:/dotnet_scan.sh" >/dev/null 2>&1
                                    docker start -a "$CID" > "${WORKSPACE}/dotnet-scan.log" 2>&1
                                    DN_RC=$?
                                    tail -40 "${WORKSPACE}/dotnet-scan.log"
                                    mkdir -p "${SRC_DIR}/.scannerwork"
                                    docker cp "$CID:/scan/.sonarqube/out/.sonar/report-task.txt" "${SRC_DIR}/.scannerwork/report-task.txt" >/dev/null 2>&1
                                    docker rm -v "$CID" >/dev/null 2>&1
                                    rm -f "${WORKSPACE}/dotnet-scan.log" ;;
                            esac
                            if [ "$DN_RC" = "0" ] && [ -f "${SRC_DIR}/.scannerwork/report-task.txt" ]; then
                                echo "OK" > "${WORKSPACE}/.sonar_scan_ok"
                                echo "SonarQube (.NET): análisis publicado."
                            else
                                case "$DN_RC" in
                                    91) DN_MOTIVO="no se pudo instalar dotnet-sonarscanner (sin acceso a NuGet)" ;;
                                    92) DN_MOTIVO="SonarQube rechazo el inicio del analisis (servidor o token)" ;;
                                    93) DN_MOTIVO="fallo la restauracion de paquetes NuGet del repositorio" ;;
                                    94) DN_MOTIVO="fallo la compilacion del repositorio (el analisis de C# necesita compilar)" ;;
                                    95) DN_MOTIVO="fallo el envio del analisis a SonarQube" ;;
                                    96) DN_MOTIVO="no se encontro ninguna solucion .sln ni proyecto .csproj" ;;
                                    *)  DN_MOTIVO="el contenedor de analisis termino con codigo ${DN_RC}" ;;
                                esac
                                printf '%s' "analisis .NET no completado: ${DN_MOTIVO}" > "${WORKSPACE}/.sonar_skip_reason"
                                echo "ERROR: análisis .NET no completado (${DN_MOTIVO}). No se publica nada en SonarQube."
                            fi
                        fi

                        INTENTO=1
                        # Con el servidor fuera de servicio los reintentos no sirven:
                        # fallarían igual, tres veces, con veinte segundos entre cada una.
                        [ "$SQ_STATUS" = "UP" ] || INTENTO=4
                        [ ! -f "${WORKSPACE}/.sonar_skip_reason" ] || INTENTO=4
                        # Un repo .NET nunca pasa por el scanner genérico (ya se analizó arriba).
                        [ -z "$ES_DOTNET" ] || INTENTO=4
                        while [ "$INTENTO" -le 3 ]; do
                            echo "── SonarQube: intento ${INTENTO} de 3 ──"
                            rm -rf .scannerwork

                            # El token NO va como -Dsonar.token: en la línea de
                            # comandos quedaría visible en la lista de procesos
                            # del agente. SonarScanner lee SONAR_TOKEN del
                            # entorno por sí solo (ya exportado por credentials()).
                            #
                            # devsecops/** se excluye porque en los repos esa carpeta
                            # contiene el código de GitHub Actions, que no se analiza.
                            #
                            # El analizador de JS/TS corre en un proceso Node aparte. En proyectos
                            # grandes (SimonMobility.App.Front, ~144k lineas) necesita >1,3 GB; con
                            # un tope de contenedor insuficiente el kernel lo mata y el scanner falla
                            # con "Connection refused" (gRPC) tras varios minutos. maxspace lo acota
                            # a 3 GB para que quepa en el limite de memoria de Jenkins (6 GB).
                            #
                            # La cobertura no aplica en la empresa (no se ejecutan
                            # pruebas unitarias) y se desactiva en el servidor con
                            # sonar.coverage.exclusions; aquí no se importa nada.
                            sonar-scanner \
                                -Dsonar.projectKey="${SONAR_PROJECT_KEY}" \
                                -Dsonar.projectName="${SONAR_PROJECT_KEY}" \
                                -Dsonar.projectVersion="${BUILD_NUMBER}" \
                                -Dsonar.host.url="${SONAR_HOST_URL_LOCAL}" \
                                -Dsonar.sources=. \
                                -Dsonar.sourceEncoding=UTF-8 \
                                -Dsonar.scm.provider=git \
                                -Dsonar.javascript.node.maxspace=3072 \
                                -Dsonar.exclusions="devsecops/**,Jenkinsfile,**/.github/**,**/node_modules/**,**/vendor/**,**/.venv/**,**/venv/**,**/site-packages/**,**/__pycache__/**,**/.next/**,**/obj/**,**/dist/**,**/target/**,**/build/**,**/*.min.js,**/*.min.css,**/coverage/**,**/*.exe,**/__debug_bin*" \
                                -Dsonar.qualitygate.wait=false 2>&1 | tail -20

                            # report-task.txt solo existe si el escaneo llego al
                            # servidor: es la senal de que ESTA corrida analizo algo.
                            if [ -f .scannerwork/report-task.txt ]; then
                                echo "OK" > "${WORKSPACE}/.sonar_scan_ok"
                                break
                            fi

                            echo "SonarQube: el intento ${INTENTO} no se completó."
                            INTENTO=$((INTENTO + 1))
                            [ "$INTENTO" -le 3 ] && sleep 20
                        done

                        if [ ! -f "${WORKSPACE}/.sonar_scan_ok" ] && [ "$SQ_STATUS" = "UP" ] && [ ! -f "${WORKSPACE}/.sonar_skip_reason" ]; then
                            echo "ERROR: el escaneo de SonarQube no se completó tras 3 intentos."
                        fi
                        exit 0
                    '''
                }
            }
        }

        stage('SonarQube · Consolidación y quality gate') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        set +e
                        # Espera a que el Compute Engine procese el análisis.
                        #
                        # El bucle se limita por TIEMPO y no por número de vueltas:
                        # cuando el servidor va lento cada consulta puede tardar
                        # decenas de segundos, así que "60 intentos" no acota nada
                        # (en el build #11 se tradujo en 18 minutos de espera).
                        # --max-time acota además cada consulta individual.
                        TASK_FILE="${SRC_DIR}/.scannerwork/report-task.txt"
                        CE_STATUS="NO_TASK"
                        DEADLINE=$(( $(date +%s) + SONAR_WAIT_SECONDS ))

                        if [ -f "$TASK_FILE" ]; then
                            TASK_URL=$(grep ceTaskUrl "$TASK_FILE" | cut -d'=' -f2-)
                            I=0
                            while [ "$(date +%s)" -lt "$DEADLINE" ]; do
                                I=$((I + 1))
                                CE_STATUS=$(curl -sf --max-time 20 -u "${SONAR_TOKEN}:" "$TASK_URL" \
                                    | "${WORKSPACE}/tools/jq" -r '.task.status' 2>/dev/null)
                                REMAIN=$(( DEADLINE - $(date +%s) ))
                                echo "[intento $I · quedan ${REMAIN}s] SonarQube: ${CE_STATUS:-SIN_RESPUESTA}"
                                case "$CE_STATUS" in SUCCESS|FAILED|CANCELED) break ;; esac
                                sleep 5
                            done
                        fi

                        # Solo un SUCCESS del Compute Engine autoriza a consultar la
                        # API. Sin esto, una tarea que sigue IN_PROGRESS deja pasar
                        # un reporte de 0 hallazgos que se lee como "código limpio".
                        if [ "$CE_STATUS" != "SUCCESS" ]; then
                            echo "SonarQube: el análisis no terminó de procesarse (estado: ${CE_STATUS})."
                            echo "No se consultarán resultados: se marcará como NO EVALUADO."
                            rm -f "${WORKSPACE}/.sonar_scan_ok"
                        fi

                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_SonarQube_${DOC_CODE}"

                        # Si el escaneo de esta corrida no se completó, la API de
                        # SonarQube seguiría devolviendo el ÚLTIMO análisis exitoso
                        # —de días atrás— y el reporte lo presentaría como si fuera
                        # de este commit. Se corta aquí para no publicar datos
                        # obsoletos como evidencia del build actual.
                        if [ ! -f "${WORKSPACE}/.sonar_scan_ok" ]; then
                            echo "SonarQube: sin análisis válido en esta corrida."
                            echo "Se OMITE la descarga para no reportar datos de un análisis anterior."
                            # El motivo distingue un servidor caído o a medio actualizar
                            # de un análisis que el Compute Engine no llegó a procesar.
                            SQ_SERVER=$(cat "${WORKSPACE}/.sonar_server_status" 2>/dev/null)
                            if [ -s "${WORKSPACE}/.sonar_skip_reason" ]; then
                                MOTIVO="$(cat "${WORKSPACE}/.sonar_skip_reason")"
                            elif [ -n "$SQ_SERVER" ] && [ "$SQ_SERVER" != "UP" ]; then
                                MOTIVO="el servidor SonarQube no estaba operativo, estado: ${SQ_SERVER}"
                            else
                                MOTIVO="estado del Compute Engine: ${CE_STATUS}"
                            fi
                            printf '%s%s%s' \
                                '{"projectKey":"","sonarUrl":"","measures":{},"issues":[],"hotspots":[],"qualityGate":{},"scanError":"El analisis de SonarQube no se completo en esta ejecucion (' \
                                "${MOTIVO}" \
                                '). No hay datos atribuibles a este commit; la ausencia de hallazgos NO significa que el codigo este limpio."}' \
                                > "${OUT}/${REPO_NAME}_SonarQube_Report_${DOC_CODE}.json"
                        fi

                        cd "${WORKSPACE}/devsecops_tools"
                        if [ -f "${WORKSPACE}/.sonar_scan_ok" ]; then
                            python3 sonarqube_to_pdf_report.py \
                                --mode api \
                                --sonar-url "${SONAR_HOST_URL_LOCAL}" \
                                --token "${SONAR_TOKEN}" \
                                --project-key "${SONAR_PROJECT_KEY}" \
                                --json-out "${OUT}/${REPO_NAME}_SonarQube_Report_${DOC_CODE}.json" \
                                --pdf-out "${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Reports_${DOC_CODE}/${REPO_NAME}_SonarQube_Quality_Analysis_${DOC_CODE}.pdf" \
                                --repo "${REPO_NAME}" --branch "${BRANCH_NAME}" \
                                --build "${BUILD_NUMBER}" --commit "${COMMIT_SHA}" \
                                --repo-url "${REPO_URL}"
                        else
                            python3 sonarqube_to_pdf_report.py \
                                --mode file \
                                --json-in "${OUT}/${REPO_NAME}_SonarQube_Report_${DOC_CODE}.json" \
                                --pdf-out "${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Reports_${DOC_CODE}/${REPO_NAME}_SonarQube_Quality_Analysis_${DOC_CODE}.pdf" \
                                --repo "${REPO_NAME}" --branch "${BRANCH_NAME}" \
                                --build "${BUILD_NUMBER}" --commit "${COMMIT_SHA}" \
                                --repo-url "${REPO_URL}"
                        fi
                        exit 0
                    '''
                    script { summarize('SonarQube') }
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 11 · QUALITY GATE CONSOLIDADO (tabla CVSSv3 institucional)
        // ═══════════════════════════════════════════════════════════════════
        stage('Quality Gate consolidado') {
            steps {
                script {
                    def status = sh(script: '''
                        cd "${WORKSPACE}/devsecops_tools"
                        python3 quality_gate_consolidator.py \
                            --reports-dir "${WORKSPACE}/${REPORT_DIR}" \
                            --repo "${REPO_NAME}" \
                            --branch "${BRANCH_NAME}" \
                            --build "${BUILD_NUMBER}" \
                            --commit "${COMMIT_SHA}" \
                            --repo-url "${REPO_URL}" \
                            --workdir "${SRC_DIR}" \
                            --json-out "${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Reports_${DOC_CODE}/${REPO_NAME}_Quality_Gate_${DOC_CODE}.json" \
                            --fail-on-block
                    ''', returnStatus: true)

                    if (status != 0) {
                        unstable('Quality Gate consolidado: se excedieron umbrales CVSSv3 institucionales.')
                    } else {
                        echo 'Quality Gate consolidado: APROBADO.'
                    }
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 12 · REPORTES PDF (uno por motor)
        //
        // La entrega son ocho PDF y nada más. No hay reporte consolidado — el
        // veredicto agregado lo emite el Quality Gate de la etapa anterior, en
        // el log y en su JSON — ni documento de detalle: los campos que superan
        // los 300 caracteres se recortan en el PDF y su contenido íntegro queda
        // en el JSON y el SARIF nativos de cada motor, que se archivan en esta
        // misma ejecución.
        // ═══════════════════════════════════════════════════════════════════
        stage('Generación de reportes PDF') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        cd "${WORKSPACE}/devsecops_tools"
                        python3 batch_generate_reports.py \
                            --reports-dir "${WORKSPACE}/${REPORT_DIR}" \
                            --repo "${REPO_NAME}" \
                            --branch "${BRANCH_NAME}" \
                            --build "${BUILD_NUMBER}" \
                            --commit "${COMMIT_SHA}" \
                            --repo-url "${REPO_URL}" \
                            --workdir "${SRC_DIR}"
                    '''
                }
            }
        }

        // ═══════════════════════════════════════════════════════════════════
        // 13 · LIMPIEZA — solo queda el árbol de reportes
        // ═══════════════════════════════════════════════════════════════════
        stage('Limpieza de artefactos auxiliares') {
            steps {
                sh '''
                    set +e
                    cd "${WORKSPACE}"

                    # Artefactos intermedios que no forman parte de la entrega.
                    rm -rf src devsecops_tools tools
                    rm -f  gitleaks-raw.json checkov-raw.json *.tar.gz *.zip
                    rm -f  "${REPORT_DIR}"/RESUMEN_ANÁLISIS.html
                    rm -rf "${REPORT_DIR}"/sonarqube/conf
                    find "${REPORT_DIR}" -name "*.tmp" -o -name "*.log" -delete 2>/dev/null

                    # Cualquier archivo que no sea json/html/sarif/pdf sobra.
                    find "${REPORT_DIR}" -type f \
                        ! -name "*.json" ! -name "*.html" \
                        ! -name "*.sarif" ! -name "*.pdf" -delete 2>/dev/null

                    find "${REPORT_DIR}" -type d -empty -delete 2>/dev/null

                    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                    echo "  ENTREGABLE FINAL"
                    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                    find "${REPORT_DIR}" -type f | sort
                    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                    exit 0
                '''
            }
        }
    }

    post {
        always {
            // env.REPORT_DIR explícito: en post{} la variable puede no estar en
            // el binding de Groovy si el pipeline abortó antes del primer stage.
            script {
                def dir = env.REPORT_DIR ?: '*_Cybersecurity_Reports_*'
                archiveArtifacts artifacts: "${dir}/**/*",
                                 allowEmptyArchive: true,
                                 fingerprint: false
            }
        }
        success {
            echo "Análisis completado — ${env.REPO_NAME} · rama ${params.BRANCH_NAME} · build #${env.BUILD_NUMBER}"
        }
        unstable {
            echo "Análisis completado CON HALLAZGOS que exceden los umbrales institucionales."
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// FUNCIÓN AUXILIAR — resumen de hallazgos por motor en el log
//
// Cada motor imprime el mismo formato de resumen tras su escaneo, usando el
// mismo parser que alimenta los PDF y el Quality Gate: los números del log, del
// PDF y del veredicto final provienen siempre de la misma fuente.
// ═══════════════════════════════════════════════════════════════════════════════
void summarize(String toolName) {
    sh """
        set +e
        cd "\${WORKSPACE}/devsecops_tools"
        python3 - <<'PYEOF'
import os, sys
sys.path.insert(0, os.getcwd())
from sm_findings_loader import load_all
from sm_report_style import SEV_LABEL_ES, SEV_ORDER

base   = os.path.join(os.environ['WORKSPACE'], os.environ['REPORT_DIR'])
repo   = os.environ['REPO_NAME']
target = "${toolName}"

results = load_all(
    base, repo,
    branch_name=os.environ.get('BRANCH_NAME', ''),
    build_number=os.environ.get('BUILD_NUMBER', '0'),
    commit_sha=os.environ.get('COMMIT_SHA', ''),
    workdir=os.path.join(os.environ['WORKSPACE'], 'src'),
)
entry = next((r for r in results if r['tool'] == target), None)

bar = '=' * 66
print()
print(bar)
print(f"  RESUMEN DE HALLAZGOS — {target}")
print(bar)
if entry is None:
    print("  Herramienta no registrada en el cargador.")
elif entry['error']:
    print(f"  NO EVALUADO: {entry['error']}")
    print("  La ausencia de hallazgos NO equivale a ausencia de riesgo.")
else:
    c = entry['counts']
    for sev in SEV_ORDER:
        if c[sev]:
            print(f"  {SEV_LABEL_ES[sev]:<16} {c[sev]:>5}")
    print(f"  {'TOTAL':<16} {entry['total']:>5}")
    if entry['total']:
        print('-' * 66)
        print("  Principales hallazgos:")
        # severity_homologada la fija load_all con el mapeo PROPIO de cada
        # herramienta, que es el mismo con el que se calcularon los conteos de
        # arriba. Usar la homologación genérica aquí hacía que el listado
        # contradijera a su propia tabla: SonarQube resumía "ALTA 34" y a
        # continuación etiquetaba esos mismos hallazgos como CRÍTICA.
        def sev_de(f):
            return f.get('severity_homologada') or 'UNKNOWN'

        ordered = sorted(entry['findings'],
                         key=lambda f: SEV_ORDER.index(sev_de(f)))
        for f in ordered[:10]:
            print(f"    [{SEV_LABEL_ES[sev_de(f)]:<12}] {str(f.get('rule',''))[:46]:<46} "
                  f"{str(f.get('location',''))[:40]}")
        if entry['total'] > 10:
            print(f"    ... y {entry['total'] - 10} hallazgo(s) más en el reporte completo.")
    else:
        print("  Sin hallazgos.")
print(bar)
print()
PYEOF
        exit 0
    """
}

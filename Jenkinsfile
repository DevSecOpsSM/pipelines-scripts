// ═══════════════════════════════════════════════════════════════════════════════
// PIPELINE DEVSECOPS — DOUBLE CHECK POST-MERGE · CIBERSEGURIDAD SIMÓN MOVILIDAD
// ═══════════════════════════════════════════════════════════════════════════════
//
// Gemelo del pipeline de GitHub Actions (repositorio pipelines-centrales).
// Actions valida el Pull Request; esta pipeline revalida sobre `main` después
// del merge y emite la evidencia formal de deuda técnica.
//
// OCHO MOTORES:
//   Semgrep · Gitleaks · Trivy · OWASP Dependency-Check
//   KICS · Checkov · Hadolint · SonarQube
//
// Este archivo está pensado para PEGARSE directamente en el campo "Pipeline
// script" de una tarea de Jenkins. Todo recurso externo (scripts de reporte,
// logo, plantillas) se descarga en tiempo de ejecución desde el repositorio
// central de scripts, por lo que NO requiere archivos en el repo escaneado.
//
// SALIDA (artefactos de Jenkins):
//   {REPO}_Cybersecurity_Reports/
//       {REPO}_KICS/              json · html · sarif
//       {REPO}_Dependency_Check/  json · html · sarif
//       {REPO}_Trivy/             json · html · sarif
//       {REPO}_Checkov/           json · sarif
//       {REPO}_Gitleaks/          json · sarif
//       {REPO}_Hadolint/          json · sarif
//       {REPO}_Semgrep/           json · sarif
//       {REPO}_SonarQube/         json
//       {REPO}_Reports/           9 PDF (8 por motor + consolidado)
//
// CODIFICACIÓN DE DOCUMENTOS:
//   SM-CYBER-{REPO_NAME}-{MOTOR}-{BUILD_NUMBER}
//
// EXCLUSIONES (aplicadas de forma homogénea en los ocho motores):
//   devsecops/ · Jenkinsfile · .github/workflows/ · el propio directorio de
//   reportes · node_modules · vendor · .venv · dist · build · target · .git
//   Esto evita que la pipeline se reporte a sí misma dentro de los resultados.
// ═══════════════════════════════════════════════════════════════════════════════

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
        DC_VERSION        = '11.1.0'
        SONAR_SCANNER_VER = '6.2.1.4610'
        JQ_VERSION        = 'jq-1.7.1'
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
                    env.REPORT_DIR = "${env.REPO_NAME}_Cybersecurity_Reports"
                    env.SRC_DIR    = "${WORKSPACE}/src"

                    echo "Repositorio : ${env.REPO_NAME}"
                    echo "Rama        : ${params.BRANCH_NAME}"
                    echo "Reportes    : ${env.REPORT_DIR}"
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
                    env.COMMIT_SHA = sh(
                        script: "cd '${env.SRC_DIR}' && git rev-parse HEAD",
                        returnStdout: true).trim()
                    echo "Commit      : ${env.COMMIT_SHA}"
                }

                // Estructura de salida completa
                sh '''
                    set -e
                    for TOOL in KICS Dependency_Check Trivy Checkov Gitleaks \
                                Hadolint Semgrep SonarQube Reports; do
                        mkdir -p "${REPORT_DIR}/${REPO_NAME}_${TOOL}"
                    done
                    mkdir -p tools
                    echo "Estructura de reportes creada."
                '''

                // Utilidades del pipeline
                sh '''
                    set -e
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
                        echo "Instalando Semgrep ${SEMGREP_VERSION}..."
                        python3 -m pip install --quiet --break-system-packages \
                            "semgrep==${SEMGREP_VERSION}" 2>/dev/null || \
                        python3 -m pip install --quiet "semgrep==${SEMGREP_VERSION}"

                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Semgrep"
                        cd "${SRC_DIR}"

                        # Mismos rulesets que sec-sast.yml en GitHub Actions.
                        semgrep scan \
                            --config p/owasp-top-ten \
                            --config p/secrets \
                            --config p/ci \
                            --config p/golang \
                            --config p/gosec \
                            --config p/security-audit \
                            --config p/r2c-security-audit \
                            --config p/insecure-transport \
                            --exclude=devsecops \
                            --exclude=Jenkinsfile \
                            --exclude=.github \
                            --exclude=.git \
                            --exclude=node_modules \
                            --exclude=vendor \
                            --exclude=.venv \
                            --exclude=venv \
                            --exclude=dist \
                            --exclude=build \
                            --exclude=target \
                            --exclude='*.min.js' \
                            --exclude='*.min.css' \
                            --json --output "${OUT}/${REPO_NAME}_Semgrep_Report.json" \
                            --timeout 300 --max-memory 4000 . 2>&1 | tail -20

                        # SARIF para consumo por IA / automatización
                        semgrep scan \
                            --config p/owasp-top-ten --config p/secrets --config p/ci \
                            --config p/golang --config p/gosec --config p/security-audit \
                            --config p/r2c-security-audit --config p/insecure-transport \
                            --exclude=devsecops --exclude=Jenkinsfile --exclude=.github \
                            --exclude=.git --exclude=node_modules --exclude=vendor \
                            --exclude=.venv --exclude=venv --exclude=dist \
                            --exclude=build --exclude=target \
                            --sarif --output "${OUT}/${REPO_NAME}_Semgrep_Report.sarif" \
                            --timeout 300 --max-memory 4000 . >/dev/null 2>&1

                        [ -s "${OUT}/${REPO_NAME}_Semgrep_Report.json" ] || \
                            echo '{"results":[],"errors":[],"version":"0"}' \
                            > "${OUT}/${REPO_NAME}_Semgrep_Report.json"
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

                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Gitleaks"
                        RAW="${WORKSPACE}/gitleaks-raw.json"

                        # Sin --no-git: escanea el HISTORIAL COMPLETO. Los secretos
                        # que ya no están en el árbol de trabajo pero siguen en un
                        # commit se conservan y el reporte los marca como
                        # "SOLO EN HISTORIAL" — no se descartan.
                        # --redact evita reimprimir credenciales en claro en el JSON.
                        "${WORKSPACE}/tools/gitleaks" detect \
                            --source "${SRC_DIR}" \
                            --report-format json \
                            --report-path "${RAW}" \
                            --redact \
                            --exit-code 0 2>&1 | tail -10

                        [ -s "${RAW}" ] || echo '[]' > "${RAW}"

                        # Exclusiones institucionales aplicadas al resultado.
                        "${WORKSPACE}/tools/jq" '[ .[] | select(
                              ((.File // "") | startswith("devsecops")   | not)
                          and ((.File // "") != "Jenkinsfile")
                          and ((.File // "") | startswith(".github/workflows") | not)
                          and ((.File // "") | contains("node_modules")  | not)
                          and ((.File // "") | contains("/vendor/")      | not)
                        ) ]' "${RAW}" > "${OUT}/${REPO_NAME}_Gitleaks_Report.json" \
                          || cp "${RAW}" "${OUT}/${REPO_NAME}_Gitleaks_Report.json"

                        # SARIF nativo
                        "${WORKSPACE}/tools/gitleaks" detect \
                            --source "${SRC_DIR}" \
                            --report-format sarif \
                            --report-path "${OUT}/${REPO_NAME}_Gitleaks_Report.sarif" \
                            --redact --exit-code 0 >/dev/null 2>&1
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
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Trivy"
                        docker volume create trivy_db_data >/dev/null 2>&1

                        # --scanners vuln,secret,misconfig iguala la cobertura de
                        # Actions (antes Jenkins usaba solo vuln y era ciego a
                        # secretos y misconfiguración detectados por Trivy).
                        run_trivy() {
                            FORMAT="$1"; OUTFILE="$2"; EXTRA="$3"
                            docker run --rm \
                                -v trivy_db_data:/root/.cache/trivy \
                                -v "${SRC_DIR}:/scan:ro" \
                                -v "${OUT}:/out" \
                                "aquasec/trivy:${TRIVY_VERSION}" \
                                fs /scan \
                                --scanners vuln,secret,misconfig \
                                --severity CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN \
                                --skip-dirs "/scan/devsecops" \
                                --skip-dirs "/scan/.github" \
                                --skip-dirs "/scan/node_modules" \
                                --skip-dirs "/scan/vendor" \
                                --skip-dirs "/scan/.venv" \
                                --skip-dirs "/scan/dist" \
                                --skip-dirs "/scan/build" \
                                --skip-dirs "/scan/target" \
                                --skip-files "/scan/Jenkinsfile" \
                                --format "${FORMAT}" ${EXTRA} \
                                --output "/out/${OUTFILE}" \
                                --timeout 15m 2>&1 | tail -5
                        }

                        run_trivy json  "${REPO_NAME}_Trivy_Report.json"  ""
                        run_trivy sarif "${REPO_NAME}_Trivy_Report.sarif" ""

                        # HTML nativo con la plantilla oficial de Aqua.
                        curl -sSL -o "${WORKSPACE}/tools/trivy-html.tpl" \
                            https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/html.tpl
                        docker run --rm \
                            -v trivy_db_data:/root/.cache/trivy \
                            -v "${SRC_DIR}:/scan:ro" \
                            -v "${OUT}:/out" \
                            -v "${WORKSPACE}/tools/trivy-html.tpl:/tpl/html.tpl:ro" \
                            "aquasec/trivy:${TRIVY_VERSION}" \
                            fs /scan --scanners vuln,secret,misconfig \
                            --skip-dirs "/scan/devsecops" --skip-dirs "/scan/.github" \
                            --skip-dirs "/scan/node_modules" --skip-dirs "/scan/vendor" \
                            --skip-files "/scan/Jenkinsfile" \
                            --format template --template "@/tpl/html.tpl" \
                            --output "/out/${REPO_NAME}_Trivy_Report.html" \
                            --timeout 15m >/dev/null 2>&1

                        [ -s "${OUT}/${REPO_NAME}_Trivy_Report.json" ] || \
                            echo '{"Results":[]}' > "${OUT}/${REPO_NAME}_Trivy_Report.json"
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
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Dependency_Check"
                        docker volume create owasp_db_data >/dev/null 2>&1

                        docker run --rm \
                            -v owasp_db_data:/usr/share/dependency-check/data \
                            -v "${SRC_DIR}:/scan:ro" \
                            -v "${OUT}:/out" \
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
                            --failOnCVSS 11 2>&1 | tail -15

                        # Dependency-Check no permite fijar el nombre del archivo.
                        cd "${OUT}"
                        [ -f dependency-check-report.json  ] && mv -f dependency-check-report.json  "${REPO_NAME}_Dependency_Check_Report.json"
                        [ -f dependency-check-report.html  ] && mv -f dependency-check-report.html  "${REPO_NAME}_Dependency_Check_Report.html"
                        [ -f dependency-check-report.sarif ] && mv -f dependency-check-report.sarif "${REPO_NAME}_Dependency_Check_Report.sarif"

                        [ -s "${REPO_NAME}_Dependency_Check_Report.json" ] || \
                            echo '{"dependencies":[]}' > "${REPO_NAME}_Dependency_Check_Report.json"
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
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_KICS"

                        docker run --rm \
                            -v "${SRC_DIR}:/scan:ro" \
                            -v "${OUT}:/out" \
                            "checkmarx/kics:${KICS_VERSION}" \
                            scan --path /scan \
                            --exclude-paths "/scan/devsecops,/scan/Jenkinsfile,/scan/.github,/scan/node_modules,/scan/vendor,/scan/dist,/scan/build,/scan/target" \
                            --report-formats "json,html,sarif" \
                            --output-path /out \
                            --output-name "${REPO_NAME}_KICS_Report" \
                            --ignore-on-exit results 2>&1 | tail -12

                        [ -s "${OUT}/${REPO_NAME}_KICS_Report.json" ] || \
                            echo '{"queries":[],"severity_counters":{}}' \
                            > "${OUT}/${REPO_NAME}_KICS_Report.json"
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
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Checkov"

                        # Sin --framework: se evalúan todos los frameworks que
                        # Checkov detecte (Dockerfile, Kubernetes, secretos,
                        # Terraform si existe). El repositorio escaneado puede o
                        # no traer IaC; Checkov simplemente no reporta lo ausente.
                        docker run --rm \
                            -v "${SRC_DIR}:/scan:ro" \
                            -v "${OUT}:/out" \
                            "bridgecrew/checkov:${CHECKOV_VERSION}" \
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
                            --soft-fail 2>&1 | tail -8

                        cd "${OUT}"
                        [ -f results_json.json  ] && mv -f results_json.json  "${REPO_NAME}_Checkov_Report.json"
                        [ -f results_sarif.sarif ] && mv -f results_sarif.sarif "${REPO_NAME}_Checkov_Report.sarif"

                        [ -s "${REPO_NAME}_Checkov_Report.json" ] || \
                            echo '{"results":{"failed_checks":[],"passed_checks":[]},"summary":{}}' \
                            > "${REPO_NAME}_Checkov_Report.json"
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
                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Hadolint"

                        if [ ! -x tools/hadolint ]; then
                            curl -sSL -o tools/hadolint \
                              "https://github.com/hadolint/hadolint/releases/download/${HADOLINT_VERSION}/hadolint-Linux-x86_64"
                            chmod +x tools/hadolint
                        fi

                        cd "${SRC_DIR}"
                        FILES=$(find . -name "Dockerfile*" \
                            -not -path "./.git/*" \
                            -not -path "./devsecops/*" \
                            -not -path "./.github/*" \
                            -not -path "./node_modules/*" \
                            -not -path "./vendor/*" | sort)

                        if [ -z "$FILES" ]; then
                            echo "Sin Dockerfiles en el repositorio."
                            echo '[]' > "${OUT}/${REPO_NAME}_Hadolint_Report.json"
                            echo '{"version":"2.1.0","runs":[]}' > "${OUT}/${REPO_NAME}_Hadolint_Report.sarif"
                        else
                            echo "Dockerfiles analizados:"; echo "$FILES"
                            "${WORKSPACE}/tools/hadolint" --format json  $FILES \
                                > "${OUT}/${REPO_NAME}_Hadolint_Report.json"  2>/dev/null
                            "${WORKSPACE}/tools/hadolint" --format sarif $FILES \
                                > "${OUT}/${REPO_NAME}_Hadolint_Report.sarif" 2>/dev/null
                            [ -s "${OUT}/${REPO_NAME}_Hadolint_Report.json" ] || \
                                echo '[]' > "${OUT}/${REPO_NAME}_Hadolint_Report.json"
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
                    sh '''
                        set +e
                        if [ ! -d "$HOME/.sonar/sonar-scanner-${SONAR_SCANNER_VER}" ]; then
                            mkdir -p "$HOME/.sonar"
                            curl -sSL -o /tmp/sonar-scanner.zip \
                              "https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-${SONAR_SCANNER_VER}-linux-x64.zip"
                            unzip -q -o /tmp/sonar-scanner.zip -d "$HOME/.sonar/"
                            mv "$HOME/.sonar/sonar-scanner-${SONAR_SCANNER_VER}-linux-x64" \
                               "$HOME/.sonar/sonar-scanner-${SONAR_SCANNER_VER}" 2>/dev/null
                            rm -f /tmp/sonar-scanner.zip
                        fi
                        export PATH="$HOME/.sonar/sonar-scanner-${SONAR_SCANNER_VER}/bin:$PATH"

                        cd "${SRC_DIR}"
                        # sonar.branch.name evita que este double check sobre main
                        # pise los resultados que Actions publica desde la rama de
                        # corrección en el mismo projectKey.
                        sonar-scanner \
                            -Dsonar.projectKey="${REPO_NAME}" \
                            -Dsonar.projectName="${REPO_NAME}" \
                            -Dsonar.projectVersion="${BUILD_NUMBER}" \
                            -Dsonar.branch.name="jenkins-${BRANCH_NAME}" \
                            -Dsonar.host.url="${SONAR_HOST_URL_LOCAL}" \
                            -Dsonar.token="${SONAR_TOKEN}" \
                            -Dsonar.sources=. \
                            -Dsonar.sourceEncoding=UTF-8 \
                            -Dsonar.exclusions="devsecops/**,Jenkinsfile,**/.github/**,**/node_modules/**,**/vendor/**,**/.venv/**,**/dist/**,**/build/**,**/target/**,**/*.min.js,**/*.min.css,**/coverage/**" \
                            -Dsonar.qualitygate.wait=false 2>&1 | tail -20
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
                        TASK_FILE="${SRC_DIR}/.scannerwork/report-task.txt"
                        if [ -f "$TASK_FILE" ]; then
                            TASK_URL=$(grep ceTaskUrl "$TASK_FILE" | cut -d'=' -f2-)
                            for i in $(seq 1 60); do
                                STATUS=$(curl -sf -u "${SONAR_TOKEN}:" "$TASK_URL" \
                                    | "${WORKSPACE}/tools/jq" -r '.task.status' 2>/dev/null)
                                echo "[$i/60] SonarQube: ${STATUS:-PENDING}"
                                case "$STATUS" in SUCCESS|FAILED|CANCELED) break ;; esac
                                sleep 5
                            done
                        fi

                        OUT="${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_SonarQube"
                        cd "${WORKSPACE}/devsecops_tools"
                        python3 sonarqube_to_pdf_report.py \
                            --mode api \
                            --sonar-url "${SONAR_HOST_URL_LOCAL}" \
                            --token "${SONAR_TOKEN}" \
                            --project-key "${REPO_NAME}" \
                            --json-out "${OUT}/${REPO_NAME}_SonarQube_Report.json" \
                            --pdf-out "${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Reports/${REPO_NAME}_SonarQube_Quality_Analysis.pdf" \
                            --repo "${REPO_NAME}" --branch "${BRANCH_NAME}" \
                            --build "${BUILD_NUMBER}" --commit "${COMMIT_SHA}" \
                            --repo-url "${REPO_URL}"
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
                            --json-out "${WORKSPACE}/${REPORT_DIR}/${REPO_NAME}_Reports/${REPO_NAME}_Quality_Gate.json" \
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
        // 12 · REPORTES PDF (8 individuales + consolidado)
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
                def dir = env.REPORT_DIR ?: '*_Cybersecurity_Reports'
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
        ordered = sorted(entry['findings'],
                         key=lambda f: SEV_ORDER.index(
                             __import__('sm_report_style').normalize_severity(
                                 f.get('severity'))))
        for f in ordered[:10]:
            sev = __import__('sm_report_style').normalize_severity(f.get('severity'))
            print(f"    [{SEV_LABEL_ES[sev]:<12}] {str(f.get('rule',''))[:46]:<46} "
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

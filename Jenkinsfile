pipeline {
    agent any
    
    triggers {
        githubPush()
    }
    parameters {
        string(name: 'REPO_URL', defaultValue: 'https://github.com/williamromero-web/devsecops_scripts.documentation.git', description: 'URL de tu repositorio')
        string(name: 'GIT_CREDENTIALS', defaultValue: 'github-token', description: 'ID de la credencial en Jenkins')
        string(name: 'BRANCH_NAME', defaultValue: 'main', description: 'Rama a escanear')
        string(name: 'SCRIPTS_REPO_URL', defaultValue: 'https://github.com/williamromero-web/devsecops_scripts.documentation.git', description: 'URL del repositorio central de scripts')
    }

    environment {
        REPORT_DIR = "devsecops-reports-output"
        SONAR_HOST_URL_LOCAL = "http://sonarqube:9000"
        SONAR_TOKEN = credentials('sonar-token')
        NVD_API_KEY = credentials('NVD-API-Key')
    }

    stages {
        // ==============================================================================
        // 1. PREPARACIÓN Y DETECCIÓN DINÁMICA DE LENGUAJES
        // ==============================================================================
        stage('🧹 Checkout y Detección Dinámica') {
            steps {
                cleanWs()
                script {
                    echo "🚀 Iniciando escaneo profundo (Full History) para: ${params.REPO_URL}"
                    checkout([
                        $class: 'GitSCM',
                        branches: [[name: params.BRANCH_NAME]],
                        doGenerateSubmoduleConfigurations: false,
                        extensions: [
                            [$class: 'CloneOption', depth: 0, noTags: false, reference: '', shallow: false],
                            [$class: 'CleanBeforeCheckout', deleteUntrackedNestedRepositories: true]
                        ],
                        submoduleCfg: [],
                        userRemoteConfigs: [[credentialsId: params.GIT_CREDENTIALS, url: params.REPO_URL]]
                    ])

                    // 🔍 Detección Inteligente de Lenguajes basada en manifiestos
                    env.HAS_GO = (sh(script: 'find . -maxdepth 3 -name "go.mod" | wc -l', returnStdout: true).trim().toInteger() > 0).toString()
                    env.HAS_NODE = (sh(script: 'find . -maxdepth 3 -name "package.json" | wc -l', returnStdout: true).trim().toInteger() > 0).toString()
                    env.HAS_PYTHON = (sh(script: 'find . -maxdepth 3 -name "requirements.txt" -o -name "*.py" | wc -l', returnStdout: true).trim().toInteger() > 0).toString()
                    env.HAS_JAVA = (sh(script: 'find . -maxdepth 3 -name "pom.xml" -o -name "build.gradle" | wc -l', returnStdout: true).trim().toInteger() > 0).toString()
                    env.HAS_CSHARP = (sh(script: 'find . -maxdepth 3 -name "*.csproj" -o -name "*.sln" | wc -l', returnStdout: true).trim().toInteger() > 0).toString()

                    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                    echo " 🧬 MATRIZ DE LENGUAJES DETECTADOS"
                    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                    echo " • Go (Golang)           : ${env.HAS_GO == 'true' ? '✅ SI' : '❌ NO'}"
                    echo " • Node.js (JS/TS/Astro) : ${env.HAS_NODE == 'true' ? '✅ SI' : '❌ NO'}"
                    echo " • Python                : ${env.HAS_PYTHON == 'true' ? '✅ SI' : '❌ NO'}"
                    echo " • Java (Maven/Gradle)   : ${env.HAS_JAVA == 'true' ? '✅ SI' : '❌ NO'}"
                    echo " • C# (.NET)             : ${env.HAS_CSHARP == 'true' ? '✅ SI' : '❌ NO'}"
                    echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                }

                sh "mkdir -p ${REPORT_DIR}/sonarqube ${REPORT_DIR}/security ${REPORT_DIR}/dependency-check ${REPORT_DIR}/govulncheck ${REPORT_DIR}/npm-audit"
                
                sh '''
                echo "📥 Preparando dependencias del pipeline (jq)..."
                curl -sL -o jq https://github.com/jqlang/jq/releases/download/jq-1.7.1/jq-linux-amd64
                chmod +x ./jq
                '''
            }
        }

        // ==============================================================================
        // 2. STAGES CONDICIONALES (Se activan solo si se detecta el lenguaje)
        // ==============================================================================
        
        // --- AUDITORÍA NATIVA GO ---
        stage('🐹 Go Vulnerability Check') {
            when { environment name: 'HAS_GO', value: 'true' }
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                    if [ ! -d "$HOME/go-env/go" ]; then
                        echo "📥 Instalando Go localmente..."
                        curl -sL -o go.tar.gz https://go.dev/dl/go1.22.0.linux-amd64.tar.gz
                        mkdir -p $HOME/go-env
                        tar -C $HOME/go-env -xzf go.tar.gz
                        rm go.tar.gz
                    fi
                    export GOROOT=$HOME/go-env/go
                    export GOPATH=$HOME/go-workspace
                    export PATH=$GOROOT/bin:$GOPATH/bin:$PATH
                    
                    go install golang.org/x/vuln/cmd/govulncheck@latest
                    ABS_REPORT_PATH="$(pwd)/${REPORT_DIR}/govulncheck/results.txt"
                    echo "--- REPORTE DE VULNERABILIDADES GO ---" > "$ABS_REPORT_PATH"
                    
                    find . -name "go.mod" -not -path "*/vendor/*" | while read modfile; do
                        dir=$(dirname "$modfile")
                        echo "🔎 Analizando módulo en: $dir" | tee -a "$ABS_REPORT_PATH"
                        cd "$dir"
                        govulncheck ./... >> "$ABS_REPORT_PATH" 2>&1 || true
                        cd - > /dev/null
                        echo "---------------------------------------" >> "$ABS_REPORT_PATH"
                    done
                    echo "✅ Análisis de Go finalizado."
                    '''
                }
            }
        }

        // --- AUDITORÍA NATIVA JAVASCRIPT / TYPESCRIPT / ASTRO ---
        stage('📦 NPM Vulnerability Check') {
            when { environment name: 'HAS_NODE', value: 'true' }
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                    if [ ! -d "$HOME/node-env" ]; then
                        echo "📥 Instalando Node.js v20 localmente..."
                        curl -sL -o node.tar.gz https://nodejs.org/dist/v20.11.1/node-v20.11.1-linux-x64.tar.gz
                        mkdir -p $HOME/node-env
                        tar -xzf node.tar.gz -C $HOME/node-env --strip-components=1
                        rm node.tar.gz
                    fi
                    export PATH=$HOME/node-env/bin:$PATH
                    ABS_REPORT_PATH="$(pwd)/${REPORT_DIR}/npm-audit/results.txt"
                    echo "--- REPORTE DE VULNERABILIDADES NPM ---" > "$ABS_REPORT_PATH"
                    
                    find . -name "package.json" -not -path "*/node_modules/*" | while read pkgfile; do
                        dir=$(dirname "$pkgfile")
                        echo "🔎 Analizando módulo JS en: $dir" | tee -a "$ABS_REPORT_PATH"
                        cd "$dir"
                        npm install --no-audit --no-fund --ignore-scripts >> /dev/null 2>&1 || true
                        npm audit >> "$ABS_REPORT_PATH" 2>&1 || true
                        cd - > /dev/null
                        echo "---------------------------------------" >> "$ABS_REPORT_PATH"
                    done
                    echo "✅ Análisis de Node/NPM finalizado."
                    '''
                }
            }
        }

        // ==============================================================================
        // 3. STAGES UNIVERSALES (Se ejecutan siempre, soportan múltiples lenguajes)
        // ==============================================================================

        // --- SEGURIDAD DE INFRAESTRUCTURA (KICS) ---
        stage('🏗️ KICS Analysis') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                    echo "⚙️ Ejecutando KICS en contenedor totalmente aislado..."
                    CONTAINER_ID=$(docker create -w /workspace checkmarx/kics:latest scan \
                        -p /workspace/src \
                        --exclude-paths "/workspace/src/devsecops,/workspace/src/Jenkinsfile" \
                        -o /workspace/src/${REPORT_DIR}/security \
                        --output-name kics-report --report-formats html,json)
                    docker cp . $CONTAINER_ID:/workspace/src
                    docker start -a $CONTAINER_ID || true
                    docker cp $CONTAINER_ID:/workspace/src/${REPORT_DIR}/security/kics-report.html ./${REPORT_DIR}/security/ || true
                    docker cp $CONTAINER_ID:/workspace/src/${REPORT_DIR}/security/kics-report.json ./${REPORT_DIR}/security/ || true
                    docker rm -v $CONTAINER_ID
                    '''
                }
            }
        }

        stage('⚖️️ KICS Quality gate check') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script {
                        def jsonPath = "${REPORT_DIR}/security/kics-report.json"
                        def metrics = sh(script: "if [ -s ${jsonPath} ]; then ./jq -r '[(.severity_counters.CRITICAL // 0), (.severity_counters.HIGH // 0), (.severity_counters.MEDIUM // 0), (.severity_counters.LOW // 0), (.severity_counters.INFO // 0)] | join(\" \")' ${jsonPath}; else echo '0 0 0 0 0'; fi", returnStdout: true).trim()
                        
                        def values = metrics.split(" ")
                        def critVulns = values[0].toInteger()
                        def highVulns = values[1].toInteger()
                        def medVulns  = values[2].toInteger()
                        def lowVulns  = values[3].toInteger()
                        def infoVulns = values[4].toInteger()
                        def totalVulns = critVulns + highVulns + medVulns + lowVulns + infoVulns

                        echo """━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
         📊 RESUMEN DE HALLAZGOS KICS (IaC)
        ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
         🔴 CRÍTICAS : ${critVulns}
         🟠 ALTAS    : ${highVulns}
         🟡 MEDIAS   : ${medVulns}
         🟢 BAJAS    : ${lowVulns}
         🔵 INFO     : ${infoVulns}
         ---------------------------------------
         📋 TOTAL    : ${totalVulns}
        ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"""

                        if (critVulns > 0 || highVulns > 0) {
                            unstable("🚨 KICS Quality Gate: Se encontraron vulnerabilidades Críticas (${critVulns}) y Altas (${highVulns}) en la infraestructura.")
                        } else {
                            echo "✅ KICS Quality Gate Aprobado."
                        }
                    }
                }
            }
        }

        // --- SEGURIDAD DE SECRETOS (GITLEAKS - MODO HISTORIAL) ---
        stage('🔑 Gitleaks Analysis') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                    if [ ! -f "gitleaks" ]; then
                        echo "📥 Descargando Gitleaks..."
                        curl -sL -o gitleaks.tar.gz https://github.com/gitleaks/gitleaks/releases/download/v8.18.2/gitleaks_8.18.2_linux_x64.tar.gz
                        tar -xzf gitleaks.tar.gz gitleaks && rm gitleaks.tar.gz
                    fi

                    echo "⚙️ Ejecutando Gitleaks (Modo Historial Completo)..."
                    # Al NO usar --no-git, escanea toda la historia
                    ./gitleaks detect --source="." \
                        --report-path="${REPORT_DIR}/security/gitleaks-raw.json" \
                        --report-format=json || true

                    echo "🧹 Filtrando herramientas DevSecOps..."
                    if [ -s "${REPORT_DIR}/security/gitleaks-raw.json" ]; then
                        ./jq 'map(select((.File | startswith("devsecops") | not) and (.File != "Jenkinsfile")))' \
                        "${REPORT_DIR}/security/gitleaks-raw.json" > "${REPORT_DIR}/security/gitleaks-report.json"
                    else
                        echo "[]" > "${REPORT_DIR}/security/gitleaks-report.json"
                    fi
                    '''
                }
            }
        }

        stage('🛡 Gitleaks Quality gate check') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script {
                        def secretsFound = sh(script: "if [ -s ${REPORT_DIR}/security/gitleaks-report.json ]; then ./jq '. | length' ${REPORT_DIR}/security/gitleaks-report.json; else echo '0'; fi", returnStdout: true).trim()
                        echo "📊 Gitleaks - Secretos detectados: ${secretsFound}"
                        if (secretsFound != "0" && secretsFound.toInteger() > 0) {
                            unstable("🚨 Gitleaks Quality Gate: Se detectaron ${secretsFound} posibles credenciales/secretos expuestos.")
                        } else {
                            echo "✅ Gitleaks Quality Gate Aprobado."
                        }
                    }
                }
            }
        }

        // --- ANÁLISIS DE DEPENDECIAS UNIVERSAL (OWASP SCA) ---
        // Soporta nativamente Go, JS, Java, C#, Python
        stage('📦 OWASP Dependency Check') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                    REPO_NAME=$(basename -s .git ${REPO_URL})
                    echo "🚀 Iniciando OWASP SCA Universal..."
                    docker volume create owasp_db_data || true
                    CONTAINER_ID=$(docker create \
                        --name "owasp_check_${BUILD_NUMBER}" \
                        -v owasp_db_data:/usr/share/dependency-check/data \
                        owasp/dependency-check:latest \
                        --scan /tmp/src \
                        --exclude "/tmp/src/devsecops/**" \
                        --exclude "/tmp/src/Jenkinsfile" \
                        --format HTML --format JSON \
                        --out /tmp \
                        --project "${REPO_NAME}" \
                        --nvdApiKey "${NVD_API_KEY}" \
                        --nvdMaxRetryCount 10 \
                        --nvdApiDelay 4000)

                    docker cp . $CONTAINER_ID:/tmp/src
                    docker start -a $CONTAINER_ID || true
                    
                    mkdir -p ./${REPORT_DIR}/dependency-check
                    docker cp $CONTAINER_ID:/tmp/dependency-check-report.html ./${REPORT_DIR}/dependency-check/ || true
                    docker cp $CONTAINER_ID:/tmp/dependency-check-report.json ./${REPORT_DIR}/dependency-check/ || true
                    docker rm -v $CONTAINER_ID
                    '''
                }
            }
        }

        stage('🚦 OWASP Quality gate check') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script {
                        def jsonPath = "${REPORT_DIR}/dependency-check/dependency-check-report.json"
                        def metrics = sh(script: """
                            if [ -s ${jsonPath} ]; then
                                ./jq -r '
                                    def get_score: .cvssv3.baseScore // .cvssv2.score // 0;
                                    def all_vulns: [.dependencies[]?.vulnerabilities[]?];
                                    [
                                        (.dependencies // [] | length),
                                        ([.dependencies[]? | select(.vulnerabilities != null)] | length),
                                        (all_vulns | length),
                                        (all_vulns | map(get_score | select(. >= 9.0)) | length),
                                        (all_vulns | map(get_score | select(. >= 7.0 and . < 9.0)) | length),
                                        (all_vulns | map(get_score | select(. >= 4.0 and . < 7.0)) | length),
                                        (all_vulns | map(get_score | select(. > 0 and . < 4.0)) | length)
                                    ] | join(" ")' ${jsonPath}
                            else
                                echo "0 0 0 0 0 0 0"
                            fi
                        """, returnStdout: true).trim()

                        def values = metrics.split(" ")
                        def totalDeps  = values[0].toInteger()
                        def vulnDeps   = values[1].toInteger()
                        def totalVulns = values[2].toInteger()
                        def critVulns  = values[3].toInteger()
                        def highVulns  = values[4].toInteger()
                        def medVulns   = values[5].toInteger()
                        def lowVulns   = values[6].toInteger()

                        echo """━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
         📦 RESUMEN DE DEPENDENCIAS (OWASP SCA)
        ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
         📦 Dependencias Escaneadas : ${totalDeps}
         ⚠️  Dependencias Vulnerables: ${vulnDeps}
         ---------------------------------------
         🔴 Críticas (≥9.0) : ${critVulns}
         🟠 Altas    (≥7.0) : ${highVulns}
         🟡 Medias   (≥4.0) : ${medVulns}
         🟢 Bajas    (<4.0) : ${lowVulns}
         ---------------------------------------
         📋 Total Vulnerabilidades  : ${totalVulns}
        ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"""

                        def vulnsAboveThreshold = critVulns + highVulns + medVulns
                        if (vulnsAboveThreshold > 0) {
                            unstable("🚨 OWASP Quality Gate: Se encontraron ${vulnsAboveThreshold} vulnerabilidades con riesgo CVSS >= 4.0 (Medias, Altas o Críticas).")
                        } else {
                            echo "✅ OWASP Quality Gate Aprobado."
                        }
                    }
                }
            }
        }

        // --- 4.5 ANÁLISIS UNIVERSAL CON TRIVY (SCA & OS) ---
        stage('🚀 Trivy Security Scan') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        echo "🚀 Iniciando Trivy SCA Universal..."
                        
                        # 1. Creamos un volumen para la base de datos de Trivy (igual que en OWASP)
                        # Esto acelera drásticamente los escaneos futuros
                        docker volume create trivy_db_data || true
                        
                        # 2. Creamos el contenedor aislado con la imagen oficial
                        CONTAINER_ID=$(docker create \
                            --name "trivy_check_${BUILD_NUMBER}" \
                            -v trivy_db_data:/root/.cache/trivy \
                            aquasec/trivy:latest \
                            fs /tmp/src \
                            --scanners vuln \
                            --skip-dirs "/tmp/src/devsecops" \
                            --skip-files "/tmp/src/Jenkinsfile" \
                            --format json \
                            --output /tmp/trivy-report.json)

                        # 3. Copiamos el código fuente, ejecutamos y extraemos el reporte
                        docker cp . $CONTAINER_ID:/tmp/src
                        docker start -a $CONTAINER_ID || true
                        
                        mkdir -p ./${REPORT_DIR}/security
                        docker cp $CONTAINER_ID:/tmp/trivy-report.json ./${REPORT_DIR}/security/ || true
                        
                        docker rm -v $CONTAINER_ID
                    '''
                }
            }
        }

        stage('📋 Trivy Quality gate check') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script {
                        def jsonPath = "${REPORT_DIR}/security/trivy-report.json"
                        
                        // 1. Extracción de métricas con jq adaptado a la estructura de Trivy
                        def metrics = sh(script: """
                            if [ -s ${jsonPath} ]; then
                                ./jq -r '
                                    if .Results then 
                                        [.Results[] | .Vulnerabilities[]?] | 
                                        {
                                            CRITICAL: (map(select(.Severity == "CRITICAL")) | length),
                                            HIGH: (map(select(.Severity == "HIGH")) | length),
                                            MEDIUM: (map(select(.Severity == "MEDIUM")) | length),
                                            LOW: (map(select(.Severity == "LOW" or .Severity == "UNKNOWN")) | length)
                                        } | "\\(.CRITICAL) \\(.HIGH) \\(.MEDIUM) \\(.LOW)"
                                    else 
                                        "0 0 0 0" 
                                    end' ${jsonPath}
                            else
                                echo "0 0 0 0"
                            fi
                        """, returnStdout: true).trim()

                        // 2. Asignación de variables
                        def values = metrics.split(" ")
                        def critVulns = values[0].toInteger()
                        def highVulns = values[1].toInteger()
                        def medVulns  = values[2].toInteger()
                        def lowVulns  = values[3].toInteger()
                        def totalVulns = critVulns + highVulns + medVulns + lowVulns

                        // 3. Print limpio en consola
                        echo """━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
         🛡️ RESUMEN DE SEGURIDAD TRIVY
        ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
         🔴 CRÍTICAS : ${critVulns}
         🟠 ALTAS    : ${highVulns}
         🟡 MEDIAS   : ${medVulns}
         🟢 BAJAS    : ${lowVulns}
         ---------------------------------------
         📋 TOTAL    : ${totalVulns}
        ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"""

                        // 4. Regla del Quality Gate (Falla si hay Medias, Altas o Críticas)
                        def vulnsAboveThreshold = critVulns + highVulns + medVulns
                        if (vulnsAboveThreshold > 0) {
                            unstable("🚨 Trivy Quality Gate: Se encontraron ${vulnsAboveThreshold} vulnerabilidades con riesgo Medio, Alto o Crítico.")
                        } else {
                            echo "✅ Trivy Quality Gate Aprobado."
                        }
                    }
                }
            }
        }
        
        // --- SEGURIDAD DE INFRAESTRUCTURA AVANZADA (CHECKOV) ---
        stage('⚙️️ Checkov IaC Scan') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                    echo "⚙️ Ejecutando Checkov en contenedor totalmente aislado..."
                    
                    # Creamos el contenedor con la imagen oficial de Bridgecrew
                    CONTAINER_ID=$(docker create -w /workspace bridgecrew/checkov:latest \
                        --directory /workspace/src \
                        --skip-path /workspace/src/devsecops \
                        --skip-path /workspace/src/Jenkinsfile \
                        --output json)
                    
                    docker cp . $CONTAINER_ID:/workspace/src
                    
                    # Checkov imprime el JSON en la consola, lo redirigimos a un archivo temporal
                    docker start -a $CONTAINER_ID > checkov-raw.json || true
                    
                    mkdir -p ./${REPORT_DIR}/security
                    
                    # Filtramos la salida cruda para asegurar que guardamos un JSON válido
                    # (Docker a veces imprime avisos antes del JSON, esto limpia el archivo)
                    sed -n '/^[{\\[]/,$p' checkov-raw.json > ./${REPORT_DIR}/security/checkov-report.json || true
                    
                    docker rm -v $CONTAINER_ID
                    '''
                }
            }
        }

        stage('💡️ Checkov Quality gate check') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    script {
                        def jsonPath = "${REPORT_DIR}/security/checkov-report.json"
                        
                        // Checkov puede devolver un Objeto (si analiza 1 framework) o un Array (si analiza varios como Terraform + Docker)
                        // Este script de jq es dinámico para sumar los fallos sin importar la estructura
                        def metrics = sh(script: """
                            if [ -s ${jsonPath} ]; then
                                ./jq -r '
                                    if type=="array" then 
                                        [.[].summary.failed] | add 
                                    elif type=="object" and .summary then 
                                        .summary.failed 
                                    else 
                                        0 
                                    end' ${jsonPath}
                            else
                                echo "0"
                            fi
                        """, returnStdout: true).trim()

                        def failedChecks = (metrics == "null" || metrics == "") ? 0 : metrics.toInteger()

                        echo """━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
         📊 RESUMEN DE HALLAZGOS CHECKOV (IaC)
        ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
         ❌ Controles Fallidos : ${failedChecks}
         ---------------------------------------
         💡 Archivo generado   : checkov-report.json
        ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"""

                        if (failedChecks > 0) {
                            unstable("🚨 Checkov Quality Gate: Se encontraron ${failedChecks} configuraciones inseguras de infraestructura.")
                        } else {
                            echo "✅ Checkov Quality Gate Aprobado."
                        }
                    }
                }
            }
        }

        // --- SONARQUBE SCAN UNIVERSAL ---
        stage('🎯 SonarQube Scan') {
            steps {
                sh '''
                    if [ ! -d "$HOME/.sonar/sonar-scanner" ]; then
                        echo "📥 Descargando Sonar Scanner..."
                        mkdir -p $HOME/.sonar
                        curl -sL -o sonar-scanner-cli.zip https://binaries.sonarsource.com/Distribution/sonar-scanner-cli/sonar-scanner-cli-5.0.1.3006-linux.zip
                        unzip -q sonar-scanner-cli.zip
                        mv sonar-scanner-5.0.1.3006-linux $HOME/.sonar/sonar-scanner
                        rm sonar-scanner-cli.zip
                    fi
                    export PATH="$PATH:$HOME/.sonar/sonar-scanner/bin"
                    REPO_NAME=$(basename -s .git ${REPO_URL})
                    
                    sonar-scanner \
                        -Dsonar.projectKey=${REPO_NAME} \
                        -Dsonar.projectName="${REPO_NAME}" \
                        -Dsonar.projectVersion=${BUILD_NUMBER} \
                        -Dsonar.host.url="${SONAR_HOST_URL_LOCAL}" \
                        -Dsonar.token="${SONAR_TOKEN}" \
                        -Dsonar.sources=. \
                        -Dsonar.exclusions="devsecops/**,Jenkinsfile,${REPORT_DIR}/**" \
                        -Dsonar.sourceEncoding=UTF-8
                '''
            }
        }

        stage('⏳ SonarQube Quality Gate Check') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        if [ ! -f ".scannerwork/report-task.txt" ]; then
                            echo "❌ Error: Archivo report-task.txt no encontrado."
                            exit 1
                        fi
                        TASK_URL=$(grep ceTaskUrl .scannerwork/report-task.txt | cut -d '=' -f 2-)
                        STATUS="PENDING"
                        while [ "$STATUS" != "SUCCESS" ] && [ "$STATUS" != "FAILED" ] && [ "$STATUS" != "CANCELED" ]; do
                            sleep 5
                            RESPONSE=$(curl -s -u "${SONAR_TOKEN}:" "$TASK_URL")
                            STATUS=$(echo $RESPONSE | ./jq -r '.task.status')
                        done
                        ANALYSIS_ID=$(curl -s -u "${SONAR_TOKEN}:" "$TASK_URL" | ./jq -r '.task.analysisId')
                        QG_URL="${SONAR_HOST_URL_LOCAL}/api/qualitygates/project_status?analysisId=${ANALYSIS_ID}"
                        QG_STATUS=$(curl -s -u "${SONAR_TOKEN}:" "$QG_URL" | ./jq -r '.projectStatus.status')
                        
                        echo "📊 Estado Final SonarQube: $QG_STATUS"
                        if [ "$QG_STATUS" != "OK" ]; then
                            exit 1
                        fi
                    '''
                }
            }
        }

        // ==============================================================================
        // 4. REPORTING FINAL (CENTRALIZADO)
        // ==============================================================================
        stage('🗂 Generación de Reportes PDF') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    
                    dir('devsecops_tools') {
                        script {
                            echo "📥 Descargando repositorio central de scripts DevSecOps..."
                            git branch: 'main', credentialsId: params.GIT_CREDENTIALS, url: params.SCRIPTS_REPO_URL
                        }
                    }

                    sh '''
                        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                        echo " ORQUESTANDO REPORTES PDF (HERRAMIENTAS CENTRALIZADAS)"
                        echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
                        
                        python3 -m pip install reportlab Pillow --quiet --break-system-packages
                        
                        # Damos permisos a todos los scripts recién descargados
                        chmod +x devsecops_tools/*.py
                        
                        cd devsecops_tools/
                        REPO_NAME=$(basename -s .git ${REPO_URL})
                        
                        # 1. Ejecutamos el orquestador actual (para Trivy, KICS, OWASP, Sonar, Gitleaks)
                        python3 batch_generate_reports.py "../${REPORT_DIR}" "${SONAR_HOST_URL_LOCAL}" "${SONAR_TOKEN}" "${REPO_NAME}" || true
                        
                        # 2. 🚀 NUEVO: Ejecutamos el generador de PDF de Checkov
                        echo "📄 Generando PDF de Checkov..."
                        if [ -s "../${REPORT_DIR}/security/checkov-report.json" ]; then
                            python3 checkov_to_pdf_report.py \
                                "../${REPORT_DIR}/security/checkov-report.json" \
                                "../${REPORT_DIR}/security/Checkov_Analisis_IaC.pdf" \
                                "Logo_Simon_Ultimo.png" || true
                        else
                            echo "⊘ Checkov: JSON no encontrado o vacío, omitiendo PDF."
                        fi
                        
                        cd ../
                    '''
                }
            }
        }

        stage('📄 Generar docx hallazgos de SonarQube') {
            steps {
                catchError(buildResult: 'SUCCESS', stageResult: 'UNSTABLE') {
                    sh '''
                        REPO_NAME=$(basename -s .git ${REPO_URL})
                        if [ ! -d "jdk-21" ]; then
                            echo "📥 Descargando Java 21 para compatibilidad con CNES..."
                            curl -sL -o openjdk21.tar.gz https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.2%2B13/OpenJDK21U-jdk_x64_linux_hotspot_21.0.2_13.tar.gz
                            mkdir -p jdk-21
                            tar -xzf openjdk21.tar.gz -C jdk-21 --strip-components=1
                            rm openjdk21.tar.gz
                        fi
                        JAVA_21_BIN="$(pwd)/jdk-21/bin/java"
            
                        echo "📥 Descargando CNES Report v5.0.3..."
                        if [ ! -f "cnes-report.jar" ]; then
                            curl -sL -o cnes-report.jar https://github.com/cnescatlab/sonar-cnes-report/releases/download/5.0.3/sonar-cnes-report-5.0.3.jar
                        fi
            
                        echo "⚙️ Generando reporte PDF con Java 21..."
                        $JAVA_21_BIN -jar cnes-report.jar \
                            -s ${SONAR_HOST_URL_LOCAL} \
                            -t ${SONAR_TOKEN} \
                            -p ${REPO_NAME} \
                            -o "${REPORT_DIR}/sonarqube" \
                            -f pdf
                    '''
                }
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: "${REPORT_DIR}/**/*", allowEmptyArchive: true
        }
    }
}
#!/bin/sh
# Trivy · SCA (vulnerabilidades de dependencias). Los secretos los cubre Gitleaks y
# la configuración KICS/Hadolint/Checkov: Trivy se limita a lo que mejor hace.
. "$(dirname "$0")/lib.sh"
sm_begin Trivy || exit 0

SKIP=""
for d in devsecops .github node_modules vendor .venv venv dist build target; do
    SKIP="$SKIP --skip-dirs /scan/$d"
done
# La base de datos de vulnerabilidades se cachea en un volumen (los volúmenes sí
# funcionan con el Docker del host); sin él cada corrida baja ~60 MB.
export DS_FLAGS="-v sm_trivy_cache:/root/.cache"
# shellcheck disable=SC2086
docker_scan "aquasec/trivy:${TRIVY_VERSION}" "$W" /out fs /scan --no-progress --scanners vuln \
    --severity CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN $SKIP --skip-files /scan/Jenkinsfile \
    --format json --output /out/trivy.json --timeout 15m 2>&1 | tail -6

# El SARIF se deriva del mismo JSON: ambos describen exactamente el mismo análisis.
if [ -s "$W/trivy.json" ]; then
    cp "$W/trivy.json" "$SRC_DIR/.sm_trivy.json"
    docker_scan "aquasec/trivy:${TRIVY_VERSION}" "$W" /out convert --format sarif \
        --output /out/trivy.sarif /scan/.sm_trivy.json 2>&1 | tail -3
    rm -f "$SRC_DIR/.sm_trivy.json"
fi
unset DS_FLAGS
sm_publish json "$W/trivy.json"
sm_publish sarif "$W/trivy.sarif"
SM_FAIL_REASON="Trivy no produjo resultados (¿sin acceso a la base de datos de vulnerabilidades?)"
sm_end
exit 0

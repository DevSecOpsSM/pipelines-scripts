#!/bin/sh
# Checkov · cumplimiento de seguridad de Terraform (solo si hay .tf).
# Dockerfile y Kubernetes los cubren KICS y Hadolint; los secretos, Gitleaks.
. "$(dirname "$0")/lib.sh"
sm_begin Checkov "el repositorio no tiene Terraform (.tf)" || exit 0

docker_scan "bridgecrew/checkov:${CHECKOV_VERSION}" "$W" /out \
    --directory /scan --framework terraform \
    --skip-path devsecops --skip-path .github --skip-path node_modules --skip-path vendor \
    --output json --output sarif --output-file-path /out --soft-fail 2>&1 | tail -8
sm_publish json "$W/results_json.json"
sm_publish sarif "$W/results_sarif.sarif"
SM_FAIL_REASON="Checkov no produjo reporte"
sm_end
exit 0

#!/bin/sh
# Checkov · cumplimiento de seguridad de Terraform (solo si hay .tf).
# Dockerfile y Kubernetes los cubren KICS y Hadolint; los secretos, Gitleaks.
. "$(dirname "$0")/lib.sh"
sm_begin Checkov "el repositorio no tiene Terraform (.tf)" || exit 0

docker_scan "bridgecrew/checkov:${CHECKOV_VERSION}" "$W" /out \
    --directory /scan --framework terraform \
    --skip-path devsecops --skip-path .github --skip-path node_modules --skip-path vendor \
    --output json --output sarif --output-file-path /out --soft-fail 2>&1 | tail -8
# Checkov carga solo el .checkov.yaml/.checkov.yml del repo. Si ese archivo es inválido (p. ej. sangría
# mezclada) aborta sin reporte: se reintenta sobre la copia del código en el contenedor (el repo no se
# toca) sin esos archivos, para que el motor no quede ciego por un error de configuración ajeno.
if [ ! -s "$W/results_json.json" ]; then
    sm_log "ADVERTENCIA: Checkov no produjo reporte; reintento ignorando .checkov.y*ml del repo"
    DS_FLAGS="--entrypoint sh" docker_scan "bridgecrew/checkov:${CHECKOV_VERSION}" "$W" /out \
        -c 'rm -f /scan/.checkov.yaml /scan/.checkov.yml; exec checkov --directory /scan --framework terraform \
            --skip-path devsecops --skip-path .github --skip-path node_modules --skip-path vendor \
            --output json --output sarif --output-file-path /out --soft-fail' 2>&1 | tail -8
fi
sm_publish json "$W/results_json.json"
sm_publish sarif "$W/results_sarif.sarif"
SM_FAIL_REASON="Checkov no produjo reporte"
sm_end
exit 0

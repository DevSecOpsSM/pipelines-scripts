#!/bin/sh
# TFLint · linter de Terraform (solo si hay .tf). Complementa a Checkov.
. "$(dirname "$0")/lib.sh"
sm_begin Tflint "el repositorio no tiene Terraform (.tf)" || exit 0

IMG="ghcr.io/terraform-linters/tflint:${TFLINT_VERSION}"
export DS_FLAGS="--entrypoint sh"
docker_scan "$IMG" "$W" /out -c 'cd /scan && tflint --recursive --format json --minimum-failure-severity=error > /out/tflint.json 2>/out/err.log; tflint --recursive --format sarif > /out/tflint.sarif 2>/dev/null; exit 0' 2>&1 | tail -6
unset DS_FLAGS
sm_publish json "$W/tflint.json"
sm_publish sarif "$W/tflint.sarif"
SM_FAIL_REASON="TFLint no produjo reporte"
sm_end
exit 0

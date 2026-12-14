#!/bin/sh
# Lista los motores que aplican al repositorio (lo mismo que decide el modo "auto").
# Uso: detect.sh   (requiere SRC_DIR, OUT_BASE, REPO_NAME, DOC_CODE como los scanners)
. "$(dirname "$0")/lib.sh"
for K in Semgrep Gitleaks Trivy SonarQube Dependency_Check Govulncheck KICS Hadolint Checkov Tflint; do
    if sm_engine_selected "$K"; then echo "$K: SI"; else echo "$K: no aplica"; fi
done

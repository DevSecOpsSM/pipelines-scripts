#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════
# tools/run_local.sh — Corre el MISMO pipeline de Jenkins/Actions en tu equipo.
#
#   tools/run_local.sh <ruta-del-repo> [build] [motores] [salida]
#     build    número de ejecución (por defecto 1)
#     motores  "auto" (por defecto) o lista: semgrep,gitleaks,trivy,...
#     salida   carpeta donde queda {REPO}_Cybersecurity_Reports_{CODE} (por defecto ./salida-local)
#
# Requisitos: Docker en ejecución, python3 (reportlab, Pillow, openpyxl), curl, jq o internet.
# SonarQube corre solo si defines SONAR_HOST_URL y SONAR_TOKEN (nunca en la línea de comandos).
# El repo NO se modifica: se trabaja sobre una copia temporal.
# ═══════════════════════════════════════════════════════════════════════════
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
REPO_PATH="${1:?uso: run_local.sh <ruta-del-repo> [build] [motores] [salida]}"
BUILD="${2:-1}"; ENGINES="${3:-auto}"; OUT_PARENT="${4:-./salida-local}"

# Git Bash en Windows: sin conversión de rutas en los argumentos de docker y rutas C:/...
export MSYS2_ARG_CONV_EXCL="*"; unset MSYS_NO_PATHCONV
winpath() { if (cd "$1" && pwd -W) >/dev/null 2>&1; then (cd "$1" && pwd -W); else (cd "$1" && pwd); fi; }

REPO_NAME="$(basename "$REPO_PATH")"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
# Windows: "python3" suele ser un atajo de la Tienda que no funciona; se usa "python".
if ! python3 -c 'import sys' >/dev/null 2>&1 && command -v python >/dev/null 2>&1; then
    mkdir -p "$TMP/shim"; printf '#!/bin/sh\nexec python "$@"\n' > "$TMP/shim/python3"
    chmod +x "$TMP/shim/python3"; export PATH="$TMP/shim:$PATH"
fi
echo "Copiando $REPO_NAME a un directorio temporal..."
mkdir -p "$TMP/src" && cp -a "$REPO_PATH/." "$TMP/src/"
mkdir -p "$OUT_PARENT"

sh "$HERE/scanners/install_deps.sh" >/dev/null 2>&1
DOC_CODE="$(sh "$HERE/scanners/run_code.sh" "$REPO_NAME" "$BUILD")"
export SRC_DIR="$(winpath "$TMP/src")" REPO_NAME DOC_CODE SM_ENGINES="$ENGINES"
export OUT_BASE="$(winpath "$OUT_PARENT")/${REPO_NAME}_Cybersecurity_Reports_${DOC_CODE}"
export WORK_DIR="$(winpath "$TMP")/work"
export BUILD_NUMBER="$BUILD" BRANCH_NAME="$(git -C "$REPO_PATH" rev-parse --abbrev-ref HEAD 2>/dev/null || echo local)"
export COMMIT_SHA="$(git -C "$REPO_PATH" rev-parse HEAD 2>/dev/null || true)"
export REPO_URL="$(git -C "$REPO_PATH" remote get-url origin 2>/dev/null || true)"
mkdir -p "$OUT_BASE" "$WORK_DIR"
echo "Código de la ejecución: $DOC_CODE · motores: $ENGINES"

for S in semgrep gitleaks trivy dependency_check govulncheck kics checkov tflint hadolint; do
    sh "$HERE/scanners/run_${S}.sh"
done
if [ -n "${SONAR_HOST_URL:-}" ] && [ -n "${SONAR_TOKEN:-}" ]; then
    sh "$HERE/scanners/run_sonarqube.sh"
else
    echo "SonarQube omitido (sin SONAR_HOST_URL/SONAR_TOKEN)."
    mkdir -p "$OUT_BASE/.run"
    printf 'SonarQube\tskipped\tcorrida local sin servidor SonarQube\n' > "$OUT_BASE/.run/SonarQube.tsv"
fi
sh "$HERE/scanners/finalize.sh"; RC=$?
echo "Salida: $OUT_BASE  (veredicto del gate: $([ $RC -eq 0 ] && echo APROBADO || echo BLOQUEADO))"

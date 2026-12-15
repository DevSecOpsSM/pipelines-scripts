#!/bin/sh
# GitHub Actions: exporta al job las variables del contrato de scanners/lib.sh.
# Uso (tras hacer checkout del repo en ./src y de pipelines-scripts en ./pipelines-scripts):
#     sh pipelines-scripts/scanners/gh_env.sh
# El número de ejecución es github.run_number: todos los jobs del mismo run calculan el
# MISMO código (CYBER-{SIGLAS}-{N}), así que las carpetas parciales encajan al consolidar.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
: "${GITHUB_ENV:?solo para GitHub Actions}" "${GITHUB_WORKSPACE:?}" "${GITHUB_REPOSITORY:?}"
REPO_NAME="${GITHUB_REPOSITORY#*/}"
BUILD="${GITHUB_RUN_NUMBER:-0}"
DOC_CODE="$(sh "$ROOT/scanners/run_code.sh" "$REPO_NAME" "$BUILD")"
[ -n "$DOC_CODE" ] || { echo "::error::no se pudo calcular el código de la ejecución"; exit 1; }
OUT_BASE="$GITHUB_WORKSPACE/out/${REPO_NAME}_Cybersecurity_Reports_${DOC_CODE}"
mkdir -p "$OUT_BASE"
{
    echo "SRC_DIR=$GITHUB_WORKSPACE/src"
    echo "REPO_NAME=$REPO_NAME"
    echo "DOC_CODE=$DOC_CODE"
    echo "OUT_BASE=$OUT_BASE"
    echo "WORK_DIR=$GITHUB_WORKSPACE/.sm_work"
    echo "BUILD_NUMBER=$BUILD"
    echo "BRANCH_NAME=${GITHUB_HEAD_REF:-$GITHUB_REF_NAME}"
    echo "COMMIT_SHA=${SM_COMMIT:-$GITHUB_SHA}"
    echo "SM_NVD_SEED_REPO=ghcr.io/$(printf %s "${GITHUB_REPOSITORY_OWNER:-${GITHUB_REPOSITORY%%/*}}" | tr A-Z a-z)/nvd-seed"
    echo "REPO_URL=${GITHUB_SERVER_URL:-https://github.com}/$GITHUB_REPOSITORY"
} >> "$GITHUB_ENV"
echo "Código de la ejecución: $DOC_CODE"

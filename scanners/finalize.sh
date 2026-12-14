#!/bin/sh
# Cierre común de Jenkins y GitHub Actions. Con los JSON de los motores ya en su
# carpeta: genera los PDF, el Quality Gate (JSON + resumen), el Excel y deja el
# árbol final limpio. Termina con 1 si el gate bloquea (el pipeline decide qué hacer)
# y con 0 si aprueba; los fallos de PDF/Excel nunca cambian ese código.
#
# Variables: SRC_DIR OUT_BASE REPO_NAME DOC_CODE BRANCH_NAME BUILD_NUMBER COMMIT_SHA REPO_URL
#            GATE_SUMMARY_MD (opcional: ruta del resumen en Markdown)
ROOT="$(cd "$(dirname "$0")/.." && { pwd -W 2>/dev/null || pwd; })"
: "${OUT_BASE:?}" "${REPO_NAME:?}" "${DOC_CODE:?}" "${SRC_DIR:?}"
BUILD="${BUILD_NUMBER:-0}"
# Forma --opcion=valor: un valor vacío (p. ej. sin commit) no desaparece al dividir palabras.
COMMON="--repo=$REPO_NAME --branch=${BRANCH_NAME:-} --build=$BUILD --commit=${COMMIT_SHA:-} --repo-url=${REPO_URL:-}"

echo "── PDF por motor ──"
# shellcheck disable=SC2086
python3 "$ROOT/reports/batch_generate_reports.py" --reports-dir "$OUT_BASE" $COMMON --workdir "$SRC_DIR"

echo "── Quality Gate consolidado ──"
SUMMARY=""; [ -z "${GATE_SUMMARY_MD:-}" ] || SUMMARY="--summary-out $GATE_SUMMARY_MD"
# shellcheck disable=SC2086
python3 "$ROOT/gate/quality_gate_consolidator.py" --reports-dir "$OUT_BASE" $COMMON \
    --workdir "$SRC_DIR" --json-out "$OUT_BASE/${REPO_NAME}_Quality_Gate_${DOC_CODE}.json" \
    $SUMMARY --fail-on-block
GATE_RC=$?

echo "── Excel de hallazgos ──"
# shellcheck disable=SC2086
python3 "$ROOT/excel/generate_excel.py" --reports-dir "$OUT_BASE" $COMMON --workdir "$SRC_DIR"

# Solo queda la entrega: json, sarif, pdf, xlsx. El manifiesto y los temporales sobran.
rm -rf "$OUT_BASE/.run"
find "$OUT_BASE" -type f ! -name '*.json' ! -name '*.sarif' ! -name '*.pdf' ! -name '*.xlsx' -delete 2>/dev/null
find "$OUT_BASE" -type d -empty -delete 2>/dev/null
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  ENTREGABLE FINAL"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
( cd "$(dirname "$OUT_BASE")" && find "$(basename "$OUT_BASE")" -type f | sort )
exit "$GATE_RC"

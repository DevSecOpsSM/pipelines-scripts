#!/bin/sh
# Un motor en un job de GitHub Actions: ejecuta el scanner y muestra el mismo resumen
# de hallazgos que Jenkins en el log. Uso: engine_job.sh run_semgrep.sh Semgrep
# (requiere haber ejecutado antes gh_env.sh)
D="$(cd "$(dirname "$0")" && pwd)"
sh "$D/$1"
sh "$D/install_deps.sh" >/dev/null 2>&1
python3 "$D/../gate/summarize_engine.py" --reports-dir "$OUT_BASE" --repo "$REPO_NAME" \
    --build "$BUILD_NUMBER" --branch "$BRANCH_NAME" --commit "$COMMIT_SHA" \
    --workdir "$SRC_DIR" --tool "$2"
exit 0

#!/bin/sh
# Gitleaks · secretos en el HISTORIAL completo, con la configuración central.
. "$(dirname "$0")/lib.sh"
sm_begin Gitleaks || exit 0

# Config efectiva = reglas por defecto + .gitleaks.toml del repo (solo puede AÑADIR)
# + allowlists centrales (config/gitleaks.toml). El consumidor no puede quitar cobertura.
EFFECTIVE="$W/gitleaks-effective.toml"
if python3 "$SM_ROOT/config/gitleaks_compose_config.py" \
      --central "$SM_ROOT/config/gitleaks.toml" --consumer "$SRC_DIR/.gitleaks.toml" \
      --output "$EFFECTIVE" >/dev/null 2>&1 && [ -s "$EFFECTIVE" ]; then
    cp "$EFFECTIVE" "$SRC_DIR/.sm_gitleaks.toml"
else
    cp "$SM_ROOT/config/gitleaks.toml" "$SRC_DIR/.sm_gitleaks.toml"
fi

# git dentro del contenedor rechaza un repo de otro usuario ("dubious ownership").
export DS_FLAGS="-e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=*"
# Archivos de más de GL_MAXMB MB (logs, volcados, binarios) se omiten: Gitleaks los carga enteros en
# memoria y un repo con logs de 40-58 MB en el historial lo dejaba sin reporte (OOM / >30 min).
GL_MAXMB="${SM_GITLEAKS_MAX_MB:-10}"
IMG="zricethezav/gitleaks:v${GITLEAKS_VERSION}"
# Sin --redact: el reporte debe decir qué credencial rotar. El JSON y el SARIF del
# artefacto contienen el secreto en claro; el Excel NUNCA lo copia.
docker_scan "$IMG" "$W" /out detect --source /scan --config /scan/.sm_gitleaks.toml \
    --max-target-megabytes "$GL_MAXMB" --report-format json --report-path /out/gl.json --exit-code 0 2>&1 | tail -6
docker_scan "$IMG" "$W" /out detect --source /scan --config /scan/.sm_gitleaks.toml \
    --max-target-megabytes "$GL_MAXMB" --report-format sarif --report-path /out/gl.sarif --exit-code 0 >/dev/null 2>&1
unset DS_FLAGS
rm -f "$SRC_DIR/.sm_gitleaks.toml"

if [ -s "$W/gl.json" ]; then
    # Exclusiones institucionales (código de Actions, dependencias).
    "$JQ" '[ .[] | select(
          ((.File // "") | startswith("devsecops") | not)
      and ((.File // "") != "Jenkinsfile")
      and ((.File // "") | startswith(".github/workflows") | not)
      and ((.File // "") | contains("node_modules") | not)
      and ((.File // "") | contains("/vendor/") | not)) ]' "$W/gl.json" > "$W/gl.filtered.json" \
      && mv "$W/gl.filtered.json" "$W/gl.json"
fi
sm_publish json "$W/gl.json"
sm_publish sarif "$W/gl.sarif"
SM_FAIL_REASON="Gitleaks no produjo reporte"
sm_end
exit 0

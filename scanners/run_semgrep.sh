#!/bin/sh
# Semgrep · SAST. Un solo pase produce JSON y SARIF.
. "$(dirname "$0")/lib.sh"
sm_begin Semgrep || exit 0

# Reglas: seguridad por lenguaje + OWASP. No se incluyen p/secrets (lo cubre
# Gitleaks), p/ci (workflows; no se analizan) ni p/r2c-security-audit (duplica
# p/security-audit). p/jwt cubre la validación de tokens.
RULES="--config p/owasp-top-ten --config p/security-audit --config p/insecure-transport \
 --config p/golang --config p/gosec --config p/typescript --config p/javascript \
 --config p/react --config p/nodejs --config p/python --config p/java --config p/csharp \
 --config p/jwt"

# Código de aplicación solamente: sin dependencias, artefactos de build ni pruebas
# (el 88 % de los avisos de bypass-tls venía de archivos de prueba).
EXCL=""
for d in $SM_EXCL_DIRS test tests __tests__ testdata mocks __mocks__ fixtures e2e; do
    EXCL="$EXCL --exclude=$d"
done
EXCL="$EXCL --exclude=Jenkinsfile --exclude=*.min.js --exclude=*.min.css \
 --exclude=*_test.go --exclude=*.test.ts --exclude=*.test.tsx --exclude=*.test.js \
 --exclude=*.spec.ts --exclude=*.spec.tsx --exclude=*.spec.js --exclude=*Tests.cs"

set -f   # los patrones --exclude=*.x deben llegar literales a Semgrep
# shellcheck disable=SC2086
docker_scan "semgrep/semgrep:${SEMGREP_VERSION}" "$W" /out \
    semgrep scan $RULES $EXCL --metrics=off \
    --json-output "/out/semgrep.json" --sarif-output "/out/semgrep.sarif" \
    --timeout 300 --max-memory 4000 /scan 2>&1 | tail -12
set +f

# Autorización por middleware (.security/authz.yml): los hallazgos que el middleware
# declarado y verificado cubre siguen en el JSON (clave covered_by_middleware) pero
# no cuentan. Sin declaración, o si no verifica, todo cuenta (fail-closed).
if [ -s "$W/semgrep.json" ] && [ -f "$SRC_DIR/.security/authz.yml" ]; then
    mkdir -p "$SRC_DIR/.sm_tmp"
    cp "$SM_ROOT/config/semgrep_authz.py" "$SRC_DIR/.sm_tmp/" && cp "$W/semgrep.json" "$SRC_DIR/.sm_tmp/raw.json"
    DS_FLAGS="" docker_scan "semgrep/semgrep:${SEMGREP_VERSION}" "$W/authz" /out \
        sh -c 'pip install -q pyyaml >/dev/null 2>&1; cd /scan && python3 .sm_tmp/semgrep_authz.py --declaration .security/authz.yml --semgrep-raw .sm_tmp/raw.json --output /out/authz.json --target . --exclude=.git --exclude=node_modules --exclude=vendor' 2>&1 | tail -6
    rm -rf "$SRC_DIR/.sm_tmp"
    if [ -s "$W/authz/authz.json" ]; then
        "$JQ" --slurpfile a "$W/authz/authz.json" '
            ($a[0].covered_findings // []) as $c
            | ($c | map({(.check_id + "|" + .path + "|" + ((.line // 0) | tostring)): true}) | add // {}) as $k
            | .covered_by_middleware = [ .results[] | select($k[(.check_id + "|" + .path + "|" + ((.start.line // 0) | tostring))]) ]
            | .results = [ .results[] | select(($k[(.check_id + "|" + .path + "|" + ((.start.line // 0) | tostring))]) | not) ]
        ' "$W/semgrep.json" > "$W/semgrep.filtered.json" && mv "$W/semgrep.filtered.json" "$W/semgrep.json"
    fi
fi

sm_publish json "$W/semgrep.json"
sm_publish sarif "$W/semgrep.sarif"
SM_FAIL_REASON="Semgrep no pudo ejecutarse; el análisis SAST no se realizó en esta corrida"
sm_end
exit 0

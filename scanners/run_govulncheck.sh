#!/bin/sh
# govulncheck · vulnerabilidades de dependencias Go que el código REALMENTE alcanza
# (cruza la base de Go con el grafo de llamadas). Un módulo por go.mod.
#
# Módulos privados: exportar GO_PRIVATE_TOKEN (token con lectura) y GOPRIVATE
# (p. ej. github.com/Simon-Movilidad/*). Sin ellos, los repos que dependen de un
# módulo privado quedan NO EVALUADO con el motivo explícito.
. "$(dirname "$0")/lib.sh"
sm_begin Govulncheck "el repositorio no contiene módulos Go (go.mod)" || exit 0

ENVFILE="$WORK_DIR/govuln.env"
( umask 077; : > "$ENVFILE"
  [ -z "${GOPRIVATE:-}" ] || printf 'GOPRIVATE=%s\n' "$GOPRIVATE" >> "$ENVFILE"
  [ -z "${GO_PRIVATE_TOKEN:-}" ] || printf 'GO_PRIVATE_TOKEN=%s\n' "$GO_PRIVATE_TOKEN" >> "$ENVFILE" )

cat > "$SRC_DIR/.sm_govuln.sh" <<'INNER'
#!/bin/sh
# govulncheck se compila con la misma versión de Go que pide cada módulo (go.mod):
# con un Go más viejo falla con "package requires newer Go version".
export CGO_ENABLED=0 GOFLAGS=-mod=mod GONOSUMDB="${GOPRIVATE:-}"
if [ -n "${GO_PRIVATE_TOKEN:-}" ]; then
    git config --global url."https://x-access-token:${GO_PRIVATE_TOKEN}@github.com/".insteadOf "https://github.com/"
fi
LOCALV=$(GOTOOLCHAIN=local go env GOVERSION | sed 's/^go//')
: > /out/govulncheck.json; N=0; FAIL=0
for MOD in $(cd /scan && find . -name go.mod -not -path '*/vendor/*' -not -path '*/node_modules/*' \
              -not -path './devsecops/*' | sed 's#/go.mod##'); do
    N=$((N+1))
    REQ=$(awk '$1=="toolchain"{t=$2} $1=="go"{g=$2} END{if (t!="") print t; else print g}' "/scan/$MOD/go.mod" | tr -d '\r' | sed 's/^go//')
    case "$REQ" in *.*.*) ;; *.*) REQ="$REQ.0" ;; *) REQ="$LOCALV" ;; esac
    HIGH=$(printf '%s\n%s\n' "$LOCALV" "$REQ" | sort -V | tail -1)
    [ "$HIGH" = "$LOCALV" ] && export GOTOOLCHAIN=local || export GOTOOLCHAIN="go$HIGH"
    BIN="/tmp/gobin/$HIGH"; mkdir -p "$BIN"
    echo "[govulncheck] módulo $MOD (go $HIGH)"
    if [ ! -x "$BIN/govulncheck" ]; then
        GOBIN="$BIN" go install golang.org/x/vuln/cmd/govulncheck@__VER__ >/tmp/install.log 2>&1 \
            || { tail -8 /tmp/install.log; FAIL=$((FAIL+1)); continue; }
    fi
    # Paquetes generados que no se versionan (p. ej. docs de swag init): sin ellos Go no puede
    # cargar el módulo. Se crea un stub vacío SOLO para poder analizar y se borra al terminar.
    MODPATH=$(awk '$1=="module"{print $2}' "/scan/$MOD/go.mod" | tr -d '\r')
    TRY=0; OK=0
    while [ "$TRY" -lt 4 ]; do
        TRY=$((TRY+1))
        if ( cd "/scan/$MOD" && "$BIN/govulncheck" -format json ./... > /tmp/gv.json 2>/tmp/err.log ); then OK=1; break; fi
        MISS=$(sed -n "s#.*package \(${MODPATH}/[^ ]*\) is not in std.*#\1#p" /tmp/err.log | sort -u)
        [ -n "$MISS" ] || break
        for P in $MISS; do
            REL=${P#"$MODPATH"/}; D="/scan/$MOD/$REL"
            [ -e "$D" ] && continue
            mkdir -p "$D"; NAME=$(basename "$REL")
            { echo "package $NAME"
              [ "$NAME" != docs ] || printf 'var SwaggerInfo = &struct {\n\tTitle, Description, Version, Host, BasePath string\n\tSchemes []string\n}{}\n'
            } > "$D/zz_sm_stub.go"
            echo "$D" >> /tmp/stubs.list
            echo "[govulncheck] ADVERTENCIA: falta el paquete generado $P (no está versionado); se usa un stub vacío solo para poder analizar"
        done
    done
    if [ "$OK" != 1 ]; then FAIL=$((FAIL+1)); tail -15 /tmp/err.log; continue; fi
    cat /tmp/gv.json >> /out/govulncheck.json
    ( cd "/scan/$MOD" && "$BIN/govulncheck" -format sarif ./... > "/out/mod$N.sarif" 2>/dev/null )
done
[ ! -f /tmp/stubs.list ] || while read -r d; do rm -rf "$d"; done < /tmp/stubs.list
echo "$N" > /out/modules.count; echo "$FAIL" > /out/modules.failed
INNER
sed -i "s#__VER__#${GOVULNCHECK_VERSION}#" "$SRC_DIR/.sm_govuln.sh"

DS_FLAGS="--env-file $ENVFILE -v sm_gomod:/go/pkg/mod -v sm_gocache:/root/.cache" \
SCAN_MEM=4g docker_scan "$GO_IMAGE" "$W" /out sh /scan/.sm_govuln.sh 2>&1 | tail -40
rm -f "$SRC_DIR/.sm_govuln.sh" "$ENVFILE"

N=$(cat "$W/modules.count" 2>/dev/null || echo 0); F=$(cat "$W/modules.failed" 2>/dev/null || echo 0)
if [ -s "$W/govulncheck.json" ] && [ "$F" -lt "$N" ]; then
    sm_publish json "$W/govulncheck.json"
    # SARIF: se unen las ejecuciones de cada módulo en un solo documento.
    if ls "$W"/mod*.sarif >/dev/null 2>&1; then
        "$JQ" -s '{version: "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", runs: [ .[].runs[]? ]}' \
            "$W"/mod*.sarif > "$W/govulncheck.sarif" 2>/dev/null && sm_publish sarif "$W/govulncheck.sarif"
    fi
    [ "$F" -eq 0 ] || sm_log "ADVERTENCIA: $F de $N módulos no se pudieron analizar (¿módulo privado sin token?)"
fi
SM_FAIL_REASON="govulncheck no pudo analizar ningún módulo Go (dependencias privadas sin GO_PRIVATE_TOKEN o sin acceso al proxy de Go)"
sm_end
exit 0

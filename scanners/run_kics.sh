#!/bin/sh
# KICS · IaC (Dockerfile, docker-compose, Kubernetes, Helm, Terraform).
. "$(dirname "$0")/lib.sh"
sm_begin KICS "no hay Dockerfile, docker-compose, Kubernetes ni Terraform" || exit 0

# KICS reconoce el Dockerfile por el nombre EXACTO (Dockerfile, Dockerfile.*, *.dockerfile).
# Un archivo "dockerfile" en minúsculas (o Containerfile) se escaneaba con 0 archivos y
# salía "sin hallazgos". Se hace una copia temporal con extensión .dockerfile, se escanea
# y al final se vuelve a poner el nombre original en los reportes y se borra la copia.
SMK_MAP="$W/kics-copies.map"; : > "$SMK_MAP"
sm_dockerfiles | while IFS= read -r f; do
    case "$(basename "$f")" in Dockerfile|Dockerfile.*|*.dockerfile) continue ;; esac
    cp "$SRC_DIR/$f" "$SRC_DIR/$f.sm.dockerfile" && printf '%s\n' "$f" >> "$SMK_MAP"
done

EXC="/scan/devsecops,/scan/Jenkinsfile,/scan/.github,/scan/node_modules,/scan/vendor,/scan/dist,/scan/build,/scan/target"
# KICS no escribe el JSON cuando se piden los tres formatos a la vez: el JSON va en
# una invocación propia; el SARIF en otra.
docker_scan "checkmarx/kics:${KICS_VERSION}" "$W" /out scan --path /scan \
    --exclude-paths "$EXC" --report-formats json --output-path /out \
    --output-name kics-report --ignore-on-exit results 2>&1 | tail -8
docker_scan "checkmarx/kics:${KICS_VERSION}" "$W" /out scan --path /scan \
    --exclude-paths "$EXC" --report-formats sarif --output-path /out \
    --output-name kics-report --ignore-on-exit results >/dev/null 2>&1

while IFS= read -r f; do
    [ -n "$f" ] || continue
    rm -f "$SRC_DIR/$f.sm.dockerfile"
    esc=$(printf '%s' "${f#./}" | sed 's/[][\.*^$/&#]/\\&/g')
    for r in "$W/kics-report.json" "$W/kics-report.sarif"; do
        [ -s "$r" ] && sed -i "s#${esc}\.sm\.dockerfile#${esc}#g" "$r"
    done
done < "$SMK_MAP"

# El ruido de higiene de esquema de OpenAPI (patrón/longitud máxima sin definir, códigos
# de respuesta faltantes, propiedades no únicas...) era ~90 % de los hallazgos de KICS
# (2.518 en un solo servicio Go con swagger generado) y no es riesgo explotable: se
# descarta del JSON y del SARIF para que los umbrales midan seguridad. Las consultas de
# OpenAPI sobre autenticación (Basic auth, seguridad global sin definir, API key en la
# operación...) se conservan. La lista es un regex configurable.
DROP_RE="${KICS_OPENAPI_DROP_REGEX:-^(Pattern Undefined|Maximum Length Undefined|Property Not Unique|Response Code Missing|Object Without Required Property|Numeric Schema Without|Default Response Undefined|Type Has Invalid Keyword|Array Without Maximum Number of Items|Template Path With No|Path Parameter With No|Array Items Has No Type|Response on operations that should have a body|Additional Properties)}"
if [ -s "$W/kics-report.json" ]; then
    "$JQ" -r --arg re "$DROP_RE" '[.queries[]? | select(.platform == "OpenAPI" and (.query_name | test($re))) | .query_id] | unique | .[]' \
        "$W/kics-report.json" > "$W/kics-dropped.ids"
    "$JQ" --arg re "$DROP_RE" '
        .queries = [ .queries[]? | select( ((.platform // "") != "OpenAPI") or ((.query_name // "") | test($re) | not) ) ]
        | .total_counter = ([ .queries[]? | .files | length ] | add // 0)
        | .severity_counters = ([ .queries[]? | {k: .severity, n: (.files | length)} ]
            | group_by(.k) | map({(.[0].k): (map(.n) | add)}) | add // {})
    ' "$W/kics-report.json" > "$W/kics.filtered.json" && mv "$W/kics.filtered.json" "$W/kics-report.json"
    if [ -s "$W/kics-report.sarif" ] && [ -s "$W/kics-dropped.ids" ]; then
        "$JQ" --rawfile ids "$W/kics-dropped.ids" '($ids | split("\n") | map(select(length > 0))) as $d
            | .runs |= map(.results |= map(select(.ruleId as $r | ($d | index($r)) | not)))' \
            "$W/kics-report.sarif" > "$W/kics.filtered.sarif" && mv "$W/kics.filtered.sarif" "$W/kics-report.sarif"
    fi
fi
sm_publish json "$W/kics-report.json"
sm_publish sarif "$W/kics-report.sarif"
SM_FAIL_REASON="KICS no produjo reporte"
sm_end
exit 0

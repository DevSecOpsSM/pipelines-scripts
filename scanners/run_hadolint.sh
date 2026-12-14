#!/bin/sh
# Hadolint · Dockerfile (instrucciones y shell embebido vía ShellCheck).
. "$(dirname "$0")/lib.sh"
sm_begin Hadolint "el repositorio no tiene Dockerfile" || exit 0

FILES=$(sm_dockerfiles | tr "\n" " ")
# Imagen oficial (variante alpine, trae sh): sin binarios del host, igual en cualquier equipo.
IMG="hadolint/hadolint:${HADOLINT_VERSION}-alpine"
docker_scan "$IMG" "$W" /out sh -c "cd /scan && hadolint --no-fail --format json $FILES > /out/hadolint.json 2>/dev/null; hadolint --no-fail --format sarif $FILES > /out/hadolint.sarif 2>/dev/null; exit 0" 2>&1 | tail -5
sm_publish json "$W/hadolint.json"
sm_publish sarif "$W/hadolint.sarif"
SM_FAIL_REASON="Hadolint no se pudo ejecutar"
sm_end
exit 0

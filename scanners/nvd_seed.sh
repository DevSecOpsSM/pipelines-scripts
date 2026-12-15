#!/bin/sh
# Siembra el volumen de datos de Dependency-Check con la base NVD publicada (imagen
# OCI pública, la actualiza cada día el workflow sec-nvd-db de pipelines-actions).
# Uso: sh nvd_seed.sh <volumen> <repo-imagen> <version-DC>
# Solo actúa si el volumen está vacío: un volumen que ya tiene base (Jenkins) no se toca.
# Si la imagen no está disponible sale con 1 y el motor descarga la NVD completa.
VOL="${1:?volumen}"; REPO="${2:?repo de la imagen}"; VER="${3:?version}"
IMG="$REPO:dc-$VER"
if docker run --rm -v "$VOL":/d busybox:1.36 sh -c 'test -s /d/odc.mv.db' 2>/dev/null; then
    echo "NVD: el volumen $VOL ya tiene base; no se siembra."
    exit 0
fi
echo "NVD: volumen vacío, sembrando desde $IMG"
docker pull -q "$IMG" >/dev/null 2>&1 || { echo "NVD: $IMG no disponible; se descargará la base completa."; exit 1; }
docker run --rm -v "$VOL":/dest "$IMG" sh -c 'cp -a /data/. /dest/ && chown -R 1000:1000 /dest' \
    || { echo "NVD: no se pudo copiar la semilla."; exit 1; }
echo "NVD: base sembrada."

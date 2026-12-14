#!/bin/sh
# Dependencias de Python de los reportes (PDF, Excel, config de Gitleaks y Semgrep).
python3 -m pip install --quiet --break-system-packages reportlab Pillow openpyxl pyyaml 2>/dev/null \
  || python3 -m pip install --quiet reportlab Pillow openpyxl pyyaml
echo "Dependencias de reporte instaladas."

#!/bin/sh
# Imprime el código de la ejecución CYBER-{SIGLAS}-{BUILD}. Uso: run_code.sh REPO BUILD
# Es la MISMA función que usan los PDF, para que carpetas y archivos coincidan siempre.
ROOT="$(cd "$(dirname "$0")/.." && { pwd -W 2>/dev/null || pwd; })"
cd "$ROOT/reports" && python3 -I -c '
import sys; sys.path.insert(0, ".")
from sm_runcode import build_run_code
print(build_run_code(sys.argv[1], sys.argv[2]))' "$1" "$2"

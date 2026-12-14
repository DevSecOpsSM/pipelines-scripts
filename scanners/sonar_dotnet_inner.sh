#!/bin/bash
# Se ejecuta DENTRO del contenedor del SDK de .NET (lo copia run_sonarqube.sh).
# Variables: SONAR_KEY, SONAR_VERSION, SONAR_URL, SONAR_TOKEN, SONAR_EXCL
# Salidas: 90 sin /scan | 91 no instala el scanner | 92 begin falló (servidor/token)
#          93 restore falló | 94 build falló | 95 end falló | 96 sin .sln ni .csproj
set -u
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export PATH="$PATH:/root/.dotnet/tools"
cd /scan || exit 90
echo "[dotnet] SDK $(dotnet --version)"

# Objetivo: la solución de menor profundidad; si no hay .sln, el .csproj de menor profundidad.
pick() { find . -type f -name "$1" -not -path '*/node_modules/*' -not -path './.git/*' 2>/dev/null | awk -F/ '{print NF" "$0}' | sort -n | head -1 | cut -d' ' -f2-; }
TARGET=$(pick '*.sln')
[ -n "$TARGET" ] || TARGET=$(pick '*.csproj')
[ -n "$TARGET" ] || { echo "[dotnet] ERROR: no hay .sln ni .csproj"; exit 96; }
echo "[dotnet] objetivo de compilación: $TARGET"

echo "[dotnet] instalando dotnet-sonarscanner..."
dotnet tool install --global dotnet-sonarscanner > /tmp/tool.log 2>&1 || { tail -5 /tmp/tool.log; exit 91; }

dotnet sonarscanner begin /k:"$SONAR_KEY" /n:"$SONAR_KEY" /v:"$SONAR_VERSION" /d:sonar.host.url="$SONAR_URL" /d:sonar.token="$SONAR_TOKEN" /d:sonar.exclusions="$SONAR_EXCL" || exit 92

echo "[dotnet] restore..."
dotnet restore "$TARGET" -v minimal || exit 93
echo "[dotnet] build..."
dotnet build "$TARGET" -c Release --no-restore -v minimal || exit 94

echo "[dotnet] end (sube el análisis)..."
dotnet sonarscanner end /d:sonar.token="$SONAR_TOKEN" || exit 95
echo "[dotnet] OK"
exit 0

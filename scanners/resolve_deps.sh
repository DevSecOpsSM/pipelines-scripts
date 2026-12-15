#!/bin/sh
# Resolución de dependencias para Dependency-Check (se carga con `.` desde run_dependency_check.sh).
# Dependency-Check identifica librerías por sus archivos compilados; un pom.xml, build.gradle o
# .csproj sin resolver casi no le dice nada. Cada ecosistema corre en un contenedor desechable que
# copia las dependencias de runtime a una carpeta temporal (el repo no se modifica); esa carpeta
# se escanea junto al código. Cada paso tiene tope de tiempo (SM_RESOLVE_TIMEOUT, 600 s): al
# vencer o fallar se escanea lo ya copiado y se deja constancia en el log. SM_DC_RESOLVE=0 lo apaga.

# sm_top_files <patrón-find> ...: archivos de más arriba (sin ancestro con otro igual), máx. 5.
sm_top_files() {
    (cd "$SRC_DIR" && for pat in "$@"; do find . -name "$pat"; done \
        | grep -vE '/(node_modules|target|build|\.git|devsecops|\.gradle)/' | sed 's#^\./##' \
        | awk -F/ '{print NF" "$0}' | sort -n | cut -d' ' -f2- \
        | awk '{d=$0; sub(/[^\/]*$/,"",d); for(k in K){ if (K[k]=="" || index(d,K[k])==1) next_=1 } if(!next_){K[++n]=d; print} next_=0}' | head -5)
}

# Imprime el resumen de un log de Maven: módulos correctos / fallidos / omitidos.
sm_mvn_summary() {
    grep -q "Reactor Summary" "$1" || { grep -q "BUILD SUCCESS" "$1" && sm_log "Maven: proyecto de un solo módulo, resuelto"; return 0; }
    OKM=$(grep -cE "SUCCESS \[" "$1"); FLM=$(grep -cE "FAILURE \[" "$1"); SKM=$(grep -cE "SKIPPED" "$1")
    sm_log "Maven: $OKM módulo(s) correcto(s), $FLM fallido(s), $SKM omitido(s)"
    [ "$FLM" -gt 0 ] || [ "$SKM" -gt 0 ] && sm_log "ADVERTENCIA: cobertura parcial; los módulos fallidos dependen de otros del mismo repo o de repositorios privados"
}

sm_resolve_deps() {
    DEPS_DIR="$WORK_DIR/deps_resolved"
    rm -rf "$DEPS_DIR"; mkdir -p "$DEPS_DIR"
    SCAN_DEPS=""
    [ "${SM_DC_RESOLVE:-1}" = "1" ] || return 0
    TMO="${SM_RESOLVE_TIMEOUT:-600}"

    # ── Maven ──
    POMS=$(sm_top_files pom.xml)
    if [ -n "$POMS" ]; then
        JV=$(cd "$SRC_DIR" && for p in $POMS; do grep -hoE '<(java\.version|maven\.compiler\.(release|source)|release)>[0-9.]+<' "$p"; done \
            | head -1 | sed -E 's/.*>([0-9.]+)<.*/\1/; s/^1\.//')
        case "${JV:-21}" in [0-9]|10|11) JDK=11 ;; 12|13|14|15|16|17) JDK=17 ;; *) JDK=21 ;; esac
        IMG="${MAVEN_IMAGE_BASE:-maven:3.9-eclipse-temurin}-$JDK"
        sm_log "Maven: resolviendo con $IMG (pom: $(echo $POMS | tr '\n' ' '))"
        for POM in $POMS; do
            SCAN_MEM=3g docker_scan "$IMG" "$DEPS_DIR" /deps timeout "$TMO" mvn -B -ntp -fae -T 4 -f "/scan/$POM" \
                dependency:copy-dependencies -DoutputDirectory=/deps -DincludeScope=runtime \
                -DskipTests -Dmaven.test.skip=true > "$WORK_DIR/mvn.log" 2>&1
            sm_mvn_summary "$WORK_DIR/mvn.log"
            grep -E "ERROR.*(Failed to execute|Could not resolve)" "$WORK_DIR/mvn.log" | head -3 | cut -c1-200
        done
    fi

    # ── Gradle ──
    GRADLES=$(sm_top_files 'settings.gradle' 'settings.gradle.kts' 'build.gradle' 'build.gradle.kts')
    if [ -n "$GRADLES" ]; then
        for G in $GRADLES; do
            GD=$(dirname "$G"); [ "$GD" = "." ] && GD=""
            WV=$(grep -oE 'gradle-[0-9]+\.[0-9]+' "$SRC_DIR/${GD:+$GD/}gradle/wrapper/gradle-wrapper.properties" 2>/dev/null | head -1 | sed 's/gradle-//')
            WMAJ=${WV%%.*}; WMIN=${WV#*.}
            if [ -z "$WV" ]; then JDK=21
            elif [ "$WMAJ" -lt 7 ]; then JDK=11
            elif [ "$WMAJ" -eq 7 ] || { [ "$WMAJ" -eq 8 ] && [ "$WMIN" -lt 5 ]; }; then JDK=17
            else JDK=21; fi
            IMG="${GRADLE_IMAGE_BASE:-gradle:8.10.2-jdk}$JDK"
            # Sin gradle-wrapper.jar usamos la imagen con la MISMA versión que pide el proyecto (si existe).
            WVF=$(grep -oE 'gradle-[0-9]+(\.[0-9]+)+' "$SRC_DIR/${GD:+$GD/}gradle/wrapper/gradle-wrapper.properties" 2>/dev/null | head -1 | sed 's/gradle-//')
            if [ -n "$WVF" ] && [ ! -f "$SRC_DIR/${GD:+$GD/}gradle/wrapper/gradle-wrapper.jar" ]; then
                docker pull -q "gradle:${WVF}-jdk$JDK" >/dev/null 2>&1 && IMG="gradle:${WVF}-jdk$JDK"
            fi
            sm_log "Gradle: resolviendo con $IMG en ${GD:-.} (wrapper ${WV:-ninguno})"
            DS_EXTRA_CP="$SM_ROOT/scanners/gradle_init:/sm_init" SCAN_MEM=3g docker_scan "$IMG" "$DEPS_DIR" /deps \
                sh -c "cd /scan/${GD:-.} && if [ -f ./gradlew ] && [ -f gradle/wrapper/gradle-wrapper.jar ]; then chmod +x ./gradlew; B=./gradlew; else B=gradle; fi; \
                       timeout $TMO \$B -I /sm_init/sm_copy_deps.init.gradle smCopyDeps --continue --no-daemon -q" \
                > "$WORK_DIR/gradle.log" 2>&1
            grep -A7 "What went wrong" "$WORK_DIR/gradle.log" | head -10 | cut -c1-220; tail -3 "$WORK_DIR/gradle.log" | cut -c1-200
        done
    fi

    # ── .NET ──
    NETS=$(sm_top_files '*.sln')
    [ -n "$NETS" ] || NETS=$(sm_top_files '*.csproj')
    if [ -n "$NETS" ]; then
        IMG="mcr.microsoft.com/dotnet/sdk:${DOTNET_SDK_VERSION:-10.0}"
        sm_log ".NET: restaurando paquetes con $IMG ($(echo $NETS | tr '\n' ' '))"
        CMD="cd /scan"; for N in $NETS; do CMD="$CMD; timeout $TMO dotnet restore \"$N\" --packages /deps --ignore-failed-sources -v q"; done
        DS_FLAGS="-e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1" SCAN_MEM=3g docker_scan "$IMG" "$DEPS_DIR" /deps sh -c "$CMD" \
            > "$WORK_DIR/dotnet.log" 2>&1
        grep -E "error " "$WORK_DIR/dotnet.log" | head -3 | cut -c1-200
    fi

    unset DS_EXTRA_CP DS_FLAGS SCAN_MEM
    NJ=$(find "$DEPS_DIR" -type f \( -name '*.jar' -o -name '*.dll' \) | wc -l)
    sm_log "dependencias resueltas: $NJ archivo(s) (jar/dll)"
    [ "$NJ" -gt 0 ] && SCAN_DEPS="--scan /deps"
    return 0
}

# Triage de hallazgos y falsos positivos

### Principio: triage humano antes de accionar

Los hallazgos de **secretos** y de **autorización** se revisan antes de abrir
trabajo de remediación (rotar credenciales, refactorizar controllers). Las
reglas que los producen son ruidosas por diseño:

- `generic-api-key` (Gitleaks) marca cualquier valor de alta entropía asignado
  a algo cuyo nombre contiene `key`, `token`, `secret`… sin saber si es una
  credencial.
- `missing-or-broken-authorization` (Semgrep) solo busca el atributo
  `[Authorize]` en la clase; no ve middleware ni filtros globales.

Antes de escalar un hallazgo de estas reglas, el equipo de Ciberseguridad
confirma que es real. Si resulta falso positivo, se corrige en el origen
(allowlist de Gitleaks o `.security/authz.yml`, ver abajo) en lugar de
ignorarlo en cada reporte.
Un hallazgo es un indicio que hay que verificar, no un veredicto.

> Caso que motivó esta guía (Atenea / Agendamiento): GUIDs de configuración
> reportados como "secretos hardcodeados P1", 1.828 JWT expirados en logs
> versionados y 3 controllers marcados "sin autorización" que estaban
> protegidos por un middleware propio. Ninguno requería rotación ni refactor.

### Gitleaks — configuración central y allowlist

`sec-secrets.yml` compone la configuración en cada ejecución:

```
reglas por defecto de Gitleaks
  + .gitleaks.toml del repo consumidor (si existe): sus reglas y excepciones
  + allowlists centrales de config/gitleaks.toml (en pipelines-scripts) (siempre)
```

El repo consumidor **puede añadir** reglas y excepciones propias, pero **no puede
quitar** cobertura: si su `.gitleaks.toml` desactiva las reglas por defecto
(`useDefault = false`), usa `disabledRules` o `extend.path`, esos campos se
ignoran y el job lo indica con un `::warning`. No se usa el `[extend]` nativo
porque Gitleaks descarta las `[[allowlists]]` del config padre (detalle en
[scripts/gitleaks_compose_config.py](scripts/gitleaks_compose_config.py)).

Excepciones centrales vigentes ([config/gitleaks.toml (en pipelines-scripts)](config/gitleaks.toml)):

| ID | Regla | Falso positivo | Sigue alertando |
|----|-------|----------------|-----------------|
| FP-01 | `generic-api-key` | `Key` / `ConfigKey` / `ConfigurationKey` `= "<GUID>"`: clave de registro en tablas de configuración .NET | `ApiKey`, `SecretKey`, `x.Key`… `= "<GUID>"` (hay API keys reales con formato GUID) |
| FP-01b | `generic-api-key` | Solo en `.sql`: `key = '<GUID>'` (columna `key` de la tabla de configuración en scripts de datos) | `api_key`, `secret_key`… en SQL; `key = '<uuid>'` fuera de `.sql` |
| FP-02 | `jwt` | JWT en logs versionados (`log20240115.txt`, `logs/*.txt`, `*.log`) | Cualquier otro secreto dentro de un log (AWS keys, connection strings…) |

#### Política de allowlist: toda excepción requiere justificación

La allowlist central se aplica a **todos** los repos consumidores en cuanto se
mergea a `main`. Cada excepción reduce la cobertura de la organización entera y,
si se escribe mal, puede ocultar un secreto real sin que nadie lo note. Por eso:

1. **Se exige evidencia.** La excepción nace de falsos positivos confirmados en
   triage en al menos un repo real (se cita en el PR), no de una suposición.
2. **El alcance es mínimo.** Siempre `targetRules` con la regla concreta;
   nunca allowlists globales. Se prefiere `regexTarget = "match"` anclado
   (`^...$`) sobre `paths`, y `paths` específicos sobre comodines.
   Contraejemplo: `.*log.*\.txt$` también silenciaría `login.txt` o `catalog.txt`.
3. **Cada excepción se documenta en el toml:** qué falso positivo cubre, por qué
   es seguro, qué sigue alertando y qué riesgo residual se acepta.
4. **Se prueba en los dos sentidos.** El PR muestra que el falso positivo se
   silencia **y** que un secreto real parecido sigue detectándose
   (`gitleaks git <repo-prueba> --config config/gitleaks.toml (en pipelines-scripts)`).
5. **Revisa Ciberseguridad.** `config/gitleaks.toml (en pipelines-scripts)` está en
   [CODEOWNERS](.github/CODEOWNERS); para que esto obligue de verdad, la
   protección de `main` debe tener activo *Require review from Code Owners*.
6. **Ante la duda, no se silencia.** Un falso positivo cuesta minutos de
   triage; un secreto real silenciado puede costar un incidente reportable a la
   SIC (Ley 1581).

Un falso positivo **puntual**, que no generaliza a un patrón, no va en la
allowlist central: se registra en el `.gitleaksignore` del repo consumidor por
fingerprint (columna `Fingerprint` del `gitleaks-raw.json`), con un comentario:

```
# Falso positivo revisado por <persona>, <fecha>: <motivo>
a1b2c3d4...:src/Seed.cs:generic-api-key:42
```

#### Recomendación para repos consumidores: no versionar logs

FP-02 evita que los JWT en logs inflen el reporte, pero el problema de fondo
sigue ahí: **los logs no deben estar en el repo** (pueden contener PII y otros
secretos que sí se reportarán). Añade a tu `.gitignore`:

```gitignore
# Logs de aplicación (Serilog/NLog rolling files)
log*.txt
logs/
*.log
```

Y retira del índice los que ya están versionados: `git rm --cached <archivos>`.
Ojo: siguen en el historial. Si contienen PII o credenciales vigentes, se trata
como incidente (rotación y, si aplica, limpieza del historial).

### Semgrep — límite de la autorización por middleware

La regla `missing-or-broken-authorization` (C#/.NET, incluida en el ruleset
`p/owasp-top-ten`) reporta todo `Controller` que no tenga en la clase
`[Authorize]`, `[Authorize(Roles/Policy = …)]` o `[AllowAnonymous]`. **No
detecta** autorización aplicada por:

- middleware propio (p. ej. `AteneaIdentityMiddleware`, secure-by-default:
  protege todo salvo lo marcado `[AllowAnonymous]`),
- filtros globales (`options.Filters.Add(new AuthorizeFilter())`),
- `FallbackPolicy` / `RequireAuthorization()` en el mapeo de endpoints.

Su severidad nativa es `INFO`, que el pipeline mapea a `low`. Un solo hallazgo
no bloquea, pero cuenta para el umbral acumulado de `low` del consolidador
(> 20). **Una API .NET secure-by-default con más de 20 controllers bloquea su
propio release solo con falsos positivos.**

**En proyectos con middleware o filtros de autorización propios, estos
hallazgos requieren verificación manual** y no se tratan como confirmados sin
revisar el código.

#### Declarar y verificar: `.security/authz.yml`

Un repo con middleware de autorización propio puede **declararlo**. El pipeline
lo **verifica** antes de aceptarlo: una declaración sin verificación no tiene efecto.

1. El repo crea `.security/authz.yml` (ejemplo:
   [examples/security-authz.yml](examples/security-authz.yml)). Llega por PR,
   así que queda revisado y auditado.
2. `sec-sast.yml` genera una regla Semgrep con el nombre declarado y comprueba
   que el middleware está registrado con `app.UseMiddleware<X>()`,
   `app.UseMiddleware(typeof(X))` o un método de extensión del mismo proyecto
   que los llame (`app.AddIdentityMiddleware()`) **antes** de `MapControllers()` /
   `MapControllerRoute()` / `MapDefaultControllerRoute()` / `UseEndpoints()`,
   **en el mismo bloque**. Un registro dentro de un `if` no verifica.
3. Si verifica, los hallazgos `missing-or-broken-authorization` del **mismo
   proyecto `.csproj`** que el registro (o de los `scope` declarados) pasan a
   **"cubiertos por middleware"**: siguen en el reporte HTML, en su propia
   sección, pero **no suman al quality gate**.
4. Además se genera el **inventario de `[AllowAnonymous]`** (atributo de clase o
   de método, y `.AllowAnonymous()` en minimal APIs). En secure-by-default, esa
   lista es la superficie expuesta real y se revisa en cada release.

Esquema (v1, estricto: una clave desconocida invalida el archivo):

| Campo | Obligatorio | Significado |
|-------|-------------|-------------|
| `version` | sí | Siempre `1` |
| `middleware` | sí | Lista no vacía de middlewares de autorización |
| `middleware[].name` | sí | Nombre de la clase C#, identificador simple sin namespace (`AteneaIdentityMiddleware`) |
| `middleware[].justification` | sí (≥ 20 caracteres) | Por qué cubre la autorización y cuál es su modelo (p. ej. secure-by-default + `[AllowAnonymous]`) |
| `middleware[].scope` | no | Rutas, relativas a la raíz, cuyos controllers cubre. Por defecto, el proyecto (`.csproj`) donde se verificó el registro. Úsese solo si los controllers viven en otro proyecto |

**Fail-closed.** En cualquiera de estos casos ningún hallazgo se reclasifica, todos
cuentan normal y el job muestra un `::warning` (más el estado en rojo en el
reporte HTML):

| Estado | Causa |
|--------|-------|
| `invalid` | YAML mal formado, clave desconocida, nombre no válido, justificación corta, `scope` fuera del repo |
| `not_verified` | Declarado, pero no se encontró el registro antes del mapeo de controllers |
| `partial` | Varios middlewares declarados y alguno no verifica: solo cuentan como cubiertos los controllers de los que sí |
| `error` | Fallo al ejecutar la verificación o script central no disponible |

**Lo que la verificación NO cubre** y sigue siendo revisión manual:

1. que el middleware **aplique correctamente** la autorización (su lógica),
2. exclusiones por path (`UseWhen`, listas de rutas públicas) sin
   `[AllowAnonymous]` explícito,
3. métodos de extensión definidos en **otro** proyecto (p. ej. una librería
   compartida). Sí se aceptan las extensiones del mismo proyecto
   (`app.AddIdentityMiddleware()` → `MiddlewareRegistration.cs`, el patrón de
   Atenea), siempre que su cuerpo llame a `UseMiddleware<X>()` como sentencia
   directa, sin `if`/`else`/`switch`/bucles/lambdas,
4. que cada `[AllowAnonymous]` del inventario esté justificado.

> Si los repos .NET de la organización resultan usar el mismo middleware, el
> paso natural es convertir la declaración en una regla central (sin archivo
> por repo). El script ya está parametrizado por nombre, así que no hay que
> rehacerlo.

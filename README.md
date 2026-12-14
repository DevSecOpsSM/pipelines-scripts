# pipelines-scripts

Motores de seguridad, reportes y Quality Gate del pipeline DevSecOps de Simón Movilidad.
Es la **única fuente de lógica**: Jenkins (`pipelines-jenkins`) y GitHub Actions
(`pipelines-centrales`) solo orquestan; ambos descargan este repo en el tag indicado y
ejecutan los mismos scripts, por eso detectan lo mismo y entregan los mismos archivos.

## Estructura

| Carpeta | Contenido |
|---|---|
| `scanners/` | `run_<motor>.sh` (uno por motor), `lib.sh` (contrato y `docker_scan`), `finalize.sh`, `detect.sh`, `engine_job.sh`, `gh_env.sh` |
| `reports/` | Generadores de PDF por motor, loader de hallazgos, batch, estilo e imágenes |
| `gate/` | Quality Gate (`quality_gate_consolidator.py`) y resumen por motor |
| `excel/` | `generate_excel.py` (Resumen · Hallazgos · Code Smells) |
| `config/` | Allowlist de Gitleaks y filtro de autorización de Semgrep |
| `integrations/` | Subida a DefectDojo y utilidades de IA |
| `tools/run_local.sh` | Corre todo el pipeline en el PC sobre una copia del repo |
| `versions.env` | Versiones fijadas de cada imagen de motor |
| `docs/triage.md` | Triage de hallazgos, allowlist y autorización por middleware |

## Motores (10)

Semgrep · Gitleaks · Trivy (solo SCA) · Dependency-Check (solo Java/.NET) · govulncheck (Go) ·
KICS · Checkov (solo `.tf`) · TFLint (solo `.tf`) · Hadolint · SonarQube.
Un motor que no aplica no genera archivos; uno que falla deja su PDF marcado NO EVALUADO.

## Entregable por ejecución

```
{Repo}_Cybersecurity_Reports_{CODE}/
├── {Repo}_Json_{CODE}/    {Repo}_Sarif_{CODE}/    {Repo}_Reports_{CODE}/
├── {Repo}_Quality_Gate_{CODE}.json
└── {Repo}_vulnerability_Report_{CODE}.xlsx
```

`CODE = CYBER-{SIGLAS}-{BUILD}`. Umbrales: Crítica/Alta/Media > 0 bloquean; Baja > 20;
Informativa > 50. Solo cuentan vulnerabilidades reales (SonarQube: vulnerabilidades y
hotspots); bugs y code smells son informativos y la cobertura nunca aplica.

## Contrato de los scanners

Variables: `SRC_DIR`, `OUT_BASE`, `REPO_NAME`, `DOC_CODE`, `WORK_DIR`, `SM_ENGINES`.
Cada motor escribe su estado en `OUT_BASE/.run/<Motor>.tsv` (`ok|skipped|failed`).
`finalize.sh` genera PDF, Quality Gate y Excel, y deja solo json/sarif/pdf/xlsx.

## Prueba local

```bash
tools/run_local.sh <ruta-del-repo> [BUILD]
```
Requiere Docker. Sin variables de SonarQube, ese motor queda como "no aplica".

## Versionado y release

Tag semántico (`vX.Y.Z`) sobre `main`. Un cambio de motor o de versión en `versions.env`
sube el tag; después se actualizan `scripts.version` (Jenkins) y `scripts-ref` (Actions).

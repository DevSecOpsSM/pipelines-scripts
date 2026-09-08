#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sonarqube_to_pdf_report.py — SonarQube (calidad y seguridad del código) → PDF institucional

Doble función:

  1) Consolida en UN solo JSON la información que SonarQube expone en cuatro
     endpoints distintos de su API REST (métricas, issues, hotspots y quality
     gate). SonarQube no publica un export único ni formato SARIF, por lo que
     este paso construye el artefacto `{REPO}_SonarQube_Report.json`.

  2) Genera el PDF institucional a partir de ese JSON consolidado.

Uso (modo API — descarga y genera ambos artefactos):
    python3 sonarqube_to_pdf_report.py --mode api
        --sonar-url URL --token TOKEN --project-key CLAVE
        --json-out RUTA.json --pdf-out RUTA.pdf
        --repo NOMBRE --branch RAMA --build N [--commit SHA] [--repo-url URL]

Uso (modo archivo — solo genera el PDF desde un JSON ya consolidado):
    python3 sonarqube_to_pdf_report.py --mode file
        --json-in RUTA.json --pdf-out RUTA.pdf
        --repo NOMBRE --branch RAMA --build N
"""

import argparse
import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import defaultdict

from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, Spacer, Table

from sm_report_style import SMReportBase, SPACE_AFTER_TABLE, SPACE_BEFORE_TABLE

METRIC_KEYS = (
    "bugs,vulnerabilities,code_smells,security_hotspots,coverage,"
    "duplicated_lines_density,ncloc,sqale_index,sqale_rating,reliability_rating,"
    "security_rating,alert_status,tests,test_success_density,lines,files,complexity,"
    "cognitive_complexity"
)

METRIC_LABELS = {
    "alert_status": "Estado del Quality Gate",
    "bugs": "Bugs",
    "vulnerabilities": "Vulnerabilidades",
    "security_hotspots": "Security Hotspots",
    "code_smells": "Code Smells",
    "sqale_index": "Deuda técnica (minutos)",
    "coverage": "Cobertura de pruebas (%)",
    "duplicated_lines_density": "Líneas duplicadas (%)",
    "ncloc": "Líneas de código",
    "lines": "Líneas totales",
    "files": "Archivos analizados",
    "complexity": "Complejidad ciclomática",
    "cognitive_complexity": "Complejidad cognitiva",
    "reliability_rating": "Calificación de fiabilidad",
    "security_rating": "Calificación de seguridad",
    "sqale_rating": "Calificación de mantenibilidad",
    "tests": "Pruebas ejecutadas",
    "test_success_density": "Éxito de pruebas (%)",
}

RATING_LETTER = {"1.0": "A", "2.0": "B", "3.0": "C", "4.0": "D", "5.0": "E"}


# ════════════════════════════════════════════════════════════════════════════
# DESCARGA DESDE LA API
# ════════════════════════════════════════════════════════════════════════════

# Consultas que fallaron durante la descarga. Si alguna de las que aportan
# hallazgos no responde, el reporte NO puede presentarse como "sin hallazgos":
# se marca como no evaluado, porque un cero por timeout es indistinguible de un
# cero real para quien lee el PDF.
_FAILED_QUERIES = []


def _api_get(sonar_url, token, path, default, critical=False, retries=2):
    """
    GET autenticado contra la API de SonarQube; nunca lanza excepción.

    `critical` marca las consultas cuyo fallo invalida el reporte completo.
    """
    url = f"{sonar_url.rstrip('/')}/api/{path}"
    auth = base64.b64encode(f"{token}:".encode()).decode()
    request = urllib.request.Request(url, headers={"Authorization": f"Basic {auth}"})

    last_error = None
    for intento in range(1, retries + 2):
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return json.loads(response.read().decode("utf-8", errors="replace"))
        except Exception as exc:
            last_error = exc
            if intento <= retries:
                print(f"[SonarQube] Reintentando {path.split('?')[0]} "
                      f"(intento {intento}): {exc}")
                time.sleep(5 * intento)

    print(f"[SonarQube] No se pudo consultar {path}: {last_error}")
    if critical:
        _FAILED_QUERIES.append(f"{path.split('?')[0]} ({last_error})")
    return default


def fetch_consolidated(sonar_url, token, project_key):
    """Une los cuatro endpoints de SonarQube en un único documento JSON."""
    _FAILED_QUERIES.clear()

    measures = _api_get(
        sonar_url, token,
        f"measures/component?component={project_key}&metricKeys={METRIC_KEYS}",
        {"component": {"measures": []}},
    )

    issues = []
    page = 1
    while page <= 20:  # tope de seguridad: 20 páginas × 500 = 10.000 issues
        payload = _api_get(
            sonar_url, token,
            f"issues/search?componentKeys={project_key}"
            f"&types=BUG,VULNERABILITY,CODE_SMELL&ps=500&p={page}"
            f"&s=SEVERITY&asc=false&additionalFields=_all",
            {"issues": []},
            critical=True,
        )
        batch = payload.get("issues", []) or []
        issues.extend(batch)
        if len(batch) < 500:
            break
        page += 1

    hotspots = _api_get(
        sonar_url, token,
        f"hotspots/search?projectKey={project_key}&ps=500",
        {"hotspots": []},
        critical=True,
    )
    quality_gate = _api_get(
        sonar_url, token,
        f"qualitygates/project_status?projectKey={project_key}",
        {},
    )

    consolidated = {
        "projectKey": project_key,
        "sonarUrl": sonar_url,
        "measures": measures,
        "issues": issues,
        "hotspots": hotspots.get("hotspots", []) or [],
        "qualityGate": quality_gate,
    }

    # Un cero por timeout se lee igual que un cero real en el PDF. Si alguna
    # consulta de hallazgos falló, el reporte se marca como no evaluado.
    if _FAILED_QUERIES:
        consolidated["scanError"] = (
            "No se pudieron descargar los resultados desde la API de SonarQube: "
            + "; ".join(_FAILED_QUERIES)
            + ". La ausencia de hallazgos NO significa que el codigo este limpio."
        )

    return consolidated


# ════════════════════════════════════════════════════════════════════════════
# GENERADOR PDF
# ════════════════════════════════════════════════════════════════════════════

class SonarQubeReport(SMReportBase):

    TOOL_KEY = "SONARQUBE"
    TOOL_NAME = "SonarQube"
    TOOL_CATEGORY = "Calidad y seguridad del código"
    TOOL_DESCRIPTION = (
        "Evalúa el código fuente en cuanto a vulnerabilidades, bugs, security hotspots, "
        "mantenibilidad y deuda técnica, aplicando el Quality Gate definido en la "
        "instancia corporativa de SonarQube."
    )

    SUMMARY_COL_RATIOS = (0.09, 0.13, 0.26, 0.14, 0.38)

    # Paridad con sec-sonarqube.yml de GitHub Actions.
    #
    # Ojo con CRITICAL y MAJOR: la escala de SonarQube no es la institucional.
    # Un "CRITICAL" de SonarQube suele ser un code smell de mantenibilidad
    # (complejidad cognitiva, literales duplicados), no una vulnerabilidad
    # explotable. Homologarlo a CRÍTICA lo metería en el SLA de 24 horas junto
    # a los secretos expuestos y desvirtuaría la priorización. Actions ya lo
    # resuelve bajando un nivel, y aquí se replica ese criterio.
    #
    # HOTSPOT es una clave interna: los security hotspots se cuentan como ALTA
    # con independencia de su probabilidad, igual que en Actions.
    SEVERITY_MAP = {
        "BLOCKER": "CRITICAL",
        "CRITICAL": "HIGH",
        "MAJOR": "MEDIUM",
        "MINOR": "LOW",
        "INFO": "INFO",
        "HOTSPOT": "HIGH",
    }

    def load(self):
        # Estos atributos los consultan severity_section() y executive_summary()
        # SIEMPRE, incluso cuando la carga falla. Se inicializan antes de
        # cualquier retorno anticipado para que un JSON ausente, vacío, nulo o
        # corrupto produzca un reporte "NO EVALUADO" en lugar de abortar la
        # generación de TODO el lote de PDF.
        self.measures = {}
        self.qg_status = "NO EVALUADO"
        self.project_key = ""
        self.sonar_url = ""

        data = self.read_json()
        if data is None:
            return
        if not isinstance(data, dict):
            self.load_error = (
                "el JSON de SonarQube no tiene la estructura esperada "
                f"(se recibió {type(data).__name__})"
            )
            return
        self.raw = data

        # El Jenkinsfile marca scanError cuando el escaneo de ESTA corrida no se
        # completó. Sin esta comprobación el reporte mostraría el último análisis
        # exitoso del servidor —posiblemente de días atrás— como si correspondiera
        # al commit actual.
        if data.get("scanError"):
            self.load_error = data["scanError"]
            return

        self.project_key = data.get("projectKey", "")
        self.sonar_url = data.get("sonarUrl", "")

        # ── Métricas ────────────────────────────────────────────────────────
        for measure in (
            (data.get("measures", {}) or {}).get("component", {}) or {}
        ).get("measures", []) or []:
            self.measures[measure.get("metric", "")] = measure.get("value", "")

        # ── Quality Gate ────────────────────────────────────────────────────
        self.qg_status = (
            (data.get("qualityGate", {}) or {}).get("projectStatus", {}) or {}
        ).get("status", "DESCONOCIDO")

        by_type = defaultdict(int)
        by_file = defaultdict(int)
        by_rule = defaultdict(int)

        # ── Issues (bugs, vulnerabilidades, code smells) ────────────────────
        for issue in data.get("issues", []) or []:
            component = issue.get("component", "")
            file_path = component.split(":", 1)[-1] if ":" in component else component
            line = issue.get("line", "N/D")
            issue_type = issue.get("type", "")

            text_range = issue.get("textRange", {}) or {}
            line_display = str(line)
            if text_range.get("startLine") and text_range.get("endLine"):
                if text_range["startLine"] != text_range["endLine"]:
                    line_display = f"{text_range['startLine']}-{text_range['endLine']}"

            flows = []
            for flow in issue.get("flows", []) or []:
                for location in flow.get("locations", []) or []:
                    msg = location.get("msg", "")
                    loc_component = (location.get("component", "") or "").split(":")[-1]
                    loc_line = (location.get("textRange", {}) or {}).get("startLine", "")
                    if msg:
                        flows.append(f"{loc_component}:{loc_line} — {msg}")

            rule = issue.get("rule", "")
            rule_url = (
                f"{self.sonar_url}/coding_rules?open={rule}&rule_key={rule}"
                if self.sonar_url and rule else ""
            )

            self.findings.append({
                "severity": issue.get("severity", "INFO"),
                "kind": {
                    "BUG": "Bug",
                    "VULNERABILITY": "Vulnerabilidad",
                    "CODE_SMELL": "Code Smell",
                }.get(issue_type, issue_type or "Issue"),
                "rule": rule,
                "location": f"{file_path}:{line_display}",
                "file": file_path,
                "line": line_display,
                "description": issue.get("message", "Sin descripción"),
                "status": issue.get("status", ""),
                "resolution": issue.get("resolution", ""),
                "effort": issue.get("effort", "") or issue.get("debt", ""),
                "author": issue.get("author", ""),
                "date": issue.get("creationDate", ""),
                "tags": ", ".join(issue.get("tags", []) or []),
                "flows": "\n".join(flows),
                "references": rule_url,
                "impacts": ", ".join(
                    f"{i.get('softwareQuality', '')}: {i.get('severity', '')}"
                    for i in (issue.get("impacts", []) or [])
                ),
            })

            by_type[self.findings[-1]["kind"]] += 1
            by_file[file_path] += 1
            if rule:
                by_rule[rule] += 1

        # ── Security Hotspots ───────────────────────────────────────────────
        for hotspot in data.get("hotspots", []) or []:
            component = hotspot.get("component", "")
            file_path = component.split(":", 1)[-1] if ":" in component else component

            self.findings.append({
                # Clave interna: todo hotspot cuenta como ALTA (paridad con
                # Actions). La probabilidad nativa se conserva aparte para que
                # el detalle del hallazgo la muestre sin alterar el conteo.
                "severity": "HOTSPOT",
                "probabilidad": hotspot.get("vulnerabilityProbability", ""),
                "kind": "Security Hotspot",
                "rule": hotspot.get("ruleKey", ""),
                "location": f"{file_path}:{hotspot.get('line', 'N/D')}",
                "file": file_path,
                "line": hotspot.get("line", ""),
                "description": hotspot.get("message", "Hotspot de seguridad"),
                "category": hotspot.get("securityCategory", ""),
                "status": hotspot.get("status", ""),
                "resolution": hotspot.get("resolution", ""),
                "author": hotspot.get("author", ""),
                "date": hotspot.get("creationDate", ""),
                "references": (
                    f"{self.sonar_url}/security_hotspots?id={self.project_key}"
                    f"&hotspots={hotspot.get('key', '')}" if self.sonar_url else ""
                ),
            })
            by_type["Security Hotspot"] += 1
            by_file[file_path] += 1

        self.extra_stats = {
            "Hallazgos por tipo": dict(by_type),
            "Hallazgos por archivo": dict(by_file),
            "Hallazgos por regla": dict(by_rule),
        }

    def _metrics_table(self):
        rows = [self._head_cells(["Métrica", "Valor"])]
        for metric, label in METRIC_LABELS.items():
            if metric not in self.measures:
                continue
            value = self.measures[metric]
            if metric.endswith("_rating"):
                value = RATING_LETTER.get(str(value), value)
            elif metric == "sqale_index":
                try:
                    minutes = int(float(value))
                    value = f"{minutes} min ({minutes // 60} h {minutes % 60} min)"
                except (TypeError, ValueError):
                    pass
            rows.append([self.cell(label), self.cell(value)])

        rows.append([
            self.cell("Estado del Quality Gate (consultado)"),
            self.cell(self.qg_status),
        ])
        table = Table(rows, colWidths=[3.6 * inch, 2.9 * inch], repeatRows=1)
        table.setStyle(self._table_style())
        return table

    def severity_section(self):
        elements = super().severity_section()
        elements.append(Paragraph("Métricas de la instancia SonarQube",
                                  self.styles["SMH2"]))
        elements.append(Spacer(1, SPACE_BEFORE_TABLE))
        elements.append(self._metrics_table())
        elements.append(Spacer(1, SPACE_AFTER_TABLE))
        return elements

    def executive_summary(self, extra_paragraphs=None):
        extra = []
        if getattr(self, "qg_status", ""):
            estado = {
                "OK": "APROBADO", "ERROR": "FALLIDO", "WARN": "CON ADVERTENCIAS",
            }.get(self.qg_status, self.qg_status)
            extra.append(
                f"<b>Quality Gate de SonarQube:</b> {estado}. Este veredicto proviene "
                f"de la instancia corporativa de SonarQube y es independiente de los "
                f"umbrales CVSSv3 del pipeline DevSecOps."
            )
        debt = self.measures.get("sqale_index") if hasattr(self, "measures") else None
        if debt:
            try:
                minutes = int(float(debt))
                extra.append(
                    f"<b>Deuda técnica estimada:</b> {minutes} minutos "
                    f"({minutes // 60} horas y {minutes % 60} minutos) de esfuerzo de "
                    f"remediación según el modelo SQALE de SonarQube."
                )
            except (TypeError, ValueError):
                pass
        return super().executive_summary(extra_paragraphs=extra)

    def findings_columns(self):
        return ["Sev.", "Tipo", "Archivo:Línea", "Regla", "Descripción"]

    def finding_row(self, finding):
        return [
            self.sev_cell(finding.get("severity")),
            self.cell(finding.get("kind", "")),
            self.cell(finding.get("location", ""), mono=True),
            self.cell(finding.get("rule", "")),
            self.cell(finding.get("description", "")),
        ]

    def finding_detail_blocks(self, finding):
        nativa = finding.get("severity", "")
        if nativa == "HOTSPOT":
            prob = finding.get("probabilidad") or "no informada"
            nativa = f"Security Hotspot (probabilidad de explotación: {prob})"
        blocks = [
            ("Severidad reportada por SonarQube", nativa, False),
            ("Tipo", finding.get("kind", ""), False),
            ("Regla", finding.get("rule", ""), True),
            ("Archivo", finding.get("file", ""), True),
            ("Línea", finding.get("line", ""), False),
            ("Descripción", finding.get("description", ""), False),
        ]
        for key, label, mono in [
            ("category", "Categoría de seguridad", False),
            ("impacts", "Impactos por calidad de software", False),
            ("effort", "Esfuerzo estimado", False),
            ("status", "Estado", False),
            ("resolution", "Resolución", False),
            ("author", "Autor", False),
            ("date", "Fecha de creación", False),
            ("tags", "Etiquetas", False),
            ("flows", "Flujo de ejecución asociado", True),
            ("references", "Enlace en SonarQube", False),
        ]:
            if finding.get(key):
                blocks.append((label, finding[key], mono))
        return blocks


# ════════════════════════════════════════════════════════════════════════════
# CLI
# ════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Consolida la API de SonarQube y genera el PDF institucional"
    )
    parser.add_argument("--mode", choices=["api", "file"], default="api")
    parser.add_argument("--sonar-url", default="")
    parser.add_argument("--token", default="")
    parser.add_argument("--project-key", default="")
    parser.add_argument("--json-out", default="")
    parser.add_argument("--json-in", default="")
    parser.add_argument("--pdf-out", required=True)
    parser.add_argument("--repo", default="")
    parser.add_argument("--branch", default="")
    parser.add_argument("--build", default="0")
    parser.add_argument("--commit", default="")
    parser.add_argument("--repo-url", default="")
    parser.add_argument("--details-base-url", default="")
    args = parser.parse_args()

    if args.mode == "api":
        if not (args.sonar_url and args.token and args.project_key and args.json_out):
            print("[SonarQube] Faltan parámetros para el modo api "
                  "(--sonar-url --token --project-key --json-out)")
            sys.exit(0)

        consolidated = fetch_consolidated(args.sonar_url, args.token, args.project_key)
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(consolidated, fh, indent=2, ensure_ascii=False)
        print(f"[SonarQube] JSON consolidado: {args.json_out} "
              f"({len(consolidated.get('issues', []))} issues, "
              f"{len(consolidated.get('hotspots', []))} hotspots)")
        json_path = args.json_out
    else:
        json_path = args.json_in
        if not json_path:
            print("[SonarQube] El modo file requiere --json-in")
            sys.exit(0)

    SonarQubeReport(
        json_path, args.pdf_out,
        repo_name=args.repo, branch_name=args.branch,
        build_number=args.build, commit_sha=args.commit,
        repo_url=args.repo_url,
        details_base_url=args.details_base_url,
    ).build()


if __name__ == "__main__":
    main()

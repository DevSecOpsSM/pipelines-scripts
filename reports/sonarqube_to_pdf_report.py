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
from reportlab.platypus import CondPageBreak, Paragraph, Spacer, Table

from sm_references import sonar_reference
from sm_report_style import (
    Refs, SECTION_MIN_SPACE, SMReportBase, SPACE_AFTER_TABLE, SPACE_BEFORE_TABLE,
    esc,
)

# Escala NATIVA de SonarQube para la calidad de código. Se muestra en texto
# plano y sin los colores de la tabla CVSSv3, para que no se confunda con la
# severidad de una vulnerabilidad.
QUALITY_SEV_ORDER = ["BLOCKER", "HIGH", "MEDIUM", "LOW", "INFO"]
QUALITY_SEV_ES = {"BLOCKER": "Crítica", "HIGH": "Alta", "MEDIUM": "Media",
                  "LOW": "Baja", "INFO": "Informativa"}
_CLASSIC_TO_IMPACT = {"CRITICAL": "HIGH", "MAJOR": "MEDIUM", "MINOR": "LOW"}

# La cobertura y las pruebas unitarias NO aplican en la empresa (los repos no
# ejecutan pruebas): no se consultan ni se muestran, para que nunca influyan en
# el reporte. Tampoco se muestra el estado del Quality Gate de SonarQube: el
# veredicto lo emite el Quality Gate consolidado de la pipeline.
METRIC_KEYS = (
    "bugs,vulnerabilities,code_smells,security_hotspots,"
    "duplicated_lines_density,ncloc,sqale_index,sqale_rating,reliability_rating,"
    "security_rating,lines,files,complexity,cognitive_complexity"
)

METRIC_LABELS = {
    "bugs": "Bugs",
    "vulnerabilities": "Vulnerabilidades",
    "security_hotspots": "Security Hotspots",
    "code_smells": "Code Smells",
    "sqale_index": "Deuda técnica (minutos)",
    "duplicated_lines_density": "Líneas duplicadas (%)",
    "ncloc": "Líneas de código",
    "lines": "Líneas totales",
    "files": "Archivos analizados",
    "complexity": "Complejidad ciclomática",
    "cognitive_complexity": "Complejidad cognitiva",
    "reliability_rating": "Calificación de fiabilidad",
    "security_rating": "Calificación de seguridad",
    "sqale_rating": "Calificación de mantenibilidad",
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

    # Se descarga TODO lo vigente (abierto o confirmado), un tipo por consulta
    # para que cada uno tenga su propio tope de 10.000 issues (límite de la API):
    #   · VULNERABILITY → vulnerabilidades reales: cuentan para el veredicto.
    #   · BUG y CODE_SMELL → calidad de código (Clean Code): se reportan, pero
    #     son informativos y NO cuentan para los umbrales.
    # Quedan fuera los issues ya resueltos, falsos positivos o riesgos aceptados.
    # La API no pagina más allá de 10.000 resultados por consulta. Bugs y code
    # smells se piden además por severidad de impacto para que un proyecto con
    # más de 10.000 smells no pierda hallazgos en silencio.
    issues = []
    consultas = [("VULNERABILITY", "")] + [
        (t, f"&impactSeverities={s}")
        for t in ("BUG", "CODE_SMELL")
        for s in ("BLOCKER", "HIGH", "MEDIUM", "LOW", "INFO")
    ]
    for issue_type, extra in consultas:
        page = 1
        while page <= 20:  # 20 páginas × 500 = 10.000 issues por consulta
            payload = _api_get(
                sonar_url, token,
                f"issues/search?componentKeys={project_key}"
                f"&types={issue_type}&issueStatuses=OPEN,CONFIRMED{extra}"
                f"&ps=500&p={page}&s=SEVERITY&asc=false&additionalFields=_all",
                {"issues": []},
                critical=True,
            )
            batch = payload.get("issues", []) or []
            issues.extend(batch)
            if len(batch) < 500:
                break
            page += 1

    # Hotspots pendientes de revisión, con paginación. Los ya revisados
    # (seguros o corregidos) no son hallazgos abiertos y no se cuentan.
    hotspots = {"hotspots": []}
    hs_page = 1
    while hs_page <= 20:
        payload = _api_get(
            sonar_url, token,
            # SonarQube 26.11 eliminó el parámetro projectKey de hotspots/search
            # (responde 400); el vigente es "project".
            f"hotspots/search?project={project_key}&status=TO_REVIEW"
            f"&ps=500&p={hs_page}",
            {"hotspots": []},
            critical=True,
        )
        batch = payload.get("hotspots", []) or []
        hotspots["hotspots"].extend(batch)
        if len(batch) < 500:
            break
        hs_page += 1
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

    # Solo se cuentan vulnerabilidades reales (tipo VULNERABILITY) y hotspots
    # pendientes de revisión; los code smells y bugs no llegan a este reporte
    # como hallazgos.
    #
    # La severidad se toma del IMPACTO DE SEGURIDAD de cada issue (modelo
    # actual de SonarQube): BLOCKER → CRÍTICA, HIGH → ALTA, MEDIUM → MEDIA,
    # LOW → BAJA, INFO → INFORMATIVA. Los hotspots usan su probabilidad de
    # vulnerabilidad (HIGH / MEDIUM / LOW) con ese mismo criterio.
    #
    # Las claves CRITICAL / MAJOR / MINOR son la escala antigua de SonarQube y
    # solo se usan como respaldo cuando el issue no trae impactos. En esa
    # escala un "CRITICAL" no es crítico en la tabla institucional, por eso baja
    # un nivel, igual que en el workflow de GitHub Actions.
    SEVERITY_MAP = {
        "BLOCKER": "CRITICAL",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "LOW": "LOW",
        "INFO": "INFO",
        "CRITICAL": "HIGH",
        "MAJOR": "MEDIUM",
        "MINOR": "LOW",
    }

    def load(self):
        # Estos atributos los consultan severity_section() y executive_summary()
        # SIEMPRE, incluso cuando la carga falla. Se inicializan antes de
        # cualquier retorno anticipado para que un JSON ausente, vacío, nulo o
        # corrupto produzca un reporte "NO EVALUADO" en lugar de abortar la
        # generación de TODO el lote de PDF.
        self.measures = {}
        self.quality = []   # bugs y code smells: informativos, fuera del veredicto
        self.quality_stats = {}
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
        quality_by_type = defaultdict(int)
        quality_by_rule = defaultdict(int)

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

            # Severidad del impacto de SEGURIDAD; si el issue no trae impactos
            # (servidor antiguo) se usa la severidad clásica como respaldo.
            is_vuln = issue_type == "VULNERABILITY"
            # Calidad de software a la que pertenece el hallazgo: SECURITY para
            # vulnerabilidades; RELIABILITY / MAINTAINABILITY para bugs y smells.
            wanted = ("SECURITY",) if is_vuln else ("RELIABILITY", "MAINTAINABILITY")
            security_severity = next(
                (i.get("severity") for i in (issue.get("impacts", []) or [])
                 if i.get("softwareQuality") in wanted),
                None,
            )

            item = {
                "severity": security_severity or issue.get("severity", "INFO"),
                "clasificacion": (
                    "Vulnerabilidad real: cuenta para el veredicto"
                    if is_vuln else
                    "Calidad de código (Clean Code): informativo, no es una "
                    "vulnerabilidad y no cuenta para el veredicto"
                ),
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
                "impacts": ", ".join(
                    f"{i.get('softwareQuality', '')}: {i.get('severity', '')}"
                    for i in (issue.get("impacts", []) or [])
                ),
            }

            # Solo las vulnerabilidades entran en `findings`, que es lo que
            # cuentan los umbrales, el consolidado y los PDF de la sección 4.
            # La calidad de código va aparte, en la sección 5.
            if is_vuln:
                self.findings.append(item)
                by_type[item["kind"]] += 1
                by_file[file_path] += 1
                if rule:
                    by_rule[rule] += 1
            else:
                self.quality.append(item)
                quality_by_type[item["kind"]] += 1
                quality_by_rule[rule] += 1

        # ── Security Hotspots ───────────────────────────────────────────────
        for hotspot in data.get("hotspots", []) or []:
            component = hotspot.get("component", "")
            file_path = component.split(":", 1)[-1] if ":" in component else component

            self.findings.append({
                # La severidad es la probabilidad de vulnerabilidad del hotspot
                # (HIGH / MEDIUM / LOW). Sin dato se asume ALTA, el criterio más
                # conservador.
                "severity": (hotspot.get("vulnerabilityProbability") or "HIGH").upper(),
                "clasificacion": "Vulnerabilidad real (hotspot pendiente de "
                                 "revisión): cuenta para el veredicto",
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
            })
            by_type["Security Hotspot"] += 1
            by_file[file_path] += 1

        self.quality_stats = {
            "Calidad de código por tipo": dict(quality_by_type),
            "Calidad de código por regla": dict(quality_by_rule),
        }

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
        extra = [
            "<b>Alcance del conteo:</b> el veredicto y las secciones 2 a 4 cuentan "
            "únicamente las <b>vulnerabilidades reales</b>: vulnerabilidades abiertas "
            "o confirmadas y security hotspots pendientes de revisión. Los bugs y "
            "code smells (<b>calidad de código, Clean Code</b>) se reportan completos "
            f"en la sección 5 ({len(getattr(self, 'quality', []))} hallazgos), son "
            "solo informativos y no cuentan para los umbrales. La cobertura de "
            "pruebas no aplica."
        ]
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

    def toc_entries(self):
        return super().toc_entries() + [
            "5. Calidad de código",
        ]

    @staticmethod
    def _quality_sev(raw):
        key = str(raw or "INFO").strip().upper()
        key = _CLASSIC_TO_IMPACT.get(key, key)
        return key if key in QUALITY_SEV_ORDER else "INFO"

    def findings_detail_section(self):
        el = super().findings_detail_section()
        el.extend(self.quality_section())
        return el

    def quality_section(self):
        """
        Sección 5: bugs y code smells. Misma tabla de estilo que el resto del
        documento, pero sin la caja de color CVSSv3 y con la escala nativa de
        SonarQube, para que no se lean como vulnerabilidades.
        """
        quality = getattr(self, "quality", []) or []
        el = [
            CondPageBreak(SECTION_MIN_SPACE),
            Paragraph("5. Calidad de código", self.styles["SMH1"]),
            Paragraph(
                "Esta sección reúne los <b>bugs</b> y <b>code smells</b> que "
                "detecta SonarQube. Son problemas de limpieza, fiabilidad y "
                "mantenibilidad del código (Clean Code): <b>no son vulnerabilidades "
                "de seguridad</b>, no figuran en las tablas CVSSv3 de las secciones "
                "2 y 3 y no influyen en el veredicto. Se entregan completos para su "
                "corrección progresiva por el equipo de desarrollo. La severidad "
                "usa los niveles de SonarQube (Crítica, Alta, Media, Baja, "
                "Informativa), no los rangos CVSSv3 institucionales.",
                self.styles["SMBody"],
            ),
        ]
        if not quality:
            el.append(Paragraph("Sin hallazgos de calidad de código.",
                                self.styles["SMBody"]))
            return el

        # Resumen por tipo y severidad
        counts = {}
        for f in quality:
            counts.setdefault(f["kind"], dict.fromkeys(QUALITY_SEV_ORDER, 0))
            counts[f["kind"]][self._quality_sev(f.get("severity"))] += 1
        head = ["Tipo"] + [QUALITY_SEV_ES[s] for s in QUALITY_SEV_ORDER] + ["Total"]
        rows = [self._head_cells(head)]
        for kind in sorted(counts):
            row = counts[kind]
            rows.append([self.cell(kind)] + [self.cell(row[s]) for s in QUALITY_SEV_ORDER]
                        + [self.cell(sum(row.values()))])
        t = Table(rows, colWidths=[1.0 * inch] + [0.95 * inch] * 5 + [0.75 * inch],
                  repeatRows=1)
        t.setStyle(self._table_style())
        el.append(self.spaced(t, after=0))
        el.append(self.caption(
            "Tabla 3 — Calidad de código por tipo y severidad SonarQube"
        ))

        # Listado completo, ordenado por severidad y archivo
        order = {s: i for i, s in enumerate(QUALITY_SEV_ORDER)}
        quality = sorted(quality, key=lambda f: (order[self._quality_sev(f.get("severity"))],
                                                 f.get("file", ""), str(f.get("line", ""))))
        rows = [self._head_cells(["#", "Tipo", "Severidad", "Regla", "Ubicación",
                                  "Descripción"])]
        for idx, f in enumerate(quality, start=1):
            rows.append([
                self.cell(idx), self.cell(f.get("kind", "")),
                self.cell(QUALITY_SEV_ES[self._quality_sev(f.get("severity"))]),
                self.cell(f.get("rule", ""), mono=True),
                self.cell(f.get("location", ""), mono=True),
                self.cell(f.get("description", "")),
            ])
        t = Table(rows, colWidths=[0.4 * inch, 0.7 * inch, 0.95 * inch, 0.85 * inch,
                                   1.7 * inch, 1.9 * inch], repeatRows=1)
        t.setStyle(self._table_style())
        el.append(self.spaced(t))
        return el

    def finding_detail_blocks(self, finding):
        blocks = [
            ("Clasificación", finding.get("clasificacion", ""), False),
            ("Tipo", finding.get("kind", ""), False),
            ("Regla", finding.get("rule", ""), True),
            ("Archivo", finding.get("file", ""), True),
            ("Línea", finding.get("line", ""), False),
            ("Descripción", finding.get("description", ""), False),
        ]
        for key, label, mono in [
            ("probabilidad", "Probabilidad de explotación", False),
            ("category", "Categoría de seguridad", False),
            ("impacts", "Impactos por calidad de software", False),
            ("effort", "Esfuerzo estimado", False),
            ("status", "Estado", False),
            ("resolution", "Resolución", False),
            ("author", "Autor", False),
            ("date", "Fecha de creación", False),
            ("tags", "Etiquetas", False),
            ("flows", "Flujo de ejecución asociado", True),
        ]:
            if finding.get(key):
                blocks.append((label, finding[key], mono))
        # next.sonarqube.com y no la instancia local, a la que los equipos de
        # desarrollo no tienen acceso. Se resuelve al maquetar: ver sm_references.
        if finding.get("rule"):
            blocks.append(("Referencias",
                           Refs([sonar_reference(finding["rule"])]), False))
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
    parser.add_argument("--pdf-out", default="")
    parser.add_argument("--json-only", action="store_true",
                        help="Solo descarga y guarda el JSON; el PDF lo genera "
                             "batch_generate_reports.py")
    parser.add_argument("--repo", default="")
    parser.add_argument("--branch", default="")
    parser.add_argument("--build", default="0")
    parser.add_argument("--commit", default="")
    parser.add_argument("--repo-url", default="")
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
        if args.json_only:
            return
    else:
        json_path = args.json_in
        if not json_path:
            print("[SonarQube] El modo file requiere --json-in")
            sys.exit(0)

    if not args.pdf_out:
        print("[SonarQube] Falta --pdf-out (o use --json-only con --mode api)")
        sys.exit(0)

    SonarQubeReport(
        json_path, args.pdf_out,
        repo_name=args.repo, branch_name=args.branch,
        build_number=args.build, commit_sha=args.commit,
        repo_url=args.repo_url,
    ).build()


if __name__ == "__main__":
    main()

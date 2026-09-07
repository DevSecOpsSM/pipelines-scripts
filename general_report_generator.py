#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
general_report_generator.py — Reporte consolidado DevSecOps → PDF institucional
================================================================================

Une los resultados de los OCHO motores del pipeline en un único PDF ejecutivo.

Alcance deliberadamente MECANIZADO (decisión del área de Ciberseguridad):
    · Todo el contenido se deriva determinísticamente de los JSON nativos.
    · No hay generación de narrativa por IA, ni correlación interpretativa,
      ni redacción de planes de acción específicos por hallazgo.
    · El plan de remediación se expresa por severidad, tomando los SLA de la
      tabla CVSSv3 institucional — no acciones puntuales redactadas.

Esto garantiza que el documento sea 100 % reproducible y auditable: dos
ejecuciones sobre el mismo commit producen exactamente el mismo contenido.

Uso:
    python3 general_report_generator.py
        --reports-dir {REPO}_Cybersecurity_Reports
        --pdf-out RUTA.pdf
        --repo NOMBRE --branch RAMA --build N
        [--commit SHA] [--repo-url URL] [--workdir RUTA]
"""

import argparse
import os

from reportlab.lib.units import inch
from reportlab.platypus import (
    PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table,
)

from sm_findings_loader import aggregate, load_all
from sm_report_style import (
    CVSS_TABLE, DETAIL_MAX_CHARS, ELLIPSIS, PAGE_MARGIN_BOTTOM, PAGE_MARGIN_LEFT,
    PAGE_MARGIN_RIGHT, PAGE_MARGIN_TOP, SEV_FILL, SEV_ORDER, SPACE_AFTER_TABLE,
    SPACE_BEFORE_TABLE, SMReportBase, NumberedCanvas, esc,
)


class GeneralReport(SMReportBase):

    TOOL_KEY = "GENERAL"
    TOOL_NAME = "Reporte Consolidado DevSecOps"
    TOOL_CATEGORY = "Análisis integral de seguridad"
    TOOL_DESCRIPTION = (
        "Consolida los resultados de las ocho herramientas del pipeline DevSecOps "
        "(Semgrep, Gitleaks, Trivy, OWASP Dependency-Check, KICS, Checkov, Hadolint y "
        "SonarQube) bajo una escala de severidad homologada."
    )

    def __init__(self, reports_dir, pdf_path, **kwargs):
        self.reports_dir = reports_dir
        self.workdir = kwargs.pop("workdir", "")
        # El reporte consolidado no lee un JSON propio: agrega los de las 8 fuentes.
        super().__init__(os.devnull, pdf_path, **kwargs)
        self.results = []

    def load(self):
        self.results = load_all(
            self.reports_dir, self.repo_name,
            branch_name=self.branch_name, build_number=self.build_number,
            commit_sha=self.commit_sha, repo_url=self.repo_url,
            workdir=self.workdir,
        )
        for entry in self.results:
            for finding in entry["findings"]:
                enriched = dict(finding)
                enriched["tool"] = entry["tool"]
                # La severidad ya viene homologada por el mapeo de su herramienta
                # de origen; se fija aquí para que el consolidado no la reinterprete.
                enriched["severity"] = (
                    finding.get("severity_homologada") or finding.get("severity")
                )
                self.findings.append(enriched)
        self.load_error = ""

    # ── Secciones propias del consolidado ──────────────────────────────────

    def cover_subtitle(self):
        return "Consolidado de los ocho motores del pipeline DevSecOps"

    def toc_entries(self):
        return [
            "1. Resumen",
            "2. Distribución por severidad y criticidad",
            "3. Umbrales CVSSv3 y acuerdos de nivel de servicio",
            "4. Alcance y cobertura por herramienta",
            "5. Hallazgos consolidados de los ocho motores",
            "6. Plan de remediación por severidad",
            "7. Nota metodológica",
        ]

    def coverage_section(self):
        el = [
            PageBreak(),
            Paragraph("4. Alcance y cobertura por herramienta", self.styles["SMH1"]),
            Paragraph(
                "Detalle de las ocho herramientas ejecutadas por el pipeline, su "
                "categoría de análisis y el número de hallazgos aportados por cada una. "
                "Una herramienta marcada como no evaluada indica que su archivo de "
                "resultados no estuvo disponible o no pudo procesarse: en ese caso su "
                "ausencia de hallazgos NO debe interpretarse como ausencia de riesgo.",
                self.styles["SMBody"],
            ),
        ]

        rows = [self._head_cells(
            ["Herramienta", "Categoría", "Estado", "Crít.", "Alta", "Media",
             "Baja", "Info", "Total"],
            dense=True,
        )]
        for entry in self.results:
            counts = entry["counts"]
            if entry["error"]:
                estado = f"No evaluada — {entry['error']}"
            elif entry["total"] == 0:
                estado = "Ejecutada · sin hallazgos"
            else:
                estado = "Ejecutada · con hallazgos"
            num = self.styles["SMCellMicroNum"]
            rows.append([
                self.cell(entry["tool"], micro=True),
                self.cell(entry["category"], micro=True),
                self.cell(estado, micro=True),
                Paragraph(str(counts["CRITICAL"]), num),
                Paragraph(str(counts["HIGH"]), num),
                Paragraph(str(counts["MEDIUM"]), num),
                Paragraph(str(counts["LOW"]), num),
                Paragraph(str(counts["INFO"]), num),
                Paragraph(str(entry["total"]), num),
            ])

        totals = aggregate(self.results)
        micro = self.styles["SMCellMicro"]
        num = self.styles["SMCellMicroNum"]
        rows.append([
            Paragraph("<b>TOTAL</b>", micro),
            self.cell("", micro=True), self.cell("", micro=True),
            Paragraph(f"<b>{totals['CRITICAL']}</b>", num),
            Paragraph(f"<b>{totals['HIGH']}</b>", num),
            Paragraph(f"<b>{totals['MEDIUM']}</b>", num),
            Paragraph(f"<b>{totals['LOW']}</b>", num),
            Paragraph(f"<b>{totals['INFO']}</b>", num),
            Paragraph(f"<b>{sum(totals.values())}</b>", num),
        ])

        # Los anchos suman exactamente el ancho útil (6,5"). Antes lo excedían y
        # reportlab compensaba estrujando las columnas numéricas: de ahí los
        # encabezados partidos ("Med / ia", "Tota / l"). Ahora cada columna se
        # dimensiona por su contenido real medido: "OWASP Dependency-Check" son
        # 95,9 pt y "Ejecutada · con hallazgos" 85,5 pt, y ambos caben en un
        # renglón. Las seis columnas de conteo van centradas y con relleno
        # lateral mínimo.
        table = Table(
            rows,
            colWidths=[1.48 * inch, 1.26 * inch, 1.36 * inch, 0.40 * inch,
                       0.40 * inch, 0.40 * inch, 0.40 * inch, 0.40 * inch,
                       0.40 * inch],
            repeatRows=1,
        )
        style = self._table_style(body_font_size=7.5)
        style.add("LEFTPADDING", (0, 0), (2, -1), 4)
        style.add("RIGHTPADDING", (0, 0), (2, -1), 4)
        style.add("LEFTPADDING", (3, 0), (-1, -1), 2)
        style.add("RIGHTPADDING", (3, 0), (-1, -1), 2)
        style.add("ALIGN", (3, 0), (-1, -1), "CENTER")
        table.setStyle(style)
        el.append(Spacer(1, SPACE_BEFORE_TABLE))
        el.append(table)
        el.append(Spacer(1, SPACE_AFTER_TABLE))
        return el

    def findings_table_section(self):
        """Hallazgos consolidados agrupados por herramienta, sin recortes."""
        el = [
            PageBreak(),
            Paragraph("5. Hallazgos consolidados de los ocho motores",
                      self.styles["SMH1"]),
        ]

        total = len(self.findings)
        if not total:
            el.append(Paragraph(
                "Ninguna de las ocho herramientas reportó hallazgos en el alcance "
                "analizado.", self.styles["SMBody"],
            ))
            return el

        el.append(Paragraph(
            f"Se listan la totalidad de los <b>{total}</b> hallazgos detectados, "
            f"agrupados por herramienta de origen y ordenados por severidad "
            f"descendente dentro de cada grupo. Los campos que superan los "
            f"{DETAIL_MAX_CHARS} caracteres se muestran recortados y terminan en "
            f"«{ELLIPSIS}».",
            self.styles["SMBody"],
        ))

        for entry in self.results:
            if not entry["findings"]:
                continue

            el.append(Paragraph(
                f"5.{self.results.index(entry) + 1} {esc(entry['tool'])} "
                f"— {entry['total']} hallazgo(s)",
                self.styles["SMH2"],
            ))

            ordered = sorted(
                entry["findings"],
                key=lambda f: SEV_ORDER.index(
                    f.get("severity_homologada")
                    or self.sev(f.get("severity"))),
            )

            def _row(finding):
                return [
                    self.sev_cell(finding.get("severity")),
                    self.cell(finding.get("rule_short") or finding.get("rule", "")),
                    self.cell(finding.get("location", ""), mono=True),
                    self.cell(finding.get("description", "")),
                ]

            el.append(Spacer(1, SPACE_BEFORE_TABLE))
            el.append(self.build_findings_table(
                ordered,
                ["Sev.", "Identificador", "Ubicación", "Descripción"],
                [0.92 * inch, 1.45 * inch, 1.78 * inch, 2.35 * inch],
                _row,
                font_size=7.5,
            ))
            el.append(Spacer(1, SPACE_AFTER_TABLE))

        return el

    def remediation_plan_section(self):
        el = [
            PageBreak(),
            Paragraph("6. Plan de remediación por severidad", self.styles["SMH1"]),
            Paragraph(
                "El siguiente plan se deriva directamente de la política institucional "
                "de gestión de vulnerabilidades. Los plazos corresponden a los acuerdos "
                "de nivel de servicio definidos por severidad; la priorización concreta "
                "de cada hallazgo dentro de su franja corresponde al equipo responsable "
                "del repositorio.",
                self.styles["SMBody"],
            ),
        ]

        totals = aggregate(self.results)
        prioridad = {
            "CRITICAL": "P1", "HIGH": "P1", "MEDIUM": "P2",
            "LOW": "P3", "INFO": "P4",
        }
        accion = {
            "CRITICAL": "Corregir de inmediato. Bloquea el paso a producción.",
            "HIGH": "Corregir antes del cierre del sprint en curso. Bloquea el paso a producción.",
            "MEDIUM": "Planificar corrección dentro del mes. Bloquea el paso a producción.",
            "LOW": "Incorporar al backlog priorizado del equipo.",
            "INFO": "Atender por mejora continua, sin plazo comprometido.",
        }

        rows = [self._head_cells(
            ["Prio.", "Severidad", "Hallazgos", "SLA de remediación", "Acción requerida"]
        )]
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = totals.get(sev, 0)
            if count == 0:
                continue
            rows.append([
                self.cell(prioridad[sev]),
                self.sev_cell(sev),
                self.cell(count),
                self.cell(CVSS_TABLE[sev][2]),
                self.cell(accion[sev]),
            ])

        if len(rows) == 1:
            el.append(Paragraph(
                "No se requieren acciones de remediación: ninguna herramienta reportó "
                "hallazgos.", self.styles["SMBody"],
            ))
            return el

        table = Table(
            rows,
            colWidths=[0.55 * inch, 1.20 * inch, 0.85 * inch, 1.55 * inch, 2.35 * inch],
            repeatRows=1,
        )
        style = self._table_style()
        row_idx = 1
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            if totals.get(sev, 0) == 0:
                continue
            style.add("BACKGROUND", (1, row_idx), (1, row_idx), SEV_FILL[sev])
            row_idx += 1
        table.setStyle(style)
        el.append(Spacer(1, SPACE_BEFORE_TABLE))
        el.append(table)
        el.append(Spacer(1, SPACE_AFTER_TABLE))

        el.append(Paragraph(
            "<b>Recordatorio para el equipo de desarrollo:</b> el detalle técnico "
            "completo de cada hallazgo — archivo, línea, fragmento de código, "
            "referencias y remediación sugerida por la herramienta — está disponible "
            "en el PDF individual de cada motor, incluido en esta misma entrega. Las "
            "correcciones deben validarse contra la lógica de negocio del servicio "
            "antes de desplegarse.",
            self.styles["SMBody"],
        ))
        return el

    def methodology_section(self):
        return [
            PageBreak(),
            Paragraph("7. Nota metodológica", self.styles["SMH1"]),
            Paragraph(
                "Este documento se genera de forma completamente automatizada a partir "
                "de los archivos JSON nativos que producen las ocho herramientas del "
                "pipeline. No incluye interpretación editorial, correlación entre "
                "hallazgos de distintas herramientas ni recomendaciones redactadas caso "
                "por caso: su propósito es constituir el registro consolidado, "
                "reproducible y auditable del análisis ejecutado.",
                self.styles["SMBody"],
            ),
            Paragraph(
                "<b>Homologación de severidades.</b> Cada herramienta emplea su propia "
                "escala. Para poder consolidar cifras comparables, todas se homologan a "
                "la escala institucional (Crítica, Alta, Media, Baja, Informativa) "
                "aplicando el mismo criterio que utiliza el Quality Gate del pipeline. "
                "Los hallazgos que la herramienta de origen no clasifica se reportan "
                "como «sin clasificar» y no se descartan.",
                self.styles["SMBody"],
            ),
            Paragraph(
                "<b>Hallazgos históricos.</b> Los secretos detectados por Gitleaks se "
                "clasifican según sigan presentes en el árbol de trabajo o existan "
                "únicamente en el historial de commits. En ambos casos se consideran "
                "credenciales comprometidas que requieren rotación.",
                self.styles["SMBody"],
            ),
            Paragraph(
                "<b>Exhaustividad.</b> Los reportes de este pipeline no aplican límite "
                "de cantidad: se incluye la totalidad de los hallazgos con todos los "
                f"campos que expone cada motor. El único recorte es de extensión — los "
                f"valores que superan los {DETAIL_MAX_CHARS} caracteres se muestran "
                f"terminados en «{ELLIPSIS}» y su etiqueta lo advierte con la palabra "
                "«parcial» —, aplicado para que fragmentos de código o mensajes de "
                "commit de varias páginas no desborden la tabla. El contenido íntegro "
                "está en el JSON y el SARIF nativos que acompañan a esta entrega.",
                self.styles["SMBody"],
            ),
            Paragraph(
                f"<b>Trazabilidad.</b> Código del documento: {esc(self.doc_code)} · "
                f"Repositorio: {esc(self.repo_name)} · Rama: {esc(self.branch_name)} · "
                f"Commit: {esc(self.commit_sha or 'no informado')} · "
                f"Ejecución Jenkins: build #{esc(self.build_number)}.",
                self.styles["SMBody"],
            ),
        ]

    # ── Construcción ───────────────────────────────────────────────────────

    def build(self):
        self.run_load()

        doc = SimpleDocTemplate(
            self.pdf_path,
            pagesize=(8.5 * 72, 11 * 72),
            topMargin=PAGE_MARGIN_TOP, bottomMargin=PAGE_MARGIN_BOTTOM,
            leftMargin=PAGE_MARGIN_LEFT, rightMargin=PAGE_MARGIN_RIGHT,
            title=f"Reporte Consolidado DevSecOps — {self.repo_name}",
            author="Área de Ciberseguridad · Simón Movilidad",
            subject=self.doc_code,
        )

        elements = []
        elements.extend(self.cover())
        elements.extend(self.executive_summary())
        elements.extend(self.severity_section())
        elements.extend(self.cvss_section())
        elements.extend(self.coverage_section())
        elements.extend(self.findings_table_section())
        elements.extend(self.remediation_plan_section())
        elements.extend(self.methodology_section())

        doc.build(
            elements,
            onFirstPage=self._draw_page_furniture,
            onLaterPages=self._draw_page_furniture,
            canvasmaker=NumberedCanvas,
        )

        totals = aggregate(self.results)
        print(f"[Consolidado] PDF generado: {self.pdf_path}")
        print(f"[Consolidado] {sum(totals.values())} hallazgo(s) de "
              f"{len([r for r in self.results if r['total']])} herramienta(s) — "
              f"C:{totals['CRITICAL']} A:{totals['HIGH']} M:{totals['MEDIUM']} "
              f"B:{totals['LOW']} I:{totals['INFO']} ?:{totals['UNKNOWN']}")

    def executive_summary(self, extra_paragraphs=None):
        totals = aggregate(self.results)
        evaluadas = [r for r in self.results if not r["error"]]
        no_evaluadas = [r for r in self.results if r["error"]]

        extra = [
            f"<b>Cobertura del análisis:</b> se ejecutaron {len(evaluadas)} de "
            f"{len(self.results)} herramientas con resultado procesable."
        ]
        if no_evaluadas:
            extra.append(
                "<b>Herramientas no evaluadas:</b> "
                + esc(", ".join(f"{r['tool']} ({r['error']})" for r in no_evaluadas))
                + ". Su ausencia de hallazgos no constituye evidencia de ausencia de riesgo."
            )

        con_hallazgos = [r for r in self.results if r["total"] > 0]
        if con_hallazgos:
            detalle = " · ".join(
                f"{r['tool']}: {r['total']}" for r in
                sorted(con_hallazgos, key=lambda r: r["total"], reverse=True)
            )
            extra.append(f"<b>Distribución por herramienta:</b> {esc(detalle)}.")

        return super().executive_summary(extra_paragraphs=extra)


def main():
    parser = argparse.ArgumentParser(
        description="Genera el reporte consolidado DevSecOps en PDF"
    )
    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--pdf-out", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--branch", default="")
    parser.add_argument("--build", default="0")
    parser.add_argument("--commit", default="")
    parser.add_argument("--repo-url", default="")
    parser.add_argument("--workdir", default="")
    args = parser.parse_args()

    GeneralReport(
        args.reports_dir, args.pdf_out,
        repo_name=args.repo, branch_name=args.branch,
        build_number=args.build, commit_sha=args.commit,
        repo_url=args.repo_url, workdir=args.workdir,
    ).build()


if __name__ == "__main__":
    main()

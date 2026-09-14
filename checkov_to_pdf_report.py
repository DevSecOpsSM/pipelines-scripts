#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
checkov_to_pdf_report.py — Checkov (IaC · secretos · Dockerfile) → PDF institucional

Uso:
    python3 checkov_to_pdf_report.py <json> <pdf> --repo NOMBRE --branch RAMA
                                     --build N [--commit SHA] [--repo-url URL]

Checkov puede emitir el JSON en dos formas según cuántos frameworks encuentre:
    · objeto único  {check_type, results, summary}
    · lista         [{check_type, ...}, {check_type, ...}]
Ambas se manejan aquí.

Checkov no publica severidad en su edición open source: todo control fallido se
homologa como ALTA, igual que en GitHub Actions. Cada hallazgo enlaza al código
fuente de su check en GitHub, resuelto contra el índice oficial de políticas
(ver sm_references).
"""

from collections import defaultdict

from sm_references import checkov_reference
from sm_report_style import Refs, SMReportBase, standard_cli

# Severidad por defecto de un control fallido sin severidad nativa.
#
# La edición open source de Checkov no publica `severity` (es exclusivo de
# Prisma Cloud). El workflow gemelo sec-iac-terraform.yml de GitHub Actions
# asume ALTA en ese caso, y aquí se replica ese criterio: si los dos motores
# clasificaran distinto, el mismo control fallido caería en SLA distintos
# (7 frente a 30 días) según qué pipeline lo reportara.
DEFAULT_SEVERITY = "HIGH"


def derive_severity(check_id: str, native) -> str:
    """Usa la severidad nativa si existe; si no, aplica la de por defecto."""
    if native:
        if isinstance(native, dict):
            return native.get("value", DEFAULT_SEVERITY)
        return str(native)
    return DEFAULT_SEVERITY


class CheckovReport(SMReportBase):

    TOOL_KEY = "CHECKOV"
    TOOL_NAME = "Checkov"
    TOOL_CATEGORY = "Seguridad de Infraestructura como Código"
    TOOL_DESCRIPTION = (
        "Evalúa infraestructura como código, Dockerfiles, manifiestos de Kubernetes y "
        "secretos embebidos contra el catálogo de políticas de Bridgecrew/Prisma Cloud. "
        "Reporta tanto controles fallidos como aprobados."
    )

    def load(self):
        data = self.read_json()
        if data is None:
            return
        self.raw = data

        reports = data if isinstance(data, list) else [data]

        by_framework = defaultdict(int)
        by_check = defaultdict(int)
        total_passed = 0
        total_failed = 0
        total_skipped = 0

        for report in reports:
            if not isinstance(report, dict):
                continue

            framework = report.get("check_type", "desconocido")
            summary = report.get("summary", {}) or {}
            total_passed += summary.get("passed", 0) or 0
            total_failed += summary.get("failed", 0) or 0
            total_skipped += summary.get("skipped", 0) or 0

            results = report.get("results", {}) or {}
            for check in results.get("failed_checks", []) or []:
                check_id = check.get("check_id", "sin identificador")
                severity = derive_severity(check_id, check.get("severity"))

                code_block = check.get("code_block") or []
                snippet = "\n".join(
                    f"{entry[0]}: {str(entry[1]).rstrip()}"
                    for entry in code_block
                    if isinstance(entry, (list, tuple)) and len(entry) >= 2
                )

                line_range = check.get("file_line_range") or []
                line_display = (
                    f"{line_range[0]}-{line_range[1]}"
                    if len(line_range) >= 2 else "N/D"
                )

                self.findings.append({
                    "severity": severity,
                    "rule": check_id,
                    "location": f"{check.get('file_path', 'archivo desconocido')}:{line_display}",
                    "file": check.get("file_path", ""),
                    "line": line_display,
                    "framework": framework,
                    "description": check.get("check_name", "Sin descripción"),
                    "resource": check.get("resource", ""),
                    "snippet": snippet,
                    "caller_file": check.get("caller_file_path", "") or "",
                    "evaluated_keys": ", ".join(
                        (check.get("check_result", {}) or {}).get("evaluated_keys", []) or []
                    ),
                })

                by_framework[framework] += 1
                by_check[check_id] += 1

        self.extra_stats = {
            "Controles fallidos por framework": dict(by_framework),
            "Controles fallidos por identificador": dict(by_check),
            "Resumen de ejecución": {
                "Controles aprobados": total_passed,
                "Controles fallidos": total_failed,
                "Controles omitidos": total_skipped,
            },
        }
        self.totals = {
            "passed": total_passed,
            "failed": total_failed,
            "skipped": total_skipped,
        }

    def executive_summary(self, extra_paragraphs=None):
        totals = getattr(self, "totals", {})
        extra = []
        if totals:
            evaluated = totals.get("passed", 0) + totals.get("failed", 0)
            if evaluated:
                rate = totals.get("passed", 0) / evaluated * 100
                extra.append(
                    f"<b>Cobertura de controles:</b> se evaluaron {evaluated} controles, "
                    f"de los cuales {totals.get('passed', 0)} resultaron aprobados "
                    f"({rate:.1f} %), {totals.get('failed', 0)} fallidos y "
                    f"{totals.get('skipped', 0)} omitidos por excepción documentada."
                )
        extra.append(
            "<b>Criterio de severidad:</b> la edición open source de Checkov no publica "
            "severidad por control, por lo que todo control fallido se homologa como "
            "ALTA. Es el mismo criterio que aplica el análisis de GitHub Actions sobre "
            "este repositorio: si ambos clasificaran distinto, el mismo control caería "
            "en plazos de remediación diferentes según qué pipeline lo reportara."
        )
        return super().executive_summary(extra_paragraphs=extra)

    def finding_detail_blocks(self, finding):
        blocks = [
            ("Identificador del control", finding.get("rule", ""), False),
            ("Descripción del control", finding.get("description", ""), False),
            ("Archivo", finding.get("file", ""), True),
            ("Líneas", finding.get("line", ""), False),
            ("Framework", finding.get("framework", ""), False),
        ]
        for key, label, mono in [
            ("resource", "Recurso evaluado", True),
            ("evaluated_keys", "Claves evaluadas", True),
            ("caller_file", "Archivo invocante", True),
            ("snippet", "Fragmento de código", True),
        ]:
            if finding.get(key):
                blocks.append((label, finding[key], mono))
        # Se resuelve al maquetar la ficha y no en load(): ver sm_references.
        blocks.append(("Referencias", Refs([checkov_reference(
            finding.get("rule", ""), finding.get("framework", ""))]), False))
        return blocks


if __name__ == "__main__":
    standard_cli(CheckovReport, "Genera el PDF institucional de Checkov")

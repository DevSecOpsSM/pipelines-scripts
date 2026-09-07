#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hadolint_to_pdf_report.py — Hadolint (linter de Dockerfile) → PDF institucional

Uso:
    python3 hadolint_to_pdf_report.py <json> <pdf> --repo NOMBRE --branch RAMA
                                      --build N [--commit SHA] [--repo-url URL]

Motor nuevo del pipeline Jenkins (paridad con GitHub Actions).

Consume el JSON nativo de Hadolint (`hadolint --format json`) y enriquece cada
hallazgo con el enlace oficial a la documentación de la regla (wiki de Hadolint
para reglas DL*, wiki de ShellCheck para reglas SC*), de modo que el equipo de
desarrollo pueda consultar la remediación exacta sin salir del reporte.

Homologación de severidad (Hadolint → escala institucional):
    error   → MEDIA        incumplimiento de buena práctica con impacto real
    warning → BAJA         advertencia de construcción de imagen
    info    → INFORMATIVA
    style   → INFORMATIVA
"""

from collections import defaultdict

from sm_report_style import SMReportBase, standard_cli

HADOLINT_WIKI = "https://github.com/hadolint/hadolint/wiki/"
SHELLCHECK_WIKI = "https://www.shellcheck.net/wiki/"


def rule_reference(code: str) -> str:
    """Construye el enlace oficial de documentación según el prefijo de la regla."""
    code = str(code or "").strip()
    if code.upper().startswith("DL"):
        return f"{HADOLINT_WIKI}{code}"
    if code.upper().startswith("SC"):
        return f"{SHELLCHECK_WIKI}{code}"
    return ""


class HadolintReport(SMReportBase):

    TOOL_KEY = "HADOLINT"
    TOOL_NAME = "Hadolint"
    TOOL_CATEGORY = "Análisis de buenas prácticas en Dockerfile"
    TOOL_DESCRIPTION = (
        "Analiza los Dockerfile del repositorio contra el catálogo de reglas de Hadolint "
        "y ShellCheck, detectando construcciones inseguras de imagen: ejecución como "
        "root, etiquetas de versión no fijadas, uso indebido de ADD, ausencia de "
        "HEALTHCHECK y errores en los comandos de shell embebidos."
    )

    # La columna de severidad se dimensiona para "INFORMATIVA" — la etiqueta más
    # larga que produce este motor — en un solo renglón.
    SUMMARY_COL_RATIOS = (0.14, 0.13, 0.27, 0.46)

    # Paridad con sec-containers.yml de GitHub Actions.
    SEVERITY_MAP = {"ERROR": "MEDIUM", "WARNING": "LOW",
                    "INFO": "INFO", "STYLE": "INFO"}

    def load(self):
        data = self.read_json()
        if data is None:
            return
        if not isinstance(data, list):
            self.load_error = "el JSON de Hadolint no es una lista de hallazgos"
            return
        self.raw = data

        by_rule = defaultdict(int)
        by_file = defaultdict(int)

        for item in data:
            code = item.get("code", "regla desconocida")
            file_path = item.get("file", "Dockerfile")
            line = item.get("line", "N/D")
            column = item.get("column", "")

            location = f"{file_path}:{line}"
            if column:
                location += f":{column}"

            self.findings.append({
                "severity": item.get("level", "info"),
                "rule": code,
                "location": location,
                "file": file_path,
                "line": line,
                "column": column,
                "description": item.get("message", "Sin descripción"),
                "references": rule_reference(code),
                "category": (
                    "ShellCheck (comando de shell)"
                    if str(code).upper().startswith("SC")
                    else "Hadolint (instrucción Dockerfile)"
                ),
            })

            by_rule[code] += 1
            by_file[file_path] += 1

        self.extra_stats = {
            "Hallazgos por regla": dict(by_rule),
            "Hallazgos por Dockerfile": dict(by_file),
        }

    def executive_summary(self, extra_paragraphs=None):
        extra = []
        if not self.findings and not self.load_error:
            extra.append(
                "<b>Nota de alcance:</b> un resultado sin hallazgos puede significar "
                "que el repositorio cumple las buenas prácticas de construcción de "
                "imagen, o que no contiene ningún Dockerfile. Verifique la sección de "
                "hallazgos por Dockerfile para distinguir ambos escenarios."
            )
        return super().executive_summary(extra_paragraphs=extra)

    def findings_columns(self):
        return ["Sev.", "Regla", "Archivo:Línea", "Descripción"]

    def finding_detail_blocks(self, finding):
        blocks = [
            ("Severidad", finding.get("severity", ""), False),
            ("Regla", finding.get("rule", ""), False),
            ("Origen de la regla", finding.get("category", ""), False),
            ("Archivo", finding.get("file", ""), True),
            ("Línea", finding.get("line", ""), False),
        ]
        if finding.get("column"):
            blocks.append(("Columna", finding["column"], False))
        blocks.append(("Descripción", finding.get("description", ""), False))
        if finding.get("references"):
            blocks.append(("Documentación oficial de la regla", finding["references"], False))
        return blocks


if __name__ == "__main__":
    standard_cli(HadolintReport, "Genera el PDF institucional de Hadolint")

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
semgrep_to_pdf_report.py — Semgrep (SAST) → PDF institucional

Uso:
    python3 semgrep_to_pdf_report.py <json> <pdf> --repo NOMBRE --branch RAMA
                                     --build N [--commit SHA] [--repo-url URL]

Motor nuevo del pipeline Jenkins (paridad con GitHub Actions).

Consume el JSON nativo de Semgrep (`semgrep scan --json`) y expone todos los
metadatos que el motor publica por hallazgo: regla, mensaje, líneas de inicio y
fin, fragmento de código real, CWE, categoría OWASP, confianza, impacto,
tecnología, y las referencias de la regla como hipervínculos clicables.

Homologación de severidad (Semgrep → escala institucional):
    ERROR   → ALTA        problema de seguridad confirmado
    WARNING → MEDIA       problema relevante que requiere revisión
    INFO    → BAJA        sugerencia o buena práctica
"""

from collections import defaultdict

from sm_report_style import SMReportBase, standard_cli


class SemgrepReport(SMReportBase):

    TOOL_KEY = "SEMGREP"
    TOOL_NAME = "Semgrep"
    TOOL_CATEGORY = "Análisis estático de código (SAST)"
    TOOL_DESCRIPTION = (
        "Analiza el código fuente contra reglas de seguridad de OWASP Top 10, detección "
        "de secretos, auditoría de seguridad, gosec y transporte inseguro, con cobertura "
        "multilenguaje (Go, Python, JavaScript/TypeScript, Java, C#, PHP, Ruby y otros)."
    )

    SUMMARY_COL_RATIOS = (0.09, 0.24, 0.24, 0.12, 0.31)

    # Paridad con sec-sast.yml de GitHub Actions.
    SEVERITY_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}

    def load(self):
        data = self.read_json()
        if data is None:
            return
        self.raw = data

        by_rule = defaultdict(int)
        by_file = defaultdict(int)
        by_owasp = defaultdict(int)

        for result in data.get("results", []) or []:
            extra = result.get("extra", {}) or {}
            metadata = extra.get("metadata", {}) or {}

            check_id = result.get("check_id", "regla desconocida")
            path = result.get("path", "archivo desconocido")
            start = (result.get("start", {}) or {}).get("line", "N/D")
            end = (result.get("end", {}) or {}).get("line", "")
            line_display = f"{start}-{end}" if end and end != start else str(start)

            def _as_text(value):
                if isinstance(value, list):
                    return ", ".join(str(v) for v in value)
                return str(value) if value else ""

            owasp = _as_text(metadata.get("owasp"))
            cwe = _as_text(metadata.get("cwe"))

            references = []
            for key in ("references", "source", "shortlink", "semgrep.dev"):
                value = metadata.get(key)
                if isinstance(value, list):
                    references.extend(str(v) for v in value)
                elif value:
                    references.append(str(value))

            self.findings.append({
                "severity": extra.get("severity", "INFO"),
                "rule": check_id,
                "rule_short": check_id.split(".")[-1],
                "location": f"{path}:{line_display}",
                "file": path,
                "line": line_display,
                "description": extra.get("message", "Sin descripción"),
                "snippet": extra.get("lines", ""),
                "cwe": cwe,
                "owasp": owasp,
                "category": _as_text(metadata.get("category")),
                "technology": _as_text(metadata.get("technology")),
                "confidence": _as_text(metadata.get("confidence")),
                "impact": _as_text(metadata.get("impact")),
                "likelihood": _as_text(metadata.get("likelihood")),
                "subcategory": _as_text(metadata.get("subcategory")),
                "vulnerability_class": _as_text(metadata.get("vulnerability_class")),
                "fix": extra.get("fix", ""),
                "references": "\n".join(references),
            })

            by_rule[check_id.split(".")[-1]] += 1
            by_file[path] += 1
            if owasp:
                by_owasp[owasp] += 1

        # Los errores de análisis de Semgrep se reportan como informativos:
        # indican archivos que el motor no pudo procesar (cobertura incompleta).
        for error in data.get("errors", []) or []:
            message = error.get("message") or error.get("long_msg") or str(error)
            self.findings.append({
                "severity": "INFO",
                "rule": f"semgrep-error:{error.get('type', 'desconocido')}",
                "location": error.get("path", "N/D"),
                "file": error.get("path", ""),
                "description": (
                    f"Semgrep no pudo analizar completamente este elemento: {message}. "
                    f"Implica cobertura parcial en el archivo indicado."
                ),
                "category": "Error de análisis",
            })

        self.extra_stats = {
            "Hallazgos por regla": dict(by_rule),
            "Hallazgos por archivo": dict(by_file),
            "Hallazgos por categoría OWASP": dict(by_owasp),
        }

    def findings_columns(self):
        return ["Sev.", "Regla", "Archivo:Línea", "CWE", "Descripción"]

    def finding_row(self, finding):
        return [
            self.sev_cell(finding.get("severity")),
            self.cell(finding.get("rule_short") or finding.get("rule", "")),
            self.cell(finding.get("location", ""), mono=True),
            self.cell(finding.get("cwe", "")),
            self.cell(finding.get("description", "")),
        ]

    def finding_detail_blocks(self, finding):
        blocks = [
            ("Severidad", finding.get("severity", ""), False),
            ("Regla (identificador completo)", finding.get("rule", ""), True),
            ("Archivo", finding.get("file", ""), True),
            ("Líneas", finding.get("line", ""), False),
            ("Descripción", finding.get("description", ""), False),
        ]
        for key, label, mono in [
            ("snippet", "Código detectado", True),
            ("cwe", "CWE", False),
            ("owasp", "Categoría OWASP", False),
            ("vulnerability_class", "Clase de vulnerabilidad", False),
            ("category", "Categoría", False),
            ("subcategory", "Subcategoría", False),
            ("technology", "Tecnología", False),
            ("confidence", "Confianza", False),
            ("impact", "Impacto", False),
            ("likelihood", "Probabilidad", False),
            ("fix", "Corrección propuesta por la regla", True),
            ("references", "Referencias", False),
        ]:
            if finding.get(key):
                blocks.append((label, finding[key], mono))
        return blocks


if __name__ == "__main__":
    standard_cli(SemgrepReport, "Genera el PDF institucional de Semgrep")

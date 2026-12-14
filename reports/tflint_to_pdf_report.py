#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tflint_to_pdf_report.py — TFLint (linter de Terraform) → PDF institucional

Uso:
    python3 tflint_to_pdf_report.py <json> <pdf> --repo NOMBRE --branch RAMA
                                    --build N [--commit SHA] [--repo-url URL]

Consume el JSON nativo de `tflint --format json`. TFLint complementa a Checkov
(que evalúa el cumplimiento de seguridad de los recursos) revisando la
corrección del propio código Terraform: atributos inexistentes o inválidos,
tipos de instancia que no existen, módulos sin versión fijada, sintaxis
obsoleta y variables sin uso.

Homologación de severidad (TFLint → escala institucional):
    error   → MEDIA        el código Terraform es inválido o fallará al aplicarse
    warning → BAJA         práctica obsoleta o riesgosa
    notice  → INFORMATIVA  recomendación de estilo o limpieza
"""

from collections import defaultdict

from sm_report_style import SMReportBase, extract_urls, standard_cli


class TFLintReport(SMReportBase):

    TOOL_KEY = "TFLINT"
    TOOL_NAME = "TFLint"
    TOOL_CATEGORY = "Análisis estático de código Terraform"
    TOOL_DESCRIPTION = (
        "Analiza los archivos Terraform del repositorio con TFLint y su catálogo de "
        "reglas, detectando errores que el plan no siempre muestra: argumentos "
        "inválidos, valores no admitidos por el proveedor, módulos sin versión "
        "fijada, sintaxis obsoleta y declaraciones sin uso."
    )

    SEVERITY_MAP = {"ERROR": "MEDIUM", "WARNING": "LOW", "NOTICE": "INFO",
                    "INFO": "INFO"}

    def load(self):
        data = self.read_json()
        if data is None:
            return
        if not isinstance(data, dict):
            self.load_error = "el JSON de TFLint no es un objeto con 'issues'"
            return
        self.raw = data

        by_rule = defaultdict(int)
        by_file = defaultdict(int)

        for item in data.get("issues", []) or []:
            rule = item.get("rule", {}) or {}
            name = rule.get("name", "regla desconocida")
            rng = item.get("range", {}) or {}
            path = rng.get("filename", "N/D")
            start = (rng.get("start") or {}).get("line", "N/D")
            end = (rng.get("end") or {}).get("line", start)
            line = f"{start}-{end}" if end and end != start else str(start)

            self.findings.append({
                "severity": rule.get("severity", "notice"),
                "rule": name,
                "location": f"{path}:{line}",
                "file": path,
                "line": line,
                "description": item.get("message", "Sin descripción"),
                "references": extract_urls(rule.get("link", "")),
                "category": "Terraform (código)",
            })
            by_rule[name] += 1
            by_file[path] += 1

        # Errores de ejecución de TFLint (módulos que no pudo cargar, etc.).
        for err in data.get("errors", []) or []:
            self.findings.append({
                "severity": "INFO",
                "rule": "tflint-error",
                "location": (err.get("range") or {}).get("filename", "N/D"),
                "file": (err.get("range") or {}).get("filename", ""),
                "description": (
                    f"TFLint no pudo analizar completamente este elemento: "
                    f"{err.get('message', '')}. Implica cobertura parcial."
                ),
                "category": "Error de análisis",
            })

        self.extra_stats = {
            "Hallazgos por regla": dict(by_rule),
            "Hallazgos por archivo": dict(by_file),
        }

    def finding_detail_blocks(self, finding):
        blocks = [
            ("Regla", finding.get("rule", ""), False),
            ("Archivo", finding.get("file", ""), True),
            ("Líneas", finding.get("line", ""), False),
            ("Descripción", finding.get("description", ""), False),
        ]
        if finding.get("references"):
            blocks.append(("Referencias", finding["references"], False))
        return [b for b in blocks if b[1]]


if __name__ == "__main__":
    standard_cli(TFLintReport, "Genera el PDF institucional de TFLint")

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kics_to_pdf_report.py — KICS (Keeping Infrastructure as Code Secure) → PDF institucional

Uso:
    python3 kics_to_pdf_report.py <json> <pdf> --repo NOMBRE --branch RAMA
                                  --build N [--commit SHA] [--repo-url URL]

Consume el JSON nativo de KICS y expone la TOTALIDAD de sus campos:
query_name, severity, category, platform, description, cloud_provider,
cwe, archivo, línea, valor esperado vs. valor real, y enlaces de documentación.
Sin truncamiento de contenido.
"""

from collections import defaultdict

from sm_report_style import SMReportBase, standard_cli


class KICSReport(SMReportBase):

    TOOL_KEY = "KICS"
    TOOL_NAME = "KICS"
    TOOL_CATEGORY = "Seguridad de Infraestructura como Código"
    TOOL_DESCRIPTION = (
        "Analiza archivos de infraestructura como código (Dockerfile, Docker Compose, "
        "Kubernetes, Terraform, CloudFormation, Ansible) contra un catálogo de consultas "
        "de configuración insegura mantenido por Checkmarx."
    )

    SUMMARY_COL_RATIOS = (0.09, 0.24, 0.24, 0.13, 0.30)

    # Paridad con sec-containers.yml de GitHub Actions.
    SEVERITY_MAP = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM",
                    "LOW": "LOW", "INFO": "INFO", "TRACE": "INFO"}

    def load(self):
        data = self.read_json()
        if data is None:
            return
        self.raw = data

        by_category = defaultdict(int)
        by_platform = defaultdict(int)

        for query in data.get("queries", []) or []:
            severity = query.get("severity", "UNKNOWN")
            category = query.get("category", "Sin categoría")
            platform = query.get("platform", "Desconocida")

            references = []
            for key in ("query_url", "documentation_url", "help_uri"):
                if query.get(key):
                    references.append(query[key])

            for file_info in query.get("files", []) or []:
                expected = file_info.get("expected_value", "")
                actual = file_info.get("actual_value", "")
                remediation = ""
                if expected or actual:
                    remediation = (
                        f"Valor esperado: {expected}\n"
                        f"Valor detectado: {actual}"
                    ).strip()

                self.findings.append({
                    "severity": severity,
                    "rule": query.get("query_name", "Consulta sin nombre"),
                    "location": f"{file_info.get('file_name', 'archivo desconocido')}"
                                f":{file_info.get('line', 'N/D')}",
                    "file": file_info.get("file_name", ""),
                    "line": file_info.get("line", ""),
                    "category": category,
                    "platform": platform,
                    "description": query.get("description", "Sin descripción"),
                    "cloud_provider": query.get("cloud_provider", ""),
                    "cwe": query.get("cwe", ""),
                    "snippet": file_info.get("issue_type", ""),
                    "remediation": remediation,
                    "references": "\n".join(references),
                    "query_id": query.get("query_id", ""),
                })

                by_category[category] += 1
                by_platform[platform] += 1

        self.extra_stats = {
            "Hallazgos por categoría": dict(by_category),
            "Hallazgos por plataforma": dict(by_platform),
        }

    def findings_columns(self):
        return ["Sev.", "Consulta", "Archivo:Línea", "Plataforma", "Descripción"]

    def finding_row(self, finding):
        return [
            self.sev_cell(finding.get("severity")),
            self.cell(finding.get("rule", "")),
            self.cell(finding.get("location", ""), mono=True),
            self.cell(finding.get("platform", "")),
            self.cell(finding.get("description", "")),
        ]

    def finding_detail_blocks(self, finding):
        blocks = [
            ("Severidad", finding.get("severity", ""), False),
            ("Consulta KICS", finding.get("rule", ""), False),
            ("Identificador", finding.get("query_id", ""), True),
            ("Archivo", finding.get("file", ""), True),
            ("Línea", finding.get("line", ""), False),
            ("Plataforma", finding.get("platform", ""), False),
            ("Categoría", finding.get("category", ""), False),
            ("Descripción", finding.get("description", ""), False),
        ]
        for key, label, mono in [
            ("cloud_provider", "Proveedor cloud", False),
            ("cwe", "CWE", False),
            ("snippet", "Tipo de incidencia", True),
            ("remediation", "Valores esperado / detectado", True),
            ("references", "Referencias", False),
        ]:
            if finding.get(key):
                blocks.append((label, finding[key], mono))
        return blocks


if __name__ == "__main__":
    standard_cli(KICSReport, "Genera el PDF institucional de KICS")

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
owasp_to_pdf_report.py — OWASP Dependency-Check (SCA) → PDF institucional

Uso:
    python3 owasp_to_pdf_report.py <json> <pdf> --repo NOMBRE --branch RAMA
                                   --build N [--commit SHA] [--repo-url URL]

Recorre el árbol dependencies[].vulnerabilities[] del JSON nativo y expone la
totalidad de la información: CVE, CVSS v2/v3 completo, CWE, paquetes afectados,
evidencia de identificación, versiones vulnerables y referencias con hipervínculo.
"""

from collections import defaultdict

from sm_report_style import SMReportBase, cvss_to_severity, standard_cli


class OWASPReport(SMReportBase):

    TOOL_KEY = "OWASP-DC"
    TOOL_NAME = "OWASP Dependency-Check"
    TOOL_CATEGORY = "Análisis de composición de software (SCA)"
    TOOL_DESCRIPTION = (
        "Identifica dependencias de terceros incluidas en el proyecto y las correlaciona "
        "contra la National Vulnerability Database (NVD) para reportar CVE conocidos, "
        "con su puntuación CVSS y vectores de ataque asociados."
    )

    SUMMARY_COL_RATIOS = (0.09, 0.16, 0.25, 0.12, 0.38)

    def load(self):
        data = self.read_json()
        if data is None:
            return
        self.raw = data

        dependencies = data.get("dependencies", []) or []
        by_dependency = defaultdict(int)
        by_severity_source = defaultdict(int)
        vulnerable_deps = 0

        for dep in dependencies:
            vulns = dep.get("vulnerabilities", []) or []
            if vulns:
                vulnerable_deps += 1

            file_name = dep.get("fileName", "dependencia desconocida")
            file_path = dep.get("filePath", "")

            packages = ", ".join(
                pkg.get("id", "") for pkg in (dep.get("packages") or []) if pkg.get("id")
            )
            evidence_parts = []
            evidence = dep.get("evidenceCollected", {}) or {}
            for kind in ("vendorEvidence", "productEvidence", "versionEvidence"):
                for item in evidence.get(kind, []) or []:
                    evidence_parts.append(
                        f"{kind}: {item.get('name', '')} = {item.get('value', '')} "
                        f"(fuente: {item.get('source', '')}, confianza: {item.get('confidence', '')})"
                    )

            for vuln in vulns:
                cvssv3 = vuln.get("cvssv3", {}) or {}
                cvssv2 = vuln.get("cvssv2", {}) or {}

                score = cvssv3.get("baseScore", cvssv2.get("score"))
                native_sev = vuln.get("severity", "")
                severity = native_sev if native_sev else cvss_to_severity(score)

                cvss_detail = []
                if cvssv3:
                    cvss_detail.append(
                        f"CVSS v3 — puntuación base: {cvssv3.get('baseScore', 'N/D')} "
                        f"({cvssv3.get('baseSeverity', 'N/D')})"
                    )
                    for key in ("attackVector", "attackComplexity", "privilegesRequired",
                                "userInteraction", "scope", "confidentialityImpact",
                                "integrityImpact", "availabilityImpact"):
                        if cvssv3.get(key):
                            cvss_detail.append(f"  · {key}: {cvssv3[key]}")
                if cvssv2:
                    cvss_detail.append(
                        f"CVSS v2 — puntuación: {cvssv2.get('score', 'N/D')} "
                        f"({cvssv2.get('severity', 'N/D')})"
                    )
                    if cvssv2.get("accessVector"):
                        cvss_detail.append(f"  · accessVector: {cvssv2['accessVector']}")

                references = []
                for ref in vuln.get("references", []) or []:
                    url = ref.get("url", "")
                    name = ref.get("name", "")
                    source = ref.get("source", "")
                    if url:
                        references.append(f"[{source or name}] {url}")
                    elif name:
                        references.append(f"[{source}] {name}")

                vulnerable_versions = []
                for soft in vuln.get("vulnerableSoftware", []) or []:
                    swid = (soft.get("software") or {}).get("id", "")
                    if swid:
                        vulnerable_versions.append(swid)

                self.findings.append({
                    "severity": severity,
                    "rule": vuln.get("name", "CVE desconocido"),
                    "location": file_name,
                    "file": file_name,
                    "file_path": file_path,
                    "description": vuln.get("description", "Sin descripción"),
                    "source": vuln.get("source", ""),
                    "cvss": "\n".join(cvss_detail),
                    "cwe": ", ".join(vuln.get("cwes", []) or []),
                    "packages": packages,
                    "evidence": "\n".join(evidence_parts),
                    "vulnerable_versions": "\n".join(vulnerable_versions),
                    "notes": vuln.get("notes", ""),
                    "references": "\n".join(references),
                })

                by_dependency[file_name] += 1
                by_severity_source[vuln.get("source", "desconocida")] += 1

        self.extra_stats = {
            "Vulnerabilidades por dependencia": dict(by_dependency),
            "Vulnerabilidades por fuente del aviso": dict(by_severity_source),
            "Resumen del análisis": {
                "Dependencias escaneadas": len(dependencies),
                "Dependencias vulnerables": vulnerable_deps,
                "Vulnerabilidades totales": len(self.findings),
            },
        }

    def findings_columns(self):
        return ["Sev.", "CVE", "Dependencia", "CWE", "Descripción"]

    def finding_row(self, finding):
        return [
            self.sev_cell(finding.get("severity")),
            self.cell(finding.get("rule", "")),
            self.cell(finding.get("location", ""), mono=True),
            self.cell(finding.get("cwe", "")),
            self.cell(finding.get("description", "")),
        ]

    def finding_detail_blocks(self, finding):
        blocks = [
            ("Severidad", finding.get("severity", ""), False),
            ("Identificador (CVE)", finding.get("rule", ""), False),
            ("Dependencia afectada", finding.get("file", ""), True),
            ("Ruta del artefacto", finding.get("file_path", ""), True),
            ("Descripción", finding.get("description", ""), False),
        ]
        for key, label, mono in [
            ("source", "Fuente del aviso", False),
            ("cvss", "Detalle CVSS", True),
            ("cwe", "CWE asociados", False),
            ("packages", "Identificadores de paquete", True),
            ("vulnerable_versions", "Versiones vulnerables", True),
            ("evidence", "Evidencia de identificación", True),
            ("notes", "Notas", False),
            ("references", "Referencias", False),
        ]:
            if finding.get(key):
                blocks.append((label, finding[key], mono))
        return blocks


if __name__ == "__main__":
    standard_cli(OWASPReport, "Genera el PDF institucional de OWASP Dependency-Check")

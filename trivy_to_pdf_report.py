#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
trivy_to_pdf_report.py — Trivy (SCA · secretos · misconfiguración) → PDF institucional

Uso:
    python3 trivy_to_pdf_report.py <json> <pdf> --repo NOMBRE --branch RAMA
                                   --build N [--commit SHA] [--repo-url URL]

Trivy emite tres clases de resultado dentro del mismo JSON y este generador las
procesa TODAS:
    Vulnerabilities   CVE en dependencias y paquetes del sistema operativo
    Secrets           credenciales detectadas en el árbol de archivos
    Misconfigurations checks de configuración insegura (Dockerfile, IaC)

Se conservan íntegros descripción, CVSS por proveedor, versión corregida y las
referencias (que se renderizan como hipervínculos clicables).
"""

from collections import defaultdict

from sm_report_style import SMReportBase, standard_cli


class TrivyReport(SMReportBase):

    TOOL_KEY = "TRIVY"
    TOOL_NAME = "Trivy"
    TOOL_CATEGORY = "Análisis de dependencias, secretos y configuración"
    TOOL_DESCRIPTION = (
        "Escanea dependencias declaradas y paquetes del sistema operativo contra bases "
        "de datos de vulnerabilidades (NVD, avisos de distribución y ecosistemas de "
        "lenguaje), además de detectar secretos y configuraciones inseguras."
    )

    SUMMARY_COL_RATIOS = (0.09, 0.17, 0.20, 0.16, 0.38)

    # Paridad con sec-containers.yml de GitHub Actions.
    SEVERITY_MAP = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM",
                    "LOW": "LOW", "UNKNOWN": "LOW"}

    def load(self):
        data = self.read_json()
        if data is None:
            return
        self.raw = data

        by_type = defaultdict(int)
        by_target = defaultdict(int)
        by_pkg = defaultdict(int)

        for result in data.get("Results", []) or []:
            target = result.get("Target", "objetivo desconocido")
            result_class = result.get("Class", "")
            result_type = result.get("Type", "")

            # ── Vulnerabilidades (CVE) ──────────────────────────────────────
            for vuln in result.get("Vulnerabilities", []) or []:
                cvss_scores = []
                for provider, payload in (vuln.get("CVSS") or {}).items():
                    for field in ("V3Score", "V2Score"):
                        if payload.get(field) is not None:
                            cvss_scores.append(f"{provider} {field}: {payload[field]}")
                    for field in ("V3Vector", "V2Vector"):
                        if payload.get(field):
                            cvss_scores.append(f"{provider} {field}: {payload[field]}")

                self.findings.append({
                    "severity": vuln.get("Severity", "UNKNOWN"),
                    "kind": "Vulnerabilidad",
                    "rule": vuln.get("VulnerabilityID", "CVE desconocido"),
                    "location": f"{vuln.get('PkgName', '')}@"
                                f"{vuln.get('InstalledVersion', '')}",
                    "target": target,
                    "package": vuln.get("PkgName", ""),
                    "installed": vuln.get("InstalledVersion", ""),
                    "fixed": vuln.get("FixedVersion", "") or "Sin versión corregida publicada",
                    "status": vuln.get("Status", ""),
                    "title": vuln.get("Title", ""),
                    "description": vuln.get("Description", "") or vuln.get("Title", ""),
                    "cwe": ", ".join(vuln.get("CweIDs", []) or []),
                    "cvss": "\n".join(cvss_scores),
                    "published": vuln.get("PublishedDate", ""),
                    "modified": vuln.get("LastModifiedDate", ""),
                    "primary_url": vuln.get("PrimaryURL", ""),
                    "references": "\n".join(vuln.get("References", []) or []),
                    "result_type": f"{result_class} · {result_type}".strip(" ·"),
                })
                by_type["Vulnerabilidades (CVE)"] += 1
                by_target[target] += 1
                if vuln.get("PkgName"):
                    by_pkg[vuln["PkgName"]] += 1

            # ── Secretos ────────────────────────────────────────────────────
            for secret in result.get("Secrets", []) or []:
                self.findings.append({
                    "severity": secret.get("Severity", "HIGH"),
                    "kind": "Secreto",
                    "rule": secret.get("RuleID", "regla desconocida"),
                    "location": f"{target}:{secret.get('StartLine', 'N/D')}",
                    "target": target,
                    "title": secret.get("Title", ""),
                    "description": secret.get("Title", "Secreto detectado por Trivy"),
                    "snippet": (secret.get("Code", {}) or {}).get("Lines") and
                               "\n".join(
                                   str(line.get("Content", ""))
                                   for line in secret["Code"]["Lines"]
                               ) or "",
                    "category": secret.get("Category", ""),
                    "result_type": "Secreto",
                })
                by_type["Secretos"] += 1
                by_target[target] += 1

            # ── Misconfiguraciones ──────────────────────────────────────────
            for misc in result.get("Misconfigurations", []) or []:
                self.findings.append({
                    "severity": misc.get("Severity", "UNKNOWN"),
                    "kind": "Configuración",
                    "rule": misc.get("ID", "check desconocido"),
                    "location": f"{target}:"
                                f"{(misc.get('CauseMetadata') or {}).get('StartLine', 'N/D')}",
                    "target": target,
                    "title": misc.get("Title", ""),
                    "description": misc.get("Description", "") or misc.get("Title", ""),
                    "remediation": misc.get("Resolution", ""),
                    "message": misc.get("Message", ""),
                    "primary_url": misc.get("PrimaryURL", ""),
                    "references": "\n".join(misc.get("References", []) or []),
                    "result_type": "Misconfiguración",
                })
                by_type["Configuraciones inseguras"] += 1
                by_target[target] += 1

        self.extra_stats = {
            "Hallazgos por tipo": dict(by_type),
            "Hallazgos por objetivo analizado": dict(by_target),
            "Paquetes con mayor número de vulnerabilidades": dict(by_pkg),
        }

    def findings_columns(self):
        return ["Sev.", "Tipo", "Identificador", "Componente", "Descripción"]

    def finding_row(self, finding):
        return [
            self.sev_cell(finding.get("severity")),
            self.cell(finding.get("kind", "")),
            self.cell(finding.get("rule", "")),
            self.cell(finding.get("location", ""), mono=True),
            self.cell(finding.get("description", "")),
        ]

    def finding_detail_blocks(self, finding):
        blocks = [
            ("Severidad", finding.get("severity", ""), False),
            ("Tipo de hallazgo", finding.get("kind", ""), False),
            ("Identificador", finding.get("rule", ""), False),
            ("Objetivo analizado", finding.get("target", ""), True),
        ]
        for key, label, mono in [
            ("package", "Paquete afectado", True),
            ("installed", "Versión instalada", True),
            ("fixed", "Versión corregida", True),
            ("status", "Estado del aviso", False),
            ("title", "Título", False),
            ("description", "Descripción", False),
            ("message", "Mensaje", False),
            ("cwe", "CWE", False),
            ("cvss", "Puntuaciones CVSS por proveedor", True),
            ("published", "Fecha de publicación", False),
            ("modified", "Última modificación", False),
            ("category", "Categoría", False),
            ("snippet", "Fragmento de código", True),
            ("remediation", "Resolución recomendada", False),
            ("primary_url", "Referencia principal", False),
            ("references", "Referencias adicionales", False),
            ("result_type", "Clase de resultado Trivy", False),
        ]:
            if finding.get(key):
                blocks.append((label, finding[key], mono))
        return blocks


if __name__ == "__main__":
    standard_cli(TrivyReport, "Genera el PDF institucional de Trivy")

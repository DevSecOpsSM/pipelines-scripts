#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sm_findings_loader.py — Carga y normalización de hallazgos de los 8 motores
============================================================================

Punto único de verdad para leer los resultados del pipeline DevSecOps.

Reutiliza los parsers ya implementados en cada `*_to_pdf_report.py`: en lugar de
reimplementar la lectura de ocho esquemas JSON distintos, instancia la clase
generadora correspondiente y toma su lista `findings` ya normalizada. Así el
Quality Gate, el reporte consolidado y los PDF individuales SIEMPRE reportan
exactamente los mismos números — es imposible que se desincronicen.

Estructura de directorios esperada (la que produce el Jenkinsfile), donde
{CODE} es el código de la ejecución CYBER-{SIGLAS_REPO}-{BUILD}:

    {REPO}_Cybersecurity_Reports_{CODE}/
        {REPO}_KICS_{CODE}/{REPO}_KICS_Report_{CODE}.json
        {REPO}_Semgrep_{CODE}/{REPO}_Semgrep_Report_{CODE}.json
        ...
"""

import os

from checkov_to_pdf_report import CheckovReport
from gitleaks_to_pdf_report import GitleaksReport
from hadolint_to_pdf_report import HadolintReport
from kics_to_pdf_report import KICSReport
from owasp_to_pdf_report import OWASPReport
from semgrep_to_pdf_report import SemgrepReport
from sonarqube_to_pdf_report import SonarQubeReport
from trivy_to_pdf_report import TrivyReport

from sm_report_style import SEV_ORDER, build_run_code

# (clave_carpeta, sufijo_archivo, clase, nombre_visible, categoría)
TOOLS = [
    ("Semgrep", "Semgrep", SemgrepReport, "Semgrep", "SAST (código)"),
    ("Gitleaks", "Gitleaks", GitleaksReport, "Gitleaks", "Secretos"),
    ("Trivy", "Trivy", TrivyReport, "Trivy", "SCA · secretos · configuración"),
    ("Dependency_Check", "Dependency_Check", OWASPReport,
     "OWASP Dependency-Check", "SCA (dependencias)"),
    ("KICS", "KICS", KICSReport, "KICS", "IaC"),
    ("Checkov", "Checkov", CheckovReport, "Checkov", "IaC · Dockerfile · secretos"),
    ("Hadolint", "Hadolint", HadolintReport, "Hadolint", "Dockerfile"),
    ("SonarQube", "SonarQube", SonarQubeReport, "SonarQube", "Calidad y seguridad"),
]


def json_path_for(base_dir, repo_name, folder_key, file_key, code):
    """Construye la ruta del JSON nativo de una herramienta."""
    return os.path.join(
        base_dir,
        f"{repo_name}_{folder_key}_{code}",
        f"{repo_name}_{file_key}_Report_{code}.json",
    )


def load_all(base_dir, repo_name, branch_name="", build_number="0",
             commit_sha="", repo_url="", workdir=""):
    """
    Carga los hallazgos de las ocho herramientas.

    Devuelve una lista de diccionarios, uno por herramienta:
        {
            "tool":       "Semgrep",
            "category":   "SAST (código)",
            "json_path":  "...",
            "available":  True/False,
            "error":      "" | "motivo",
            "findings":   [...],
            "counts":     {"CRITICAL": 0, ...},
            "total":      0,
        }
    """
    results = []
    code = build_run_code(repo_name, build_number)

    for folder_key, file_key, cls, display_name, category in TOOLS:
        path = json_path_for(base_dir, repo_name, folder_key, file_key, code)

        kwargs = dict(
            repo_name=repo_name, branch_name=branch_name,
            build_number=build_number, commit_sha=commit_sha, repo_url=repo_url,
        )
        # Gitleaks necesita el checkout para separar hallazgos activos de históricos.
        if cls is GitleaksReport:
            kwargs["workdir"] = workdir or os.getcwd()

        generator = cls(path, os.devnull, **kwargs)

        try:
            generator.run_load()
        except Exception as exc:
            generator.load_error = generator.load_error or f"error de parseo ({exc})"
            generator.findings = []

        # Se homologa con el mapeo propio de la herramienta (generator.sev),
        # que replica el del workflow gemelo en GitHub Actions. Además se deja
        # la severidad homologada dentro del hallazgo para que los consumidores
        # aguas abajo no tengan que volver a resolverla.
        counts = {sev: 0 for sev in SEV_ORDER}
        for finding in generator.findings:
            homologada = generator.sev(finding.get("severity"))
            finding["severity_homologada"] = homologada
            counts[homologada] += 1

        results.append({
            "tool": display_name,
            "tool_key": cls.TOOL_KEY,
            "category": category,
            "json_path": path,
            "available": os.path.exists(path) and not generator.load_error,
            "error": generator.load_error,
            "findings": generator.findings,
            "counts": counts,
            "total": len(generator.findings),
            "extra_stats": generator.extra_stats,
        })

    return results


def aggregate(results):
    """Suma los conteos de todas las herramientas en un único total."""
    totals = {sev: 0 for sev in SEV_ORDER}
    for entry in results:
        for sev, count in entry["counts"].items():
            totals[sev] += count
    return totals

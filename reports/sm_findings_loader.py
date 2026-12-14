#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sm_findings_loader.py — Carga y normalización de hallazgos de los 10 motores
============================================================================

Punto único de verdad para leer los resultados del pipeline DevSecOps.

Reutiliza los parsers ya implementados en cada `*_to_pdf_report.py`: en lugar de
reimplementar la lectura de ocho esquemas JSON distintos, instancia la clase
generadora correspondiente y toma su lista `findings` ya normalizada. Así el
Quality Gate, el reporte consolidado y los PDF individuales SIEMPRE reportan
exactamente los mismos números — es imposible que se desincronicen.

Estructura de directorios (idéntica en Jenkins y en GitHub Actions), donde
{CODE} es el código de la ejecución CYBER-{SIGLAS_REPO}-{BUILD}:

    {REPO}_Cybersecurity_Reports_{CODE}/
        {REPO}_Json_{CODE}/{REPO}_{MOTOR}_Report_{CODE}.json      un JSON por motor
        {REPO}_Sarif_{CODE}/{REPO}_{MOTOR}_Report_{CODE}.sarif    SARIF si el motor lo emite
        {REPO}_Reports_{CODE}/{REPO}_{..._Analysis}_{CODE}.pdf    un PDF por motor
        {REPO}_Quality_Gate_{CODE}.json
        {REPO}_vulnerability_Report_{CODE}.xlsx

Un motor que no aplica al repositorio (p. ej. TFLint sin archivos .tf) NO genera
archivos. Para distinguirlo de un motor que falló, los scanners anotan el estado
de cada motor en `.run/<Motor>.tsv` (motor<TAB>estado<TAB>motivo); estados:
ok · skipped (no aplica) · failed. Un motor sin entrada en un árbol que sí tiene
.run no se programó en ese pipeline (p. ej. job comentado) y se omite. Sin carpeta
.run (corridas manuales) se evalúan los diez motores.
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
from govulncheck_to_pdf_report import GovulncheckReport
from tflint_to_pdf_report import TFLintReport

from sm_report_style import SEV_ORDER, build_run_code

# (clave_archivo, clase, nombre_visible, categoría)
TOOLS = [
    ("Semgrep", SemgrepReport, "Semgrep", "SAST (código)"),
    ("Gitleaks", GitleaksReport, "Gitleaks", "Secretos"),
    ("Trivy", TrivyReport, "Trivy", "SCA · secretos · configuración"),
    ("Dependency_Check", OWASPReport, "OWASP Dependency-Check", "SCA (dependencias)"),
    ("Govulncheck", GovulncheckReport, "govulncheck", "SCA (Go, alcanzabilidad)"),
    ("KICS", KICSReport, "KICS", "IaC"),
    ("Checkov", CheckovReport, "Checkov", "IaC · Dockerfile · secretos"),
    ("Tflint", TFLintReport, "TFLint", "IaC (Terraform)"),
    ("Hadolint", HadolintReport, "Hadolint", "Dockerfile"),
    ("SonarQube", SonarQubeReport, "SonarQube", "Calidad y seguridad"),
]


def json_dir(base_dir, repo_name, code):
    return os.path.join(base_dir, f"{repo_name}_Json_{code}")


def sarif_dir(base_dir, repo_name, code):
    return os.path.join(base_dir, f"{repo_name}_Sarif_{code}")


def pdf_dir(base_dir, repo_name, code):
    return os.path.join(base_dir, f"{repo_name}_Reports_{code}")


def json_path_for(base_dir, repo_name, file_key, code):
    """Ruta del JSON nativo de un motor dentro de la carpeta de JSON."""
    return os.path.join(json_dir(base_dir, repo_name, code),
                        f"{repo_name}_{file_key}_Report_{code}.json")


def sarif_path_for(base_dir, repo_name, file_key, code):
    return os.path.join(sarif_dir(base_dir, repo_name, code),
                        f"{repo_name}_{file_key}_Report_{code}.sarif")


def read_engine_manifest(base_dir):
    """
    Lee `.run/<Motor>.tsv` (un archivo por motor: clave, estado, motivo). Devuelve
    {clave_motor: (estado, motivo)} o None si no existe la carpeta .run (corridas
    manuales o antiguas: se evalúan los diez motores).
    """
    run_dir = os.path.join(base_dir, ".run")
    if not os.path.isdir(run_dir):
        return None
    manifest = {}
    for name in sorted(os.listdir(run_dir)):
        if not name.endswith(".tsv"):
            continue
        with open(os.path.join(run_dir, name), "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.rstrip("\n").split("\t")
                if len(parts) >= 2 and parts[0]:
                    manifest[parts[0]] = (parts[1], parts[2] if len(parts) > 2 else "")
    return manifest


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
    manifest = read_engine_manifest(base_dir)

    for file_key, cls, display_name, category in TOOLS:
        path = json_path_for(base_dir, repo_name, file_key, code)
        status, reason = (manifest or {}).get(file_key, ("", ""))
        if status == "skipped":
            continue          # el motor no aplica a este repositorio
        if manifest is not None and not status:
            continue          # el pipeline no programó este motor (job comentado)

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
        if status == "failed" and not generator.load_error:
            generator.load_error = reason or "el motor no se ejecutó correctamente"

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
            "file_key": file_key,
            "category": category,
            "json_path": path,
            "available": os.path.exists(path) and not generator.load_error,
            "error": generator.load_error,
            "findings": generator.findings,
            "counts": counts,
            "total": len(generator.findings),
            "extra_stats": generator.extra_stats,
            # Bugs y code smells de SonarQube (Clean Code): fuera del veredicto.
            "quality": getattr(generator, "quality", []) or [],
            "quality_stats": getattr(generator, "quality_stats", {}) or {},
            "generator": generator,
        })

    return results


def aggregate(results):
    """Suma los conteos de todas las herramientas en un único total."""
    totals = {sev: 0 for sev in SEV_ORDER}
    for entry in results:
        for sev, count in entry["counts"].items():
            totals[sev] += count
    return totals

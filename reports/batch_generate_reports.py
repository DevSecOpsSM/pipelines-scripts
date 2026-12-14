#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
batch_generate_reports.py — Orquestador de reportes PDF · Simón Movilidad
==========================================================================

Genera un PDF por cada motor que se ejecutó (hasta diez), respetando la
estructura institucional. {CODE} es el código de la ejecución
(CYBER-{SIGLAS_REPO}-{BUILD}) y aparece en cada carpeta y cada archivo, de modo
que un artefacto descomprimido nunca se confunde con el de otra corrida:

    {REPO}_Cybersecurity_Reports_{CODE}/
        {REPO}_Json_{CODE}/      un JSON por motor
        {REPO}_Sarif_{CODE}/     SARIF de los motores que lo emiten
        {REPO}_Reports_{CODE}/   los PDF (los lee y escribe este script)

Un motor que no aplica al repositorio (manifiesto .run/<Motor>.tsv en estado
skipped) no genera PDF.

Uso:
    python3 batch_generate_reports.py
        --reports-dir {REPO}_Cybersecurity_Reports_{CODE}
        --repo NOMBRE --branch RAMA --build N
        [--commit SHA] [--repo-url URL] [--workdir RUTA]

Cada PDF se genera de forma independiente: el fallo de uno nunca impide la
generación de los demás ni aborta el pipeline.
"""

import argparse
import os
import sys
import traceback

from checkov_to_pdf_report import CheckovReport
from gitleaks_to_pdf_report import GitleaksReport
from hadolint_to_pdf_report import HadolintReport
from kics_to_pdf_report import KICSReport
from owasp_to_pdf_report import OWASPReport
from semgrep_to_pdf_report import SemgrepReport
from govulncheck_to_pdf_report import GovulncheckReport
from tflint_to_pdf_report import TFLintReport
from sm_findings_loader import (json_path_for, pdf_dir as pdf_dir_for,
                                read_engine_manifest)
from sm_report_style import build_run_code
from sonarqube_to_pdf_report import SonarQubeReport
from trivy_to_pdf_report import TrivyReport

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

# (clave_archivo, clase, nombre_pdf)
PDF_JOBS = [
    ("Semgrep", SemgrepReport, "Semgrep_Security_Analysis"),
    ("Gitleaks", GitleaksReport, "Gitleaks_Secret_Analysis"),
    ("Trivy", TrivyReport, "Trivy_Dependency_Analysis"),
    ("Dependency_Check", OWASPReport, "OWASP_Dependency_Check_Analysis"),
    ("Govulncheck", GovulncheckReport, "Govulncheck_Go_Vulnerability_Analysis"),
    ("KICS", KICSReport, "KICS_Security_Infraestructure_Analysis"),
    ("Checkov", CheckovReport, "Checkov_IaC_Analysis"),
    ("Tflint", TFLintReport, "TFLint_Terraform_Analysis"),
    ("Hadolint", HadolintReport, "Hadolint_Dockerfile_Analysis"),
    ("SonarQube", SonarQubeReport, "SonarQube_Quality_Analysis"),
]

LINE = "=" * 78


def main():
    parser = argparse.ArgumentParser(description="Orquestador de reportes PDF DevSecOps")
    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--branch", default="")
    parser.add_argument("--build", default="0")
    parser.add_argument("--commit", default="")
    parser.add_argument("--repo-url", default="")
    parser.add_argument("--workdir", default="")
    args = parser.parse_args()

    repo = args.repo
    base = args.reports_dir
    code = build_run_code(repo, args.build)
    pdf_dir = pdf_dir_for(base, repo, code)
    os.makedirs(pdf_dir, exist_ok=True)
    manifest = read_engine_manifest(base) or {}

    print()
    print(LINE)
    print("  GENERACIÓN DE REPORTES PDF — CIBERSEGURIDAD SIMÓN MOVILIDAD")
    print(LINE)
    print(f"  Repositorio : {repo}")
    print(f"  Rama        : {args.branch}")
    print(f"  Ejecución   : Build #{args.build}")
    print(f"  Código      : {code}")
    print(f"  Destino     : {pdf_dir}")
    print(LINE)
    print()

    generated = 0
    skipped = 0
    failed = 0

    for file_key, cls, pdf_name in PDF_JOBS:
        json_path = json_path_for(base, repo, file_key, code)
        pdf_path = os.path.join(pdf_dir, f"{repo}_{pdf_name}_{code}.pdf")

        if manifest.get(file_key, ("",))[0] == "skipped" or (
                manifest and file_key not in manifest):
            why = manifest.get(file_key, ("", ""))[1] or "no se ejecutó en esta corrida"
            print(f"  [NO APLICA] {cls.TOOL_NAME:<26} {why}")
            skipped += 1
            continue

        status, reason = manifest.get(file_key, ("", ""))
        missing = not os.path.exists(json_path) or os.path.getsize(json_path) == 0
        # Un motor que FALLÓ deja igualmente su PDF, marcado NO EVALUADO con el motivo:
        # la ausencia de hallazgos no puede leerse como código limpio.
        if missing and status != "failed":
            print(f"  [OMITIDO]  {cls.TOOL_NAME:<26} sin JSON de entrada "
                  f"({os.path.basename(json_path)})")
            skipped += 1
            continue

        kwargs = dict(
            repo_name=repo, branch_name=args.branch, build_number=args.build,
            commit_sha=args.commit, repo_url=args.repo_url,
        )
        if cls is GitleaksReport:
            kwargs["workdir"] = args.workdir or os.getcwd()

        try:
            generator = cls(json_path, pdf_path, **kwargs)
            if missing:
                def _no_evaluado(g=generator, why=reason):
                    g.load_error = why or "el motor no produjo resultados"
                    return None
                generator.read_json = _no_evaluado
            generator.build()
            size_kb = os.path.getsize(pdf_path) / 1024
            print(f"  [OK]       {cls.TOOL_NAME:<26} {size_kb:>8.1f} KB  "
                  f"{os.path.basename(pdf_path)}")
            generated += 1
        except Exception as exc:
            print(f"  [ERROR]    {cls.TOOL_NAME:<26} {exc}")
            traceback.print_exc()
            failed += 1

    print()
    print(LINE)
    print(f"  RESULTADO: {generated} generado(s) · {skipped} omitido(s) · "
          f"{failed} con error")
    print(LINE)
    print()

    # Modo auditoría: la generación de reportes nunca aborta el pipeline.
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
batch_generate_reports.py — Orquestador de reportes PDF · Simón Movilidad
==========================================================================

Genera los ocho PDF individuales (uno por motor) respetando la estructura de
directorios institucional. {CODE} es el código de la ejecución
(CYBER-{SIGLAS_REPO}-{BUILD}) y aparece en cada carpeta y cada archivo, de modo
que un artefacto descomprimido nunca se confunde con el de otra corrida:

    {REPO}_Cybersecurity_Reports_{CODE}/
        {REPO}_KICS_{CODE}/              {REPO}_KICS_Report_{CODE}.{json,html,sarif}
        {REPO}_Dependency_Check_{CODE}/  ...{json,html,sarif}
        {REPO}_Trivy_{CODE}/             ...{json,html,sarif}
        {REPO}_Checkov_{CODE}/           ...{json,sarif}
        {REPO}_Gitleaks_{CODE}/          ...{json,sarif}
        {REPO}_Hadolint_{CODE}/          ...{json,sarif}
        {REPO}_Semgrep_{CODE}/           ...{json,sarif}
        {REPO}_SonarQube_{CODE}/         ...json
        {REPO}_Reports_{CODE}/           los ocho PDF
                                         {REPO}_Specific_Details_{CODE}.html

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
from sm_findings_loader import json_path_for
from sm_report_style import build_run_code, details_html_filename
from specific_details_html import DetailsHtml
from sonarqube_to_pdf_report import SonarQubeReport
from trivy_to_pdf_report import TrivyReport

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

# (carpeta, sufijo_json, clase, nombre_pdf)
PDF_JOBS = [
    ("Semgrep", "Semgrep", SemgrepReport, "Semgrep_Security_Analysis"),
    ("Gitleaks", "Gitleaks", GitleaksReport, "Gitleaks_Secret_Analysis"),
    ("Trivy", "Trivy", TrivyReport, "Trivy_Dependency_Analysis"),
    ("Dependency_Check", "Dependency_Check", OWASPReport,
     "OWASP_Dependency_Check_Analysis"),
    ("KICS", "KICS", KICSReport, "KICS_Security_Infraestructure_Analysis"),
    ("Checkov", "Checkov", CheckovReport, "Checkov_IaC_Analysis"),
    ("Hadolint", "Hadolint", HadolintReport, "Hadolint_Dockerfile_Analysis"),
    ("SonarQube", "SonarQube", SonarQubeReport, "SonarQube_Quality_Analysis"),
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
    parser.add_argument("--details-base-url", default="",
                        help="URL absoluta de la carpeta que publica el HTML de "
                             "detalle. Sin ella los PDF no llevan enlaces 'Ver más'.")
    args = parser.parse_args()

    repo = args.repo
    base = args.reports_dir
    code = build_run_code(repo, args.build)
    pdf_dir = os.path.join(base, f"{repo}_Reports_{code}")
    os.makedirs(pdf_dir, exist_ok=True)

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

    for folder_key, file_key, cls, pdf_name in PDF_JOBS:
        json_path = json_path_for(base, repo, folder_key, file_key, code)
        pdf_path = os.path.join(pdf_dir, f"{repo}_{pdf_name}_{code}.pdf")

        if not os.path.exists(json_path) or os.path.getsize(json_path) == 0:
            print(f"  [OMITIDO]  {cls.TOOL_NAME:<26} sin JSON de entrada "
                  f"({os.path.basename(json_path)})")
            skipped += 1
            continue

        kwargs = dict(
            repo_name=repo, branch_name=args.branch, build_number=args.build,
            commit_sha=args.commit, repo_url=args.repo_url,
            details_base_url=args.details_base_url,
        )
        if cls is GitleaksReport:
            kwargs["workdir"] = args.workdir or os.getcwd()

        try:
            cls(json_path, pdf_path, **kwargs).build()
            size_kb = os.path.getsize(pdf_path) / 1024
            print(f"  [OK]       {cls.TOOL_NAME:<26} {size_kb:>8.1f} KB  "
                  f"{os.path.basename(pdf_path)}")
            generated += 1
        except Exception as exc:
            print(f"  [ERROR]    {cls.TOOL_NAME:<26} {exc}")
            traceback.print_exc()
            failed += 1

    # ── HTML de detalle completo ───────────────────────────────────────────
    # Va en la misma carpeta que los PDF y es el destino de todos sus enlaces
    # "Ver más". Se genera al final, cuando los ocho JSON ya se leyeron.
    print()
    print("  Generando HTML de detalle completo...")
    html_path = os.path.join(pdf_dir, details_html_filename(repo, args.build))
    try:
        DetailsHtml(
            base, html_path, repo,
            branch_name=args.branch, build_number=args.build,
            commit_sha=args.commit, repo_url=args.repo_url,
            workdir=args.workdir or os.getcwd(),
        ).build()
        generated += 1
    except Exception as exc:
        print(f"  [ERROR]    {'Detalle HTML':<26} {exc}")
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

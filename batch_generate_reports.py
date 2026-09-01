#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
batch_generate_reports.py — Orquestador de reportes PDF · Simón Movilidad
==========================================================================

Genera los ocho PDF individuales (uno por motor) más el reporte consolidado,
respetando la estructura de directorios institucional:

    {REPO}_Cybersecurity_Reports/
        {REPO}_KICS/              {REPO}_KICS_Report.{json,html,sarif}
        {REPO}_Dependency_Check/  {REPO}_Dependency_Check_Report.{json,html,sarif}
        {REPO}_Trivy/             {REPO}_Trivy_Report.{json,html,sarif}
        {REPO}_Checkov/           {REPO}_Checkov_Report.{json,sarif}
        {REPO}_Gitleaks/          {REPO}_Gitleaks_Report.{json,sarif}
        {REPO}_Hadolint/          {REPO}_Hadolint_Report.{json,sarif}
        {REPO}_Semgrep/           {REPO}_Semgrep_Report.{json,sarif}
        {REPO}_SonarQube/         {REPO}_SonarQube_Report.json
        {REPO}_Reports/           los nueve PDF

Uso:
    python3 batch_generate_reports.py
        --reports-dir {REPO}_Cybersecurity_Reports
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
    args = parser.parse_args()

    repo = args.repo
    base = args.reports_dir
    pdf_dir = os.path.join(base, f"{repo}_Reports")
    os.makedirs(pdf_dir, exist_ok=True)

    print()
    print(LINE)
    print("  GENERACIÓN DE REPORTES PDF — CIBERSEGURIDAD SIMÓN MOVILIDAD")
    print(LINE)
    print(f"  Repositorio : {repo}")
    print(f"  Rama        : {args.branch}")
    print(f"  Ejecución   : Build #{args.build}")
    print(f"  Destino     : {pdf_dir}")
    print(LINE)
    print()

    generated = 0
    skipped = 0
    failed = 0

    for folder_key, file_key, cls, pdf_name in PDF_JOBS:
        json_path = os.path.join(
            base, f"{repo}_{folder_key}", f"{repo}_{file_key}_Report.json"
        )
        pdf_path = os.path.join(pdf_dir, f"{repo}_{pdf_name}.pdf")

        if not os.path.exists(json_path) or os.path.getsize(json_path) == 0:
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
            cls(json_path, pdf_path, **kwargs).build()
            size_kb = os.path.getsize(pdf_path) / 1024
            print(f"  [OK]       {cls.TOOL_NAME:<26} {size_kb:>8.1f} KB  "
                  f"{os.path.basename(pdf_path)}")
            generated += 1
        except Exception as exc:
            print(f"  [ERROR]    {cls.TOOL_NAME:<26} {exc}")
            traceback.print_exc()
            failed += 1

    # ── Reporte consolidado ────────────────────────────────────────────────
    print()
    print("  Generando reporte consolidado...")
    consolidated_pdf = os.path.join(pdf_dir, f"{repo}_General_Report.pdf")
    try:
        from general_report_generator import GeneralReport
        GeneralReport(
            base, consolidated_pdf,
            repo_name=repo, branch_name=args.branch, build_number=args.build,
            commit_sha=args.commit, repo_url=args.repo_url,
            workdir=args.workdir or os.getcwd(),
        ).build()
        size_kb = os.path.getsize(consolidated_pdf) / 1024
        print(f"  [OK]       {'Reporte Consolidado':<26} {size_kb:>8.1f} KB  "
              f"{os.path.basename(consolidated_pdf)}")
        generated += 1
    except Exception as exc:
        print(f"  [ERROR]    {'Reporte Consolidado':<26} {exc}")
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

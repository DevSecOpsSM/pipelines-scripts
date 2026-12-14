#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
summarize_engine.py — Resumen de hallazgos de UN motor para el log del pipeline.

Usa el mismo cargador que alimenta los PDF, el Excel y el Quality Gate: los números
del log, del PDF y del veredicto salen siempre de la misma fuente.

Uso: summarize_engine.py --reports-dir DIR --repo R --build N [--branch B] [--commit C]
                         [--workdir SRC] --tool "Semgrep"
(el nombre es el visible: Semgrep, Gitleaks, Trivy, OWASP Dependency-Check, govulncheck,
 KICS, Checkov, TFLint, Hadolint, SonarQube)
"""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports"))

from sm_findings_loader import load_all  # noqa: E402
from sm_report_style import SEV_LABEL_ES, SEV_ORDER              # noqa: E402

for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports-dir", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--build", default="0")
    ap.add_argument("--branch", default="")
    ap.add_argument("--commit", default="")
    ap.add_argument("--workdir", default="")
    ap.add_argument("--tool", required=True)
    a = ap.parse_args()

    results = load_all(a.reports_dir, a.repo, branch_name=a.branch, build_number=a.build,
                       commit_sha=a.commit, workdir=a.workdir)
    entry = next((r for r in results if r["tool"] == a.tool), None)
    bar = "=" * 66
    print(f"\n{bar}\n  RESUMEN DE HALLAZGOS — {a.tool}\n{bar}")
    if entry is None:
        print("  No aplica a este repositorio (el motor no encontró nada que analizar).")
    elif entry["error"]:
        print(f"  NO EVALUADO: {entry['error']}")
        print("  La ausencia de hallazgos NO equivale a ausencia de riesgo.")
    else:
        for sev in SEV_ORDER:
            if entry["counts"][sev]:
                print(f"  {SEV_LABEL_ES[sev]:<16} {entry['counts'][sev]:>5}")
        print(f"  {'TOTAL':<16} {entry['total']:>5}")
        if entry["total"]:
            print("-" * 66 + "\n  Principales hallazgos:")
            ordered = sorted(entry["findings"], key=lambda f: SEV_ORDER.index(
                f.get("severity_homologada") or "UNKNOWN"))
            for f in ordered[:10]:
                sev = SEV_LABEL_ES[f.get("severity_homologada") or "UNKNOWN"]
                print(f"    [{sev:<12}] {str(f.get('rule', ''))[:46]:<46} {str(f.get('location', ''))[:40]}")
            if entry["total"] > 10:
                print(f"    ... y {entry['total'] - 10} hallazgo(s) más en el reporte completo.")
        else:
            print("  Sin hallazgos.")
    print(f"{bar}\n")


if __name__ == "__main__":
    main()

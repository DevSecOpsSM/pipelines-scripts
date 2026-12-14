#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
quality_gate_consolidator.py — Quality Gate consolidado CVSSv3 · Simón Movilidad
=================================================================================

Sustituye los quality gates independientes por herramienta (que aplicaban
criterios distintos entre sí) por UN solo veredicto basado en la tabla CVSSv3
institucional. Es el MISMO script que ejecutan Jenkins y GitHub Actions, de modo
que ambos pipelines emiten siempre el mismo veredicto para los mismos hallazgos.

    Severidad   CVSSv3        SLA                    Umbral de bloqueo
    ─────────── ───────────── ────────────────────── ─────────────────
    Crítica     9.0 – 10.0    24 horas               > 0
    Alta        7.0 – 8.9     7 días                 > 0
    Media       4.0 – 6.9     30 días                > 0
    Baja        0.1 – 3.9     90 días                > 20
    Informativa —             Backlog                > 50

Uso:
    python3 quality_gate_consolidator.py
        --reports-dir {REPO}_Cybersecurity_Reports
        --repo NOMBRE --branch RAMA --build N
        [--commit SHA] [--workdir RUTA] [--json-out RUTA.json]

Códigos de salida:
    0  Aprobado — ningún umbral excedido
    1  Bloqueado — al menos un umbral excedido
"""

import argparse
import json
import os
import sys

# Los módulos de lectura de hallazgos viven en ../reports (mismos parsers que los PDF).
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports"))

from sm_findings_loader import aggregate, load_all, read_engine_manifest  # noqa: E402
from sm_report_style import CVSS_TABLE, SEV_LABEL_ES, SEV_ORDER

# Fuerza UTF-8 en la consola de Jenkins para no romper con acentos ni símbolos.
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

LINE = "=" * 78
THIN = "-" * 78


def render_log(results, totals, blocked, reasons, repo, branch, build):
    """Imprime en el log de Jenkins el resumen completo de hallazgos."""
    print()
    print(LINE)
    print("  QUALITY GATE CONSOLIDADO — CIBERSEGURIDAD SIMÓN MOVILIDAD")
    print(LINE)
    print(f"  Repositorio : {repo}")
    print(f"  Rama        : {branch}")
    print(f"  Ejecución   : Build #{build}")
    print(LINE)
    print()

    # ── Resumen por herramienta ─────────────────────────────────────────────
    print("  RESUMEN POR HERRAMIENTA")
    print(THIN)
    print(f"  {'Herramienta':<24} {'Crít':>5} {'Alta':>5} {'Media':>6} "
          f"{'Baja':>5} {'Info':>5} {'S/C':>5} {'Total':>6}   Estado")
    print(THIN)

    for entry in results:
        counts = entry["counts"]
        if entry["error"]:
            estado = f"NO EVALUADO ({entry['error']})"
        elif entry["total"] == 0:
            estado = "sin hallazgos"
        else:
            estado = "con hallazgos"
        print(f"  {entry['tool']:<24} "
              f"{counts['CRITICAL']:>5} {counts['HIGH']:>5} {counts['MEDIUM']:>6} "
              f"{counts['LOW']:>5} {counts['INFO']:>5} {counts['UNKNOWN']:>5} "
              f"{entry['total']:>6}   {estado}")

    print(THIN)
    print(f"  {'TOTAL CONSOLIDADO':<24} "
          f"{totals['CRITICAL']:>5} {totals['HIGH']:>5} {totals['MEDIUM']:>6} "
          f"{totals['LOW']:>5} {totals['INFO']:>5} {totals['UNKNOWN']:>5} "
          f"{sum(totals.values()):>6}")
    print()

    # ── Evaluación de umbrales ──────────────────────────────────────────────
    print("  EVALUACIÓN DE UMBRALES CVSSv3")
    print(THIN)
    print(f"  {'Severidad':<16} {'Detectadas':>11} {'Umbral':>9} "
          f"{'SLA':<24} Resultado")
    print(THIN)
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        threshold, _, sla = CVSS_TABLE[sev]
        count = totals.get(sev, 0)
        resultado = "EXCEDIDO" if count > threshold else "en umbral"
        print(f"  {SEV_LABEL_ES[sev]:<16} {count:>11} {'> ' + str(threshold):>9} "
              f"{sla:<24} {resultado}")
    print(THIN)
    print()

    # ── Hallazgos que motivan el bloqueo ────────────────────────────────────
    if blocked:
        print("  HALLAZGOS QUE MOTIVAN EL BLOQUEO")
        print(THIN)
        for entry in results:
            criticos = [
                f for f in entry["findings"]
                if f.get("severity_homologada") in ("CRITICAL", "HIGH", "MEDIUM")
            ]
            if not criticos:
                continue
            print(f"  · {entry['tool']} ({len(criticos)}):")
            for finding in criticos[:15]:
                sev = SEV_LABEL_ES[finding.get("severity_homologada", "UNKNOWN")]
                rule = str(finding.get("rule", ""))[:52]
                loc = str(finding.get("location", ""))[:60]
                print(f"      [{sev:<12}] {rule:<52} {loc}")
            if len(criticos) > 15:
                print(f"      ... y {len(criticos) - 15} hallazgo(s) más de esta "
                      f"herramienta (ver PDF y JSON del reporte)")
        print(THIN)
        print()

    # ── Veredicto ───────────────────────────────────────────────────────────
    print(LINE)
    if blocked:
        print("  VEREDICTO: BLOQUEADO")
        print(f"  Motivo   : {', '.join(reasons)}")
        print("  Acción   : remediar conforme a los SLA de la tabla anterior.")
    else:
        print("  VEREDICTO: APROBADO")
        print("  Ningún umbral institucional fue excedido.")
    print(LINE)
    print()


def write_markdown(path, results, totals, blocked, reasons, args, not_applicable):
    """Resumen en Markdown con el mismo contenido que el log."""
    icon = "⛔ BLOQUEADO" if blocked else "✅ APROBADO"
    lines = [f"## Quality Gate · {icon}", "",
             f"**Repositorio:** `{args.repo}` · **Rama:** `{args.branch}` · "
             f"**Ejecución:** #{args.build}", ""]
    if blocked:
        lines += [f"**Motivo:** {', '.join(reasons)}", ""]
    lines += ["| Herramienta | Crítica | Alta | Media | Baja | Info | Total | Estado |",
              "|---|---:|---:|---:|---:|---:|---:|---|"]
    for e in results:
        c = e["counts"]
        estado = (f"NO EVALUADO ({e['error']})" if e["error"]
                  else ("sin hallazgos" if e["total"] == 0 else "con hallazgos"))
        lines.append(f"| {e['tool']} | {c['CRITICAL']} | {c['HIGH']} | {c['MEDIUM']} | "
                     f"{c['LOW']} | {c['INFO'] + c['UNKNOWN']} | {e['total']} | {estado} |")
    lines.append(f"| **Total** | {totals['CRITICAL']} | {totals['HIGH']} | "
                 f"{totals['MEDIUM']} | {totals['LOW']} | "
                 f"{totals['INFO'] + totals['UNKNOWN']} | {sum(totals.values())} | |")
    lines += ["", "| Severidad | Detectadas | Umbral de bloqueo | SLA |", "|---|---:|---:|---|"]
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        threshold, _, sla = CVSS_TABLE[sev]
        lines.append(f"| {SEV_LABEL_ES[sev]} | {totals.get(sev, 0)} | > {threshold} | {sla} |")
    if not_applicable:
        lines += ["", "Motores que no aplican a este repositorio: " + ", ".join(not_applicable)]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser(description="Quality Gate consolidado CVSSv3")
    parser.add_argument("--reports-dir", required=True,
                        help="Directorio {REPO}_Cybersecurity_Reports")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--branch", default="")
    parser.add_argument("--build", default="0")
    parser.add_argument("--commit", default="")
    parser.add_argument("--repo-url", default="")
    parser.add_argument("--workdir", default="",
                        help="Checkout del repositorio (para clasificar Gitleaks)")
    parser.add_argument("--json-out", default="",
                        help="Ruta del veredicto en JSON (opcional)")
    parser.add_argument("--summary-out", default="",
                        help="Resumen en Markdown (Step Summary de Actions / comentario de PR)")
    parser.add_argument("--fail-on-block", action="store_true",
                        help="Salir con código 1 si el gate bloquea")
    args = parser.parse_args()

    results = load_all(
        args.reports_dir, args.repo,
        branch_name=args.branch, build_number=args.build,
        commit_sha=args.commit, repo_url=args.repo_url,
        workdir=args.workdir,
    )
    totals = aggregate(results)

    reasons = []
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        threshold = CVSS_TABLE[sev][0]
        if totals.get(sev, 0) > threshold:
            reasons.append(f"{totals[sev]} {SEV_LABEL_ES[sev].lower()}")
    blocked = bool(reasons)

    render_log(results, totals, blocked, reasons, args.repo, args.branch, args.build)

    manifest = read_engine_manifest(args.reports_dir) or {}
    not_applicable = sorted(k for k, (st, _) in manifest.items() if st == "skipped")

    if args.summary_out:
        write_markdown(args.summary_out, results, totals, blocked, reasons,
                       args, not_applicable)

    if args.json_out:
        verdict = {
            "repo": args.repo,
            "branch": args.branch,
            "build": args.build,
            "commit": args.commit,
            "blocked": blocked,
            "block_reason": ", ".join(reasons),
            "severity_totals": {SEV_LABEL_ES[s]: totals[s] for s in SEV_ORDER},
            "severity_totals_raw": totals,
            "thresholds": {
                SEV_LABEL_ES[s]: {
                    "umbral": CVSS_TABLE[s][0],
                    "rango_cvss": CVSS_TABLE[s][1],
                    "sla": CVSS_TABLE[s][2],
                    "detectadas": totals.get(s, 0),
                    "excedido": totals.get(s, 0) > CVSS_TABLE[s][0],
                }
                for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
            },
            "motores_no_aplicables": not_applicable,
            "tools": [
                {
                    "tool": e["tool"],
                    "category": e["category"],
                    "available": e["available"],
                    "error": e["error"],
                    "total": e["total"],
                    "counts": {SEV_LABEL_ES[s]: e["counts"][s] for s in SEV_ORDER},
                }
                for e in results
            ],
        }
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(verdict, fh, indent=2, ensure_ascii=False)
        print(f"[Quality Gate] Veredicto escrito en {args.json_out}")

    if blocked and args.fail_on_block:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()

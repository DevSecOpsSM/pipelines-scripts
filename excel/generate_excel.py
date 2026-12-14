#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
generate_excel.py — Anexo de hallazgos en Excel · Simón Movilidad
=================================================================

Genera `{REPO}_vulnerability_Report_{CODE}.xlsx` a partir de los JSON nativos de
los motores que se ejecutaron. Lo emiten Jenkins y GitHub Actions con este mismo
script. Tres hojas:

    Resumen        cantidades por motor y por severidad, y resultado por motor.
    Hallazgos      TODOS los hallazgos de seguridad de los motores que corrieron
                   (SonarQube aporta aquí solo vulnerabilidades y hotspots).
                   Una fila por hallazgo y motor, sin fusionar; la columna
                   «Otros motores en la misma ubicación» deja ver el solape.
    Code Smells    bugs y code smells de SonarQube (Clean Code): informativos,
                   no son vulnerabilidades y no cuentan para el veredicto.

Criterio: el mismo de `sonarqube_to_pdf_report.py`. Los valores de los secretos
detectados NUNCA se copian al Excel.

Uso:
    python3 generate_excel.py --reports-dir {REPO}_Cybersecurity_Reports_{CODE}
        --repo NOMBRE --branch RAMA --build N [--commit SHA] [--repo-url URL]
        [--workdir RUTA] [--out RUTA.xlsx]
"""

import argparse
import hashlib
import os
import sys
from collections import defaultdict
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reports"))

from openpyxl import Workbook                                   # noqa: E402
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side  # noqa: E402
from openpyxl.utils import get_column_letter                    # noqa: E402

from sm_findings_loader import load_all, read_engine_manifest   # noqa: E402
from sm_references import sonar_reference                         # noqa: E402
from sm_report_style import SEV_LABEL_ES, SEV_ORDER, build_run_code  # noqa: E402

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

# ── Formato institucional (medido sobre el anexo de referencia) ────────────
FONT = "Calibri"
NAVY = "1F2A36"
GREY = "6B7280"
BAND = "F3F6F5"
SEV_FILL = {"CRITICAL": "F2B8B5", "HIGH": "F7CFA4", "MEDIUM": "FAE7B5",
            "LOW": "CFE7D5", "INFO": "E5E7EB", "UNKNOWN": "E5E7EB"}
QUALITY_SEV = {"BLOCKER": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM",
               "LOW": "LOW", "INFO": "INFO", "CRITICAL": "CRITICAL", "MAJOR": "HIGH",
               "MINOR": "LOW"}
THIN = Side(style="thin", color="D1D5DB")
BORDER = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
CLIP = 1800   # un campo de texto no pasa de esto en la celda (el JSON conserva el íntegro)

HEADERS = ["ID", "Herramienta", "Severidad", "Categoría", "Regla", "Archivo",
           "Línea", "Descripción", "Remediación sugerida",
           "Otros motores en la misma ubicación", "Enlace"]
WIDTHS = [14, 20, 12, 26, 30, 34, 8, 56, 52, 30, 44]


def clip(value, limit=CLIP):
    text = "" if value is None else str(value).replace("\r", "")
    return text if len(text) <= limit else text[:limit - 1].rstrip() + "…"


def stable_id(repo, tool, file_, line, rule, taken):
    """ID corto y estable: igual en Jenkins y en Actions para el mismo hallazgo."""
    raw = "|".join([repo, tool, str(file_), str(line), str(rule)])
    digest = hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12].upper()
    n = taken.get(digest, 0)
    taken[digest] = n + 1
    return digest if n == 0 else f"{digest}-{n + 1}"


def first_url(finding):
    refs = finding.get("references")
    if refs:
        return str(list(refs)[0])
    return ""


def remediation(tool_key, f):
    """Texto de remediación sugerida, según lo que cada motor aporta."""
    for key in ("remediation", "fix", "resolution_text"):
        if f.get(key):
            return clip(f[key])
    fixed = f.get("fixed")
    if fixed and "sin versi" not in str(fixed).lower():
        pkg = f.get("package") or f.get("module") or "la dependencia"
        return clip(f"Actualizar {pkg} a la versión {fixed} o superior.")
    if tool_key == "GITLEAKS":
        return "Rotar la credencial, retirarla del repositorio y del historial, y moverla a un gestor de secretos."
    if tool_key == "SONARQUBE":
        return "Ver la regla en SonarQube (pestaña «Cómo solucionarlo») y corregir el código señalado."
    if f.get("packages") or tool_key == "OWASP":
        return "Actualizar la dependencia afectada a una versión sin la vulnerabilidad."
    return ""


def base_file_line(f):
    file_ = f.get("file") or ""
    line = f.get("line", "")
    if not file_:
        loc = str(f.get("location", ""))
        head, _, tail = loc.rpartition(":")
        file_, line = (head, tail) if head and tail.isdigit() else (loc, "")
    return file_, line


def collect(results, repo):
    """Filas de la hoja Hallazgos, ya ordenadas por severidad."""
    rows, taken = [], {}
    for entry in results:
        if entry["error"] and not entry["findings"]:
            continue
        for f in entry["findings"]:
            file_, line = base_file_line(f)
            sev = f.get("severity_homologada") or "UNKNOWN"
            category = (f.get("category") or f.get("kind") or f.get("framework")
                        or f.get("platform") or entry["category"])
            rows.append({
                "id": stable_id(repo, entry["tool"], file_, line, f.get("rule", ""), taken),
                "tool": entry["tool"], "sev": sev, "category": clip(category, 80),
                "rule": clip(f.get("rule", ""), 200), "file": clip(file_, 300),
                "line": line, "desc": clip(f.get("description", "")),
                "fix": remediation(entry["tool_key"], f),
                "url": clip(first_url(f) or (sonar_reference(f.get("rule", ""))
                                             if entry["tool_key"] == "SONARQUBE" and f.get("rule") else ""), 500),
                "key": (str(file_).lower(), str(line)),
            })
    # Otros motores que señalaron el mismo archivo y línea.
    by_loc = defaultdict(set)
    for r in rows:
        if r["file"] and r["line"] not in ("", None):
            by_loc[r["key"]].add(r["tool"])
    for r in rows:
        others = sorted(by_loc.get(r["key"], set()) - {r["tool"]})
        r["also"] = ", ".join(others)
    rows.sort(key=lambda r: (SEV_ORDER.index(r["sev"]) if r["sev"] in SEV_ORDER else 9,
                             r["tool"], r["file"], str(r["line"])))
    return rows


def style_header(ws, row, ncols, size=10):
    for c in range(1, ncols + 1):
        cell = ws.cell(row=row, column=c)
        cell.font = Font(name=FONT, bold=True, size=size, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor=NAVY)
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BORDER


def sheet_summary(wb, results, manifest, args, quality_total, rows):
    ws = wb.active
    ws.title = "Resumen"
    code = build_run_code(args.repo, args.build)
    ws["A1"] = f"ANEXO DE HALLAZGOS — {args.repo}"
    ws["A1"].font = Font(name=FONT, bold=True, size=13, color=NAVY)
    commit = (args.commit or "")[:7]
    ws["A2"] = (f"Rama {args.branch or 'N/D'}" + (f" (commit {commit})" if commit else "")
                + f" · Ejecución {code} · Análisis {datetime.now():%d/%m/%Y} · Confidencial")
    ws["A2"].font = Font(name=FONT, size=9, color=GREY)

    heads = ["Herramienta", "Crítica", "Alta", "Media", "Baja", "Informativa", "Total"]
    for i, h in enumerate(heads, 1):
        ws.cell(row=4, column=i, value=h)
    style_header(ws, 4, len(heads), 11)

    r = 5
    totals = [0] * 5
    for e in results:
        c = e["counts"]
        vals = [c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"], c["INFO"] + c["UNKNOWN"]]
        ws.cell(row=r, column=1, value=e["tool"])
        for i, v in enumerate(vals, 2):
            ws.cell(row=r, column=i, value=v)
        ws.cell(row=r, column=7, value=sum(vals))
        for col in range(1, 8):
            cell = ws.cell(row=r, column=col)
            cell.font = Font(name=FONT, size=10)
            cell.border = BORDER
            if col > 1:
                cell.alignment = Alignment(horizontal="center")
        totals = [a + b for a, b in zip(totals, vals)]
        r += 1
    ws.cell(row=r, column=1, value="TOTAL")
    for i, v in enumerate(totals, 2):
        ws.cell(row=r, column=i, value=v)
    ws.cell(row=r, column=7, value=sum(totals))
    for col in range(1, 8):
        cell = ws.cell(row=r, column=col)
        cell.font = Font(name=FONT, bold=True, size=10)
        cell.fill = PatternFill("solid", fgColor="E5E7EB")
        cell.border = BORDER
        if col > 1:
            cell.alignment = Alignment(horizontal="center")
    r += 2

    ws.cell(row=r, column=1, value="Resultado por herramienta").font = \
        Font(name=FONT, bold=True, size=11, color=NAVY)
    r += 1
    ws.cell(row=r, column=1, value="Herramienta")
    ws.cell(row=r, column=2, value="Resultado")
    style_header(ws, r, 7, 10)
    ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=7)
    r += 1

    def line_for(e):
        if e["error"]:
            return f"NO EVALUADO: {e['error']}"
        if e["total"] == 0:
            return "0 hallazgos"
        c = e["counts"]
        parts = [f"{c[s]} {SEV_LABEL_ES[s].lower()}" for s in SEV_ORDER if c[s]]
        return f"{e['total']} hallazgos ({', '.join(parts)})"

    for e in results:
        text = line_for(e)
        if e["tool_key"] == "SONARQUBE" and not e["error"]:
            text += f" · Clean Code aparte: {quality_total['bugs']} bugs, {quality_total['smells']} code smells"
        ws.cell(row=r, column=1, value=e["tool"])
        ws.cell(row=r, column=2, value=text)
        ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=7)
        for col in range(1, 8):
            ws.cell(row=r, column=col).border = BORDER
            ws.cell(row=r, column=col).font = Font(name=FONT, size=10)
        r += 1
    for key, (st, why) in sorted((manifest or {}).items()):
        if st == "skipped":
            ws.cell(row=r, column=1, value=key.replace("_", " "))
            ws.cell(row=r, column=2, value=f"No aplica: {why or 'el repositorio no lo requiere'}")
            ws.merge_cells(start_row=r, start_column=2, end_row=r, end_column=7)
            for col in range(1, 8):
                ws.cell(row=r, column=col).border = BORDER
                ws.cell(row=r, column=col).font = Font(name=FONT, size=10, color=GREY)
            r += 1

    r += 1
    note = ("Severidad homologada a la escala institucional (Crítica, Alta, Media, Baja, "
            "Informativa). Los valores de los secretos no se reproducen en este anexo. "
            "Cada fila de la hoja Hallazgos es un hallazgo de un motor; si dos motores "
            "señalan el mismo archivo y línea, cada uno aparece en su fila y se anotan "
            "mutuamente. Los bugs y code smells de SonarQube (Clean Code) están en la hoja "
            "Code Smells: no son vulnerabilidades y no cuentan para los umbrales.")
    ws.cell(row=r, column=1, value=note)
    ws.merge_cells(start_row=r, start_column=1, end_row=r + 3, end_column=7)
    ws.cell(row=r, column=1).font = Font(name=FONT, size=9, color=GREY)
    ws.cell(row=r, column=1).alignment = Alignment(wrap_text=True, vertical="top")
    for col, w in zip("ABCDEFG", [30, 16, 14, 14, 14, 14, 14]):
        ws.column_dimensions[col].width = w


def sheet_findings(wb, rows):
    ws = wb.create_sheet("Hallazgos")
    for i, h in enumerate(HEADERS, 1):
        ws.cell(row=1, column=i, value=h)
    style_header(ws, 1, len(HEADERS))
    for n, r in enumerate(rows):
        values = [r["id"], r["tool"], SEV_LABEL_ES[r["sev"]].capitalize(), r["category"], r["rule"],
                  r["file"], r["line"], r["desc"], r["fix"], r["also"], r["url"]]
        row = n + 2
        for col, v in enumerate(values, 1):
            cell = ws.cell(row=row, column=col, value=v)
            cell.font = Font(name=FONT, size=9)
            cell.alignment = Alignment(wrap_text=True, vertical="top")
            cell.border = BORDER
            if n % 2 == 1:
                cell.fill = PatternFill("solid", fgColor=BAND)
        sev_cell = ws.cell(row=row, column=3)
        sev_cell.fill = PatternFill("solid", fgColor=SEV_FILL.get(r["sev"], "E5E7EB"))
        sev_cell.font = Font(name=FONT, size=9, bold=True)
    for i, w in enumerate(WIDTHS, 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(HEADERS))}{max(len(rows) + 1, 2)}"


def sheet_smells(wb, sonar, args):
    from sonarqube_to_pdf_report import QUALITY_SEV_ES  # noqa: E402
    ws = wb.create_sheet("Code Smells")
    quality = sonar["quality"] if sonar else []
    bugs = sum(1 for q in quality if q.get("kind") == "Bug")
    smells = len(quality) - bugs
    ws["A1"] = (f"SonarQube · {bugs} bugs · {smells} code smells"
                if sonar and not sonar["error"] else "SonarQube · sin datos en esta ejecución")
    ws["A1"].font = Font(name=FONT, bold=True, size=11, color=NAVY)
    ws["A2"] = ("Bugs y code smells son calidad de código (Clean Code): no son vulnerabilidades "
                "y no cuentan para los umbrales de seguridad. Severidad según SonarQube.")
    ws["A2"].font = Font(name=FONT, size=9, color=GREY)
    heads = ["#", "Tipo", "Severidad Sonar", "Regla", "Ubicación", "Descripción"]
    for i, h in enumerate(heads, 1):
        ws.cell(row=4, column=i, value=h)
    style_header(ws, 4, len(heads))
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    def norm(q):
        return QUALITY_SEV.get(str(q.get("severity", "")).upper(), "INFO")

    quality = sorted(quality, key=lambda q: (order.get(norm(q), 9), q.get("kind", ""),
                                             str(q.get("location", ""))))
    for n, q in enumerate(quality, 1):
        sev = norm(q)
        values = [n, q.get("kind", ""), QUALITY_SEV_ES.get(str(q.get("severity", "")).upper(),
                  SEV_LABEL_ES.get(sev, "").capitalize()), q.get("rule", ""), clip(q.get("location", ""), 300),
                  clip(q.get("description", ""), 600)]
        row = n + 4
        for col, v in enumerate(values, 1):
            cell = ws.cell(row=row, column=col, value=v)
            cell.font = Font(name=FONT, size=9)
            cell.alignment = Alignment(wrap_text=True, vertical="top")
            cell.border = BORDER
        c = ws.cell(row=row, column=3)
        c.fill = PatternFill("solid", fgColor=SEV_FILL.get(sev, "E5E7EB"))
        c.font = Font(name=FONT, size=9, bold=True)
    for i, w in enumerate([6, 12, 14, 18, 56, 70], 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = "A5"
    ws.auto_filter.ref = f"A4:F{max(len(quality) + 4, 5)}"
    return {"bugs": bugs, "smells": smells}


def main():
    ap = argparse.ArgumentParser(description="Anexo de hallazgos en Excel")
    ap.add_argument("--reports-dir", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--branch", default="")
    ap.add_argument("--build", default="0")
    ap.add_argument("--commit", default="")
    ap.add_argument("--repo-url", default="")
    ap.add_argument("--workdir", default="")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    code = build_run_code(args.repo, args.build)
    results = load_all(args.reports_dir, args.repo, branch_name=args.branch,
                       build_number=args.build, commit_sha=args.commit,
                       repo_url=args.repo_url, workdir=args.workdir)
    manifest = read_engine_manifest(args.reports_dir)
    rows = collect(results, args.repo)
    sonar = next((e for e in results if e["tool_key"] == "SONARQUBE"), None)

    wb = Workbook()
    wb.active.title = "Resumen"
    quality_total = {"bugs": 0, "smells": 0}
    # La hoja de Resumen necesita los totales de Clean Code: se calculan primero.
    if sonar and not sonar["error"]:
        qs = sonar["quality"]
        quality_total = {"bugs": sum(1 for q in qs if q.get("kind") == "Bug"),
                         "smells": sum(1 for q in qs if q.get("kind") != "Bug")}
    sheet_summary(wb, results, manifest, args, quality_total, rows)
    sheet_findings(wb, rows)
    sheet_smells(wb, sonar, args)

    out = args.out or os.path.join(
        args.reports_dir, f"{args.repo}_vulnerability_Report_{code}.xlsx")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    wb.save(out)
    print(f"[Excel] {len(rows)} hallazgos · {quality_total['bugs']} bugs · "
          f"{quality_total['smells']} code smells → {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

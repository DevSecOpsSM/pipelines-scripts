#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
specific_details_html.py — Detalle completo de los ocho motores en un solo HTML
===============================================================================

Contrapartida de los PDF. Los PDF recortan a 300 caracteres todo campo extenso
(fragmentos de código, mensajes de commit, flujos de ejecución) porque impresos
íntegros desbordan la retícula y vuelven ilegible el documento. Este archivo es
donde vive ese contenido sin recorte alguno.

Cada valor recortado en un PDF lleva un enlace "Ver más" que apunta a
`{REPO}_Specific_Details_{CODE}.html#{MOTOR}-{n}`, la sección exacta de ese
hallazgo. El HTML se genera en la MISMA carpeta que los PDF, y los enlaces son
relativos: quien descargue solo {REPO}_Reports_{CODE}/ se lleva los ocho PDF y
el HTML juntos, y los enlaces siguen funcionando sin servidor ni conexión.

Cómo se garantiza que el enlace caiga en el hallazgo correcto: este generador NO
reimplementa el parseo ni el orden. Instancia la misma clase generadora de cada
motor, le pide `_sorted_findings()` — el mismo orden que numera la sección 5 del
PDF — y renderiza los mismos `finding_detail_blocks()`. Si un motor cambia sus
campos o su orden, ambos lados cambian a la vez.

Uso:
    python3 specific_details_html.py
        --reports-dir {REPO}_Cybersecurity_Reports_{CODE}
        --html-out RUTA.html
        --repo NOMBRE --branch RAMA --build N
        [--commit SHA] [--repo-url URL] [--workdir RUTA]
"""

import argparse
import base64
import html as _html
import os
import sys
from datetime import datetime

from sm_findings_loader import TOOLS, json_path_for
from sm_report_style import (
    CVSS_TABLE, SEV_FILL, SEV_LABEL_ES, SEV_ORDER, SEV_TEXT,
    build_doc_code, build_run_code, fecha_larga, finding_anchor, mes_anio,
)
from gitleaks_to_pdf_report import GitleaksReport

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def esc(value) -> str:
    return _html.escape("" if value is None else str(value), quote=True)


def data_uri(filename):
    """Incrusta una imagen como data URI para que el HTML sea autocontenido."""
    path = os.path.join(SCRIPT_DIR, filename)
    try:
        with open(path, "rb") as fh:
            return "data:image/png;base64," + base64.b64encode(fh.read()).decode("ascii")
    except Exception:
        return ""


def hexval(color) -> str:
    """'#rrggbb' a partir de un color de reportlab."""
    return "#" + color.hexval()[2:]


# ── Hoja de estilo ──────────────────────────────────────────────────────────
# Reproduce la identidad de los PDF: mismos tamaños en pt, misma paleta, misma
# marca de agua y el mismo encabezado con regla turquesa.
CSS = """
:root {
  --negro:      #1C1C1C;
  --turquesa:   #00CCAF;
  --turquesa-2: #5CD2C1;
  --regla:      #3ECAB6;
  --borde:      #000000;
  --gris-pie:   #AEAAAA;
  --enlace:     #0563C1;
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; scroll-padding-top: 96px; }
body {
  margin: 0;
  font-family: "Helvetica Neue", Helvetica, Arial, sans-serif;
  font-size: 9.5pt;
  line-height: 1.38;
  color: #000;
  background: #fff url("__WATERMARK__") no-repeat center 260px;
  background-size: 467px auto;
  background-attachment: fixed;
}
body::before {                 /* atenúa la marca de agua al 12 %, como el PDF */
  content: ""; position: fixed; inset: 0; background: #fff;
  opacity: .88; z-index: -1; pointer-events: none;
}
.hoja { max-width: 950px; margin: 0 auto; padding: 0 28px 80px; }

header.barra {
  position: sticky; top: 0; z-index: 10;
  display: flex; align-items: flex-end; justify-content: space-between;
  gap: 20px; padding: 14px 0 7px;
  background: rgba(255,255,255,.96);
  border-bottom: 1px solid var(--regla);
  backdrop-filter: blur(2px);
}
header.barra img { height: 19.2px; }
header.barra .ident { text-align: right; font-size: 7.6pt; line-height: 1.3; }

h1.portada {
  font-size: 22pt; font-weight: 700; text-align: center;
  margin: 74px 0 8px;
}
p.subtitulo { font-size: 12pt; text-align: center; margin: 0 0 14px; }
hr.regla { border: 0; border-top: 1px solid var(--regla); margin: 0 0 24px; }
p.meta { text-align: center; font-size: 10pt; margin: 4px 0; }
p.meta.area { font-weight: 700; }

h2 {                                   /* Heading 1 del template: caja turquesa */
  font-size: 13pt; margin: 34px 0 13px; padding: 7px 9px;
  border: 1px solid var(--regla); border-radius: 0;
}
h3 { font-size: 11pt; color: var(--turquesa); margin: 26px 0 7px; }
h4 { font-size: 9.5pt; color: var(--turquesa-2); margin: 18px 0 4px; }
a { color: var(--enlace); }

table { border-collapse: collapse; width: 100%; margin: 6px 0 10px; }
th, td {
  border: .5pt solid var(--borde); padding: 5px 6px;
  vertical-align: top; text-align: left; font-size: 8.5pt;
}
th { background: var(--negro); color: #fff; font-weight: 700; }
caption {
  caption-side: bottom; text-align: left; font-style: italic;
  font-size: 8.5pt; color: var(--gris-pie); padding-top: 3px;
}

/* Ficha de hallazgo: título en negro, criticidad con el color de su nivel. */
.ficha { margin: 26px 0 0; scroll-margin-top: 96px; }
.ficha > .cabecera { display: flex; border: .5pt solid var(--borde); }
.ficha > .cabecera .titulo {
  flex: 1; background: var(--negro); color: #fff; font-weight: 700;
  padding: 6px 8px; font-size: 9pt;
}
.ficha > .cabecera .nivel {
  width: 118px; text-align: center; font-weight: 700; padding: 6px 8px;
  font-size: 9pt; border-left: .5pt solid var(--borde);
}
.ficha table { margin-top: 0; border-top: 0; }
.ficha th.etiqueta {
  background: transparent; color: #000; width: 190px; font-weight: 700;
}
td.valor pre {
  margin: 0; font-family: "Courier New", Courier, monospace; font-size: 8pt;
  white-space: pre-wrap; word-break: break-word; overflow-wrap: anywhere;
}
td.valor { word-break: break-word; overflow-wrap: anywhere; }

.indice { columns: 2; column-gap: 34px; margin: 8px 0 0; }
.indice a { display: block; padding: 2px 0; text-decoration: none; }
.sin-hallazgos { font-style: italic; color: #444; }
.arriba {
  position: fixed; right: 22px; bottom: 22px; z-index: 20;
  background: var(--negro); color: #fff; text-decoration: none;
  padding: 8px 13px; font-size: 8.5pt; border-radius: 2px;
}
footer.pie {
  margin-top: 46px; padding-top: 10px; border-top: 1px solid var(--regla);
  text-align: center; font-size: 7.6pt; color: #333;
}
@media print { header.barra, .arriba { position: static; } }
"""


def sev_style(sev):
    return f"background:{hexval(SEV_FILL[sev])};color:{hexval(SEV_TEXT[sev])}"


class DetailsHtml:
    """Compone el HTML de detalle a partir de los ocho motores."""

    def __init__(self, reports_dir, html_path, repo_name, branch_name="",
                 build_number="0", commit_sha="", repo_url="", workdir=""):
        self.reports_dir = reports_dir
        self.html_path = html_path
        self.repo_name = repo_name or "Repositorio"
        self.branch_name = branch_name or "N/D"
        self.build_number = str(build_number or "0")
        self.commit_sha = commit_sha or ""
        self.repo_url = repo_url or ""
        self.workdir = workdir or os.getcwd()

        self.run_code = build_run_code(self.repo_name, self.build_number)
        self.scan_date = datetime.now()
        self.motores = []

    # ── Carga ───────────────────────────────────────────────────────────────

    def load(self):
        """
        Instancia cada generador y le pide sus hallazgos ya ordenados.

        Es el mismo objeto que produce el PDF: mismo parseo, misma
        homologación de severidad y mismo orden. Por eso el ancla
        {MOTOR}-{n} de este HTML coincide con el hallazgo n del PDF.
        """
        for folder_key, file_key, cls, display_name, category in TOOLS:
            path = json_path_for(self.reports_dir, self.repo_name,
                                 folder_key, file_key, self.run_code)

            kwargs = dict(
                repo_name=self.repo_name, branch_name=self.branch_name,
                build_number=self.build_number, commit_sha=self.commit_sha,
                repo_url=self.repo_url,
            )
            if cls is GitleaksReport:
                kwargs["workdir"] = self.workdir

            generator = cls(path, os.devnull, **kwargs)
            try:
                generator.run_load()
            except Exception as exc:
                generator.load_error = generator.load_error or f"error de parseo ({exc})"
                generator.findings = []

            self.motores.append({
                "generator": generator,
                "nombre": display_name,
                "categoria": category,
                "findings": generator._sorted_findings(),
                "counts": generator.severity_counts(),
                "error": generator.load_error,
            })

    # ── Piezas ──────────────────────────────────────────────────────────────

    def _portada(self):
        return f"""
<h1 class="portada">DETALLE COMPLETO DE HALLAZGOS</h1>
<p class="subtitulo">Los ocho motores del pipeline · contenido íntegro, sin recortes</p>
<hr class="regla">
<p class="meta">{esc(self.repo_name)} &nbsp;·&nbsp; rama {esc(self.branch_name)}</p>
<p class="meta area">Área de Ciberseguridad</p>
<p class="meta">{esc(mes_anio(self.scan_date))}</p>
"""

    def _identificacion(self):
        filas = [
            ("Aplicación / Repositorio", self.repo_name),
            ("Rama analizada", self.branch_name),
            ("URL del repositorio", self.repo_url or "No informada"),
            ("Fecha de escaneo", fecha_larga(self.scan_date)),
            ("Código de la ejecución", self.run_code),
            ("Ejecución Jenkins", f"Build #{self.build_number}"),
            ("Clasificación", "Confidencial"),
        ]
        cuerpo = "".join(
            f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>" for k, v in filas
        )
        return f"""
<h2>1. Identificación del análisis</h2>
<table>
  <caption>Tabla 1 — Identificación del análisis · {esc(self.run_code)}</caption>
  <tr><th>Campo</th><th>Detalle</th></tr>
  {cuerpo}
</table>
<p>Este documento acompaña a los ocho PDF de esta misma ejecución. Los PDF
recortan a 300 caracteres los campos más extensos para no romper su maquetación
y reproducen el contenido completo en su propio anexo (sección 6), adonde lleva
cada enlace <b>Ver más</b>. Aquí está ese mismo contenido, pero de los ocho
motores a la vez y en un formato que se puede buscar, copiar y procesar.</p>
"""

    def _indice(self):
        entradas = []
        for i, motor in enumerate(self.motores, start=1):
            gen = motor["generator"]
            total = len(motor["findings"])
            estado = (f"no evaluada — {motor['error']}" if motor["error"]
                      else f"{total} hallazgo(s)")
            entradas.append(
                f'<a href="#motor-{esc(gen.TOOL_KEY)}">2.{i} '
                f'{esc(motor["nombre"])} — {esc(estado)}</a>'
            )
        return ('<h2>Contenido</h2><div class="indice">'
                + "".join(entradas) + "</div>")

    def _resumen(self):
        filas = []
        totales = {s: 0 for s in SEV_ORDER}
        for motor in self.motores:
            c = motor["counts"]
            for s in SEV_ORDER:
                totales[s] += c[s]
            estado = ("No evaluada" if motor["error"]
                      else ("Sin hallazgos" if not motor["findings"]
                            else "Con hallazgos"))
            filas.append(
                f"<tr><td>{esc(motor['nombre'])}</td>"
                f"<td>{esc(motor['categoria'])}</td>"
                f"<td>{esc(estado)}</td>"
                + "".join(f"<td>{c[s]}</td>" for s in
                          ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
                + f"<td>{len(motor['findings'])}</td></tr>"
            )
        total_general = sum(totales.values())
        filas.append(
            "<tr><td><b>TOTAL</b></td><td></td><td></td>"
            + "".join(f"<td><b>{totales[s]}</b></td>" for s in
                      ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
            + f"<td><b>{total_general}</b></td></tr>"
        )
        encabezados = ["Herramienta", "Categoría", "Estado", "Crítica", "Alta",
                       "Media", "Baja", "Informativa", "Total"]
        return f"""
<h3>Resumen por herramienta</h3>
<table>
  <caption>Tabla 2 — Hallazgos por motor y severidad homologada</caption>
  <tr>{''.join(f'<th>{esc(h)}</th>' for h in encabezados)}</tr>
  {''.join(filas)}
</table>
"""

    def _ficha(self, generator, finding, idx):
        sev = generator.sev(finding.get("severity"))
        titulo = finding.get("rule") or finding.get("title") or "Hallazgo"
        ancla = finding_anchor(generator.TOOL_KEY, idx)

        filas = []
        for label, value, mono in generator.finding_detail_blocks(finding):
            texto = esc(value)
            celda = f"<pre>{texto}</pre>" if mono else texto
            filas.append(
                f'<tr><th class="etiqueta">{esc(label)}</th>'
                f'<td class="valor">{celda}</td></tr>'
            )

        return f"""
<div class="ficha" id="{esc(ancla)}">
  <div class="cabecera">
    <div class="titulo">{idx}. {esc(titulo)}</div>
    <div class="nivel" style="{sev_style(sev)}">{esc(SEV_LABEL_ES[sev])}</div>
  </div>
  <table>{''.join(filas)}</table>
</div>
"""

    def _seccion_motor(self, motor, numero):
        gen = motor["generator"]
        partes = [f'<h2 id="motor-{esc(gen.TOOL_KEY)}">2.{numero} '
                  f'{esc(motor["nombre"])} — {esc(motor["categoria"])}</h2>']

        if motor["error"]:
            partes.append(
                f'<p class="sin-hallazgos">No evaluada: {esc(motor["error"])}. '
                f'La ausencia de hallazgos NO equivale a ausencia de riesgo.</p>'
            )
            return "".join(partes)

        if not motor["findings"]:
            partes.append('<p class="sin-hallazgos">Sin hallazgos en el alcance '
                          'analizado.</p>')
            return "".join(partes)

        c = motor["counts"]
        reparto = " · ".join(
            f"{SEV_LABEL_ES[s].capitalize()}: {c[s]}"
            for s in SEV_ORDER if c[s]
        )
        partes.append(
            f'<p>{len(motor["findings"])} hallazgo(s), ordenados por severidad '
            f'descendente — el mismo orden y la misma numeración del PDF de '
            f'{esc(motor["nombre"])}. {esc(reparto)}.</p>'
        )
        for idx, finding in enumerate(motor["findings"], start=1):
            partes.append(self._ficha(gen, finding, idx))
        return "".join(partes)

    def _umbrales(self):
        filas = []
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            umbral, rango, sla = CVSS_TABLE[sev]
            filas.append(
                f'<tr><td style="{sev_style(sev)}"><b>{esc(SEV_LABEL_ES[sev])}</b></td>'
                f"<td>{esc(rango)}</td><td>&gt; {umbral}</td><td>{esc(sla)}</td></tr>"
            )
        return f"""
<h2>3. Umbrales CVSSv3 y acuerdos de nivel de servicio</h2>
<table>
  <caption>Tabla 3 — Política institucional de gestión de vulnerabilidades</caption>
  <tr><th>Severidad</th><th>Rango CVSSv3</th><th>Umbral</th>
      <th>SLA de remediación</th></tr>
  {''.join(filas)}
</table>
"""

    # ── Construcción ────────────────────────────────────────────────────────

    def build(self):
        self.load()

        secciones = "".join(
            self._seccion_motor(motor, i)
            for i, motor in enumerate(self.motores, start=1)
        )
        codigos = " · ".join(
            build_doc_code(self.repo_name, m["generator"].TOOL_KEY, self.build_number)
            for m in self.motores
        )

        documento = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Detalle completo de hallazgos — {esc(self.repo_name)} · {esc(self.run_code)}</title>
<style>{CSS.replace("__WATERMARK__", data_uri("Escudo_Simon_Watermark.png"))}</style>
</head>
<body>
<div class="hoja">
  <header class="barra">
    <img src="{data_uri('Header_Simon.png')}" alt="Simón">
    <div class="ident">
      {esc(self.repo_name)} · Ciberseguridad · {self.scan_date.strftime('%d/%m/%Y')}<br>
      {esc(self.run_code)}
    </div>
  </header>

  {self._portada()}
  {self._identificacion()}
  {self._resumen()}
  {self._indice()}
  <h2>2. Hallazgos por motor</h2>
  {secciones}
  {self._umbrales()}

  <footer class="pie">
    Confidencial · Área de Ciberseguridad · Simón Movilidad<br>
    {esc(codigos)}
  </footer>
</div>
<a class="arriba" href="#">↑ Inicio</a>
</body>
</html>
"""

        destino = os.path.dirname(os.path.abspath(self.html_path))
        if destino:
            os.makedirs(destino, exist_ok=True)
        with open(self.html_path, "w", encoding="utf-8") as fh:
            fh.write(documento)

        total = sum(len(m["findings"]) for m in self.motores)
        size_kb = os.path.getsize(self.html_path) / 1024
        print(f"[Detalle HTML] {self.html_path}")
        print(f"[Detalle HTML] {total} hallazgo(s) de "
              f"{len([m for m in self.motores if m['findings']])} motor(es) — "
              f"{size_kb:.1f} KB")
        return self.html_path


def main():
    parser = argparse.ArgumentParser(
        description="Genera el HTML de detalle completo de los ocho motores")
    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--html-out", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--branch", default="")
    parser.add_argument("--build", default="0")
    parser.add_argument("--commit", default="")
    parser.add_argument("--repo-url", default="")
    parser.add_argument("--workdir", default="")
    args = parser.parse_args()

    DetailsHtml(
        args.reports_dir, args.html_out, args.repo,
        branch_name=args.branch, build_number=args.build,
        commit_sha=args.commit, repo_url=args.repo_url, workdir=args.workdir,
    ).build()


if __name__ == "__main__":
    main()

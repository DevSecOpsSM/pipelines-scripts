#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
gitleaks_to_pdf_report.py — Gitleaks (secretos) → PDF institucional

Uso:
    python3 gitleaks_to_pdf_report.py <json> <pdf> --repo NOMBRE --branch RAMA
                                      --build N [--commit SHA] [--repo-url URL]
                                      [--workdir RUTA_DEL_CHECKOUT]

Particularidad de esta herramienta — hallazgos "fantasma" (ghost):
    Gitleaks escanea el HISTORIAL COMPLETO de git. Por eso puede reportar un
    secreto que hoy ya NO existe en el árbol de trabajo, pero que sigue vivo en
    algún commit del historial. Ese secreto continúa comprometido: cualquiera
    con acceso al repositorio puede recuperarlo con `git log`.

    Este generador clasifica cada hallazgo comparando la ruta reportada contra
    el checkout real (--workdir):

      · ACTIVO EN EL PROYECTO  → el archivo existe hoy. Riesgo inmediato.
      · SOLO EN HISTORIAL      → el archivo ya no existe en el árbol de trabajo,
                                 pero el secreto permanece en el commit indicado.
                                 Requiere ROTACIÓN igualmente + purga del historial.

    Ambos casos se reportan. Nunca se descarta un hallazgo por ser histórico.

Los valores de los secretos se muestran redactados (primeros/últimos caracteres)
para no reimprimir credenciales en claro dentro de un documento distribuible.
"""

import os
from collections import defaultdict

from sm_report_style import SMReportBase, standard_cli


def redact(value: str) -> str:
    """
    Quema el secreto por completo.

    Antes se conservaban los cuatro primeros y los cuatro últimos caracteres
    para poder identificar la credencial de un vistazo. No se hace más: esos
    ocho caracteres son material de la credencial y el PDF es un documento
    distribuible. Del valor solo queda su longitud, que basta para reconocerlo
    contra el gestor de secretos sin reimprimir nada de él.

    Se aplica igual al hallazgo activo en el árbol de trabajo y al que solo
    existe en el historial: en ambos casos la credencial está comprometida.
    """
    text = str(value or "")
    if not text:
        return "No informado"
    return f"{'·' * 20} ({len(text)} caracteres)"


class GitleaksReport(SMReportBase):

    TOOL_KEY = "GITLEAKS"
    TOOL_NAME = "Gitleaks"
    TOOL_CATEGORY = "Detección de secretos y credenciales"
    TOOL_DESCRIPTION = (
        "Analiza el historial completo de git en busca de credenciales, tokens, llaves "
        "privadas y cadenas de conexión versionadas. Cubre tanto el árbol de trabajo "
        "actual como los commits históricos del repositorio."
    )

    # En Gitleaks todo hallazgo es CRÍTICA por definición institucional, así que
    # la columna de severidad solo necesita el ancho de esa palabra: el resto se
    # reparte entre ubicación, estado y descripción.
    SUMMARY_COL_RATIOS = (0.10, 0.19, 0.25, 0.16, 0.30)
    SEV_COL_RATIO = 0.10

    # Paridad con sec-secrets.yml de Actions: todo secreto confirmado es crítico,
    # esté en el árbol de trabajo o únicamente en el historial de commits.
    SEVERITY_MAP = {"CRITICAL": "CRITICAL"}

    def __init__(self, *args, workdir="", **kwargs):
        super().__init__(*args, **kwargs)
        self.workdir = workdir or os.getcwd()

    def _classify(self, file_path: str) -> tuple:
        """Determina si el secreto sigue activo en el árbol de trabajo."""
        if not file_path:
            return "SOLO EN HISTORIAL", (
                "El hallazgo no referencia un archivo del árbol de trabajo actual. "
                "El secreto permanece accesible en el historial de git."
            )

        candidate = os.path.join(self.workdir, file_path)
        if os.path.exists(candidate):
            return "ACTIVO EN EL PROYECTO", (
                "El archivo existe actualmente en el repositorio. El secreto está "
                "expuesto tanto en el árbol de trabajo como en el historial."
            )
        return "SOLO EN HISTORIAL", (
            "El archivo ya NO existe en el árbol de trabajo actual, pero el secreto "
            "permanece recuperable desde el commit indicado mediante `git log` o "
            "`git show`. Debe rotarse igualmente y purgarse del historial."
        )

    def load(self):
        data = self.read_json()
        if data is None:
            return
        if not isinstance(data, list):
            self.load_error = "el JSON de Gitleaks no es una lista de hallazgos"
            return
        self.raw = data

        by_rule = defaultdict(int)
        by_status = defaultdict(int)

        for item in data:
            file_path = item.get("File", "")
            status, status_note = self._classify(file_path)

            # Todo secreto confirmado es crítico por definición institucional.
            severity = "CRITICAL"

            fingerprint = item.get("Fingerprint", "")
            references = ""
            if fingerprint:
                references = (
                    f"Huella para excepción en .gitleaksignore: {fingerprint}"
                )

            self.findings.append({
                "severity": severity,
                "rule": item.get("RuleID", "regla desconocida"),
                "location": f"{file_path or 'sin archivo'}:{item.get('StartLine', 'N/D')}",
                "file": file_path,
                "line": item.get("StartLine", ""),
                "description": item.get("Description", "Secreto detectado"),
                "match": redact(item.get("Match", "")),
                "secret": redact(item.get("Secret", "")),
                "author": item.get("Author", ""),
                "email": item.get("Email", ""),
                "commit": item.get("Commit", ""),
                "date": item.get("Date", ""),
                "message": item.get("Message", ""),
                "entropy": item.get("Entropy", ""),
                "tags": ", ".join(item.get("Tags", []) or []),
                "status": status,
                "status_note": f"{status} — {status_note}",
                "references": references,
            })

            by_rule[item.get("RuleID", "desconocida")] += 1
            by_status[status] += 1

        self.extra_stats = {
            "Secretos por regla": dict(by_rule),
            "Secretos por estado en el proyecto": dict(by_status),
        }

    def executive_summary(self, extra_paragraphs=None):
        activos = sum(1 for f in self.findings if f.get("status") == "ACTIVO EN EL PROYECTO")
        historicos = sum(1 for f in self.findings if f.get("status") == "SOLO EN HISTORIAL")

        extra = []
        if self.findings:
            extra.append(
                f"<b>Distribución por estado:</b> {activos} secreto(s) siguen presentes "
                f"en el árbol de trabajo actual y {historicos} existen únicamente en el "
                f"historial de commits. Los hallazgos históricos <b>no son falsos "
                f"positivos</b>: la credencial sigue siendo recuperable desde el commit "
                f"correspondiente y debe rotarse igualmente."
            )
            extra.append(
                "<b>Procedimiento de remediación:</b> rotar la credencial en el sistema "
                "de origen, externalizarla a AWS Secrets Manager o variable de entorno, "
                "purgar el valor del historial de git (git filter-repo) y conservar "
                "Gitleaks como control bloqueante en el pipeline."
            )
        return super().executive_summary(extra_paragraphs=extra)

    def findings_columns(self):
        return ["Sev.", "Regla", "Archivo:Línea", "Estado", "Descripción"]

    def finding_row(self, finding):
        return [
            self.sev_cell(finding.get("severity")),
            self.cell(finding.get("rule", "")),
            self.cell(finding.get("location", ""), mono=True),
            self.cell(finding.get("status", "")),
            self.cell(finding.get("description", "")),
        ]

    def finding_detail_blocks(self, finding):
        blocks = [
            ("Severidad", "CRÍTICA", False),
            ("Regla Gitleaks", finding.get("rule", ""), False),
            ("Archivo", finding.get("file", "") or "No aplica", True),
            ("Línea", finding.get("line", ""), False),
            ("Estado en el proyecto", finding.get("status_note", ""), False),
            ("Descripción", finding.get("description", ""), False),
            ("Valor detectado (redactado)", finding.get("match", ""), True),
        ]
        for key, label, mono in [
            ("secret", "Secreto (redactado)", True),
            ("author", "Autor del commit", False),
            ("email", "Correo del autor", False),
            ("commit", "Commit de origen", True),
            ("date", "Fecha del commit", False),
            ("message", "Mensaje del commit", False),
            ("entropy", "Entropía", False),
            ("tags", "Etiquetas", False),
            ("references", "Referencias", True),
        ]:
            if finding.get(key):
                blocks.append((label, finding[key], mono))
        return blocks


if __name__ == "__main__":
    import argparse
    import sys

    # CLI extendido: Gitleaks necesita --workdir para clasificar activo/histórico.
    parser = argparse.ArgumentParser(description="Genera el PDF institucional de Gitleaks")
    parser.add_argument("json_report")
    parser.add_argument("output_pdf")
    parser.add_argument("--repo", default="")
    parser.add_argument("--branch", default="")
    parser.add_argument("--build", default="0")
    parser.add_argument("--commit", default="")
    parser.add_argument("--repo-url", default="")
    parser.add_argument("--details-base-url", default="")
    parser.add_argument("--workdir", default="",
                        help="Ruta del checkout para clasificar hallazgos activos vs. históricos")
    args = parser.parse_args()

    GitleaksReport(
        args.json_report, args.output_pdf,
        repo_name=args.repo, branch_name=args.branch,
        build_number=args.build, commit_sha=args.commit,
        repo_url=args.repo_url, workdir=args.workdir,
        details_base_url=args.details_base_url,
    ).build()

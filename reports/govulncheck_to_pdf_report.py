#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
govulncheck_to_pdf_report.py — govulncheck (vulnerabilidades alcanzables en Go) → PDF institucional

Uso:
    python3 govulncheck_to_pdf_report.py <json> <pdf> --repo NOMBRE --branch RAMA
                                         --build N [--commit SHA] [--repo-url URL]

govulncheck es el analizador oficial del equipo de Go. A diferencia de un SCA
de lista de paquetes, cruza la base de datos de vulnerabilidades de Go con el
GRAFO DE LLAMADAS del código: un hallazgo solo se reporta cuando el programa
llama realmente a la función vulnerable. Las dependencias vulnerables que el
código no alcanza NO se cuentan (Trivy ya las lista como SCA) y se resumen en
las estadísticas del reporte para no perder el contexto.

Entrada: el flujo de objetos JSON de `govulncheck -format json` (config,
progress, osv, finding), que no es un único documento JSON sino varios objetos
consecutivos.

Homologación de severidad: la base de datos de Go no publica CVSS en sus
entradas. Una vulnerabilidad cuya función vulnerable es ALCANZABLE desde el
código se homologa a MEDIA (confirmada, pero sin puntaje que justifique más; la
mayoría son denegación de servicio en la biblioteca estándar) y bloquea igual,
porque el umbral de Media es > 0. Si la entrada trae severidad propia se respeta.
"""

import json
from collections import defaultdict

from sm_report_style import SMReportBase, extract_urls, standard_cli


def read_stream(path):
    """Lee un flujo de objetos JSON consecutivos. Devuelve la lista de objetos."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    decoder = json.JSONDecoder()
    objects, index, size = [], 0, len(text)
    while index < size:
        while index < size and text[index].isspace():
            index += 1
        if index >= size:
            break
        obj, index = decoder.raw_decode(text, index)
        objects.append(obj)
    return objects


class GovulncheckReport(SMReportBase):

    TOOL_KEY = "GOVULNCHECK"
    TOOL_NAME = "govulncheck"
    TOOL_CATEGORY = "Vulnerabilidades alcanzables en dependencias Go"
    TOOL_DESCRIPTION = (
        "Analiza los módulos Go del repositorio con govulncheck, el analizador "
        "oficial del proyecto Go. Cruza la base de datos de vulnerabilidades de Go "
        "con el grafo de llamadas del código y reporta únicamente las "
        "vulnerabilidades cuya función afectada es alcanzable desde el programa."
    )

    SEVERITY_MAP = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM",
                    "MEDIUM": "MEDIUM", "LOW": "LOW"}

    def read_json(self):
        import os
        if not os.path.exists(self.json_path):
            self.load_error = f"archivo no encontrado ({self.json_path})"
            return None
        if os.path.getsize(self.json_path) == 0:
            self.load_error = "archivo vacío"
            return None
        try:
            return read_stream(self.json_path)
        except Exception as exc:
            self.load_error = f"JSON inválido ({exc})"
            return None

    def load(self):
        objects = self.read_json()
        if objects is None:
            return
        self.raw = objects

        osv = {}
        reached = {}      # id -> lista de trazas alcanzables
        not_reached = set()
        for obj in objects:
            if "osv" in obj:
                osv[obj["osv"]["id"]] = obj["osv"]
            elif "finding" in obj:
                finding = obj["finding"]
                trace = finding.get("trace") or []
                vuln_id = finding.get("osv", "")
                # Una traza con función en su primer frame = símbolo alcanzable.
                if trace and trace[0].get("function"):
                    reached.setdefault(vuln_id, []).append(finding)
                else:
                    not_reached.add(vuln_id)

        by_module = defaultdict(int)
        for vuln_id, traces in reached.items():
            entry = osv.get(vuln_id, {})
            first = traces[0]
            frame = (first.get("trace") or [{}])[0]
            module = frame.get("module", "")
            fixed = first.get("fixed_version", "") or "Sin versión corregida publicada"
            aliases = entry.get("aliases") or []
            cves = [a for a in aliases if a.startswith("CVE-")]
            ghsa = [a for a in aliases if a.startswith("GHSA-")]
            affected = entry.get("database_specific", {}) or {}
            severity = (affected.get("severity") or "MEDIUM")

            # Ruta de llamada: del punto de entrada del código a la función vulnerable.
            call_path = []
            for hop in reversed(first.get("trace") or []):
                label = hop.get("function") or hop.get("package") or hop.get("module")
                receiver = hop.get("receiver")
                if receiver and hop.get("function"):
                    label = f"{receiver}.{label}"
                if hop.get("package"):
                    label = f"{hop['package']}.{label}"
                call_path.append(label)
            position = frame.get("position") or {}
            where = ""
            for hop in first.get("trace") or []:
                if hop.get("position"):
                    p = hop["position"]
                    where = f"{p.get('filename', '')}:{p.get('line', '')}"
            entry_hop = next((h for h in reversed(first.get("trace") or [])
                              if h.get("position")), None)
            if entry_hop:
                p = entry_hop["position"]
                where = f"{p.get('filename', '')}:{p.get('line', '')}"

            references = extract_urls(
                [r.get("url") for r in entry.get("references", []) or []],
                f"https://pkg.go.dev/vuln/{vuln_id}",
            )

            self.findings.append({
                "severity": severity,
                "rule": vuln_id,
                "location": where or f"{module}@{frame.get('version', '')}",
                "file": where.rsplit(":", 1)[0] if where else "go.mod",
                "line": where.rsplit(":", 1)[1] if ":" in where else "",
                "module": module,
                "package": frame.get("package", ""),
                "installed": frame.get("version", ""),
                "fixed": fixed,
                "cve": ", ".join(cves),
                "ghsa": ", ".join(ghsa),
                "title": entry.get("summary", ""),
                "description": entry.get("details", "") or entry.get("summary", ""),
                "call_path": " > ".join(call_path[:8]),
                "references": references,
                "category": "Vulnerabilidad alcanzable",
            })
            by_module[module] += 1

        self.extra_stats = {
            "Vulnerabilidades alcanzables por módulo": dict(by_module),
            "Dependencias vulnerables sin ruta de ejecución": {
                "No alcanzadas desde el código (ver Trivy)":
                    len(not_reached - set(reached)),
            },
        }

    def finding_detail_blocks(self, finding):
        blocks = [
            ("Identificador", finding.get("rule", ""), False),
            ("CVE", finding.get("cve", ""), False),
            ("GHSA", finding.get("ghsa", ""), False),
            ("Módulo", finding.get("module", ""), True),
            ("Paquete", finding.get("package", ""), True),
            ("Versión instalada", finding.get("installed", ""), False),
            ("Versión corregida", finding.get("fixed", ""), False),
            ("Punto de llamada en el código", finding.get("location", ""), True),
            ("Ruta de llamada", finding.get("call_path", ""), True),
            ("Resumen", finding.get("title", ""), False),
            ("Descripción", finding.get("description", ""), False),
        ]
        if finding.get("references"):
            blocks.append(("Referencias", finding["references"], False))
        return [b for b in blocks if b[1]]


if __name__ == "__main__":
    standard_cli(GovulncheckReport, "Genera el PDF institucional de govulncheck")

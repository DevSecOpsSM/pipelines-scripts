#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sm_references.py — Enlaces de remediación por motor
===================================================

Resuelve, para cada hallazgo, el enlace que lleva a la explicación y la solución
exacta del problema — no a una portada genérica del sitio:

    Checkov    CKV_ALI_2  → código fuente del check en GitHub, tomado del índice
                            oficial de políticas (docs/5.Policy Index/all.md)
    KICS       query_id   → página de la consulta en docs.kics.io, tomada del
                            índice de búsqueda del propio sitio de documentación
    SonarQube  go:S3776   → un issue real de esa regla en next.sonarqube.com, la
                            instancia pública de SonarSource. La instancia local
                            no sirve: los equipos de desarrollo no tienen acceso.

Por qué índices y no URLs armadas a mano:
    · Checkov: 368 de sus 1.359 identificadores existen en más de un framework
      (CKV_AWS_2 es a la vez un check de Terraform y de CloudFormation), así que
      el identificador solo no basta: se elige el archivo del framework en que
      se detectó el hallazgo.
    · KICS: la ruta de la página depende de la plataforma y del proveedor cloud
      (terraform-queries/aws/..., openapi-queries/...). El índice da la ruta
      exacta de cada una de sus 1.811 consultas.

      Además, las consultas "generales" de OpenAPI tienen DOS identificadores:
      el base, para OpenAPI 3, y uno distinto para Swagger 2.0, declarado en el
      bloque "override" de su metadata.json. El reporte trae el de la variante
      que se evaluó —"Global Security Field Is Undefined (v2)" llega con
      74703c89-…— pero la documentación solo publica la página del ID base
      (8af270ce-…, "… (v3)"). Por eso, cuando el ID no está en el índice, se
      busca por nombre de la consulta, primero exacto y después sin el sufijo
      de versión, dentro de la misma plataforma y solo si el resultado es único.
    · SonarQube: el filtro de la vista de issues tiene que coincidir con el estado
      del issue que se abre. Para go:S3776 los doce issues de la instancia pública
      están ACCEPTED; un enlace con issueStatuses=OPEN,CONFIRMED abriría una lista
      vacía. Se usa el estado real del issue elegido.

Tolerancia a fallos: sin red, con un índice que cambió de formato o con la API
caída, cada función devuelve un enlace general válido del mismo sitio. Un PDF
nunca deja de generarse por culpa de una referencia, y tras el primer fallo de
una fuente no se vuelve a esperar por ella en la misma ejecución.

Las consultas se hacen al MAQUETAR la ficha del hallazgo, nunca al cargar el
JSON: el resumen de cada etapa del pipeline y el Quality Gate también cargan los
hallazgos, y no tienen por qué descargar índices de varios megas.

Variables de entorno:
    SM_REFS_OFFLINE=1   no consulta la red; usa la caché o los enlaces generales
    SM_REFS_CACHE_DIR   carpeta de la caché en disco (por defecto, la temporal)
"""

import json
import os
import re
import sys
import tempfile
import time
import urllib.parse
import urllib.request

TIMEOUT_INDEX = 60
TIMEOUT_API = 15
CACHE_TTL = 24 * 3600
USER_AGENT = "simon-devsecops-reports"

CHECKOV_INDEX_URL = ("https://raw.githubusercontent.com/bridgecrewio/checkov/main/"
                     "docs/5.Policy%20Index/all.md")
CHECKOV_FALLBACK = "https://www.checkov.io/5.Policy%20Index/all.html"

KICS_INDEX_URL = "https://docs.kics.io/latest/search/search_index.json"
KICS_BASE = "https://docs.kics.io/latest/"

SONAR_BASE = "https://next.sonarqube.com/sonarqube"

_memoria = {}
_fuentes_caidas = set()


# ════════════════════════════════════════════════════════════════════════════
# INFRAESTRUCTURA: red, caché y avisos
# ════════════════════════════════════════════════════════════════════════════

def _offline():
    return os.environ.get("SM_REFS_OFFLINE", "").strip().lower() not in ("", "0", "false")


def _aviso(mensaje):
    print(f"[referencias] {mensaje}", file=sys.stderr)


def _ruta_cache(nombre):
    base = os.environ.get("SM_REFS_CACHE_DIR") or os.path.join(
        tempfile.gettempdir(), "sm_refs_cache")
    return os.path.join(base, nombre)


def _leer_cache(nombre):
    ruta = _ruta_cache(nombre)
    try:
        if time.time() - os.path.getmtime(ruta) < CACHE_TTL:
            with open(ruta, encoding="utf-8") as fh:
                return json.load(fh)
    except Exception:
        pass
    return None


def _escribir_cache(nombre, datos):
    ruta = _ruta_cache(nombre)
    try:
        os.makedirs(os.path.dirname(ruta), exist_ok=True)
        temporal = ruta + ".tmp"
        with open(temporal, "w", encoding="utf-8") as fh:
            json.dump(datos, fh)
        os.replace(temporal, ruta)
    except Exception:
        pass


def _descargar(url, timeout):
    peticion = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(peticion, timeout=timeout) as respuesta:
        return respuesta.read()


def _indice(nombre, construir):
    """Índice en memoria → caché en disco → red, en ese orden."""
    if nombre in _memoria:
        return _memoria[nombre]

    datos = _leer_cache(f"{nombre}.json")
    if datos is None and not _offline() and nombre not in _fuentes_caidas:
        try:
            datos = construir()
            _escribir_cache(f"{nombre}.json", datos)
        except Exception as exc:
            _fuentes_caidas.add(nombre)
            _aviso(f"no se pudo construir el índice de {nombre} ({exc}); "
                   f"sus hallazgos llevarán el enlace general del sitio.")
            datos = None

    _memoria[nombre] = datos or {}
    return _memoria[nombre]


# ════════════════════════════════════════════════════════════════════════════
# CHECKOV
# ════════════════════════════════════════════════════════════════════════════

_CKV_FILA = re.compile(r"^\|\s*\d+\s*\|\s*(CKV\w+)\s*\|")
_CKV_ENLACE = re.compile(r"\((https://github\.com/bridgecrewio/checkov/blob/[^)\s]+)\)")

# Frameworks que Checkov reporta con un nombre distinto al de la carpeta donde
# viven sus checks en el repositorio.
_CKV_CARPETA = {
    "terraform_plan": "terraform",
    "terraform_json": "terraform",
    "helm": "kubernetes",
    "kustomize": "kubernetes",
    "sam": "cloudformation",
    "cdk": "cloudformation",
}


def _construir_checkov():
    texto = _descargar(CHECKOV_INDEX_URL, TIMEOUT_INDEX).decode("utf-8", "replace")
    indice = {}
    for linea in texto.splitlines():
        fila = _CKV_FILA.match(linea)
        if not fila:
            continue
        enlaces = _CKV_ENLACE.findall(linea)
        if not enlaces:
            continue
        candidatos = indice.setdefault(fila.group(1), [])
        if enlaces[-1] not in candidatos:
            candidatos.append(enlaces[-1])
    if len(indice) < 100:
        raise ValueError(f"formato inesperado: solo {len(indice)} controles")
    return indice


def checkov_reference(check_id, framework=""):
    """Código fuente del check en GitHub, del framework en que se detectó."""
    check_id = str(check_id or "").strip()
    if not check_id:
        return CHECKOV_FALLBACK

    candidatos = _indice("checkov", _construir_checkov).get(check_id) or []
    if not candidatos:
        return CHECKOV_FALLBACK

    marco = str(framework or "").strip().lower()
    carpeta = _CKV_CARPETA.get(marco, marco)
    if carpeta:
        for url in candidatos:
            if f"/checkov/{carpeta}/" in url:
                return url
    return candidatos[0]


# ════════════════════════════════════════════════════════════════════════════
# KICS
# ════════════════════════════════════════════════════════════════════════════

# queries/<plataforma>-queries/[proveedor/]<uuid>/
_KICS_PAGINA = re.compile(
    r"^(queries/([a-z0-9]+)-queries/(?:[^#/]+/)*?"
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/)$"
)

# Sufijo de versión de las consultas de OpenAPI: "… (v2)", "… (v3)".
_KICS_VERSION = re.compile(r"\s*\((?:v2|v3)\)\s*$", re.IGNORECASE)


def _titulo_kics(texto, sin_version=False):
    titulo = re.sub(r"\s+", " ", str(texto or "")).strip().lower()
    return _KICS_VERSION.sub("", titulo) if sin_version else titulo


def _plataforma_kics(texto):
    """'OpenAPI' → 'openapi', 'DockerCompose' → 'dockercompose': el slug de la URL."""
    return re.sub(r"[^a-z0-9]", "", str(texto or "").lower())


def _construir_kics():
    datos = json.loads(_descargar(KICS_INDEX_URL, TIMEOUT_INDEX).decode("utf-8", "replace"))

    ids = {}
    titulos = {"exacto": {}, "base": {}}
    for entrada in datos.get("docs", []) or []:
        pagina = _KICS_PAGINA.match(str(entrada.get("location", "")))
        if not pagina:
            continue
        ruta, plataforma, consulta = pagina.groups()
        ids.setdefault(consulta, ruta)

        titulo = entrada.get("title")
        if titulo:
            for clave, sin_version in (("exacto", False), ("base", True)):
                (titulos[clave].setdefault(plataforma, {})
                 .setdefault(_titulo_kics(titulo, sin_version), set()).add(ruta))

    if len(ids) < 100:
        raise ValueError(f"formato inesperado: solo {len(ids)} consultas")

    # Solo títulos inequívocos. Si dos páginas comparten nombre dentro de la
    # misma plataforma (p. ej. una variante v2 y una v3 publicadas por separado
    # al quitarles el sufijo), ese nombre no sirve para decidir y se descarta:
    # es preferible el enlace general a uno que lleve a la consulta equivocada.
    unicos = {
        clave: {
            plataforma: {t: next(iter(r)) for t, r in tabla.items() if len(r) == 1}
            for plataforma, tabla in por_plataforma.items()
        }
        for clave, por_plataforma in titulos.items()
    }
    return {"ids": ids, **unicos}


def kics_reference(query_id, query_name="", platform=""):
    """
    Página de la consulta en docs.kics.io: el problema y su solución.

    Por identificador si la documentación lo publica; si no, por nombre de la
    consulta (ver la nota sobre las variantes "(v2)" de OpenAPI arriba).
    """
    indice = _indice("kics_v2", _construir_kics)

    ruta = (indice.get("ids") or {}).get(str(query_id or "").strip().lower())

    if not ruta and query_name:
        plataforma = _plataforma_kics(platform)
        for clave, sin_version in (("exacto", False), ("base", True)):
            por_plataforma = indice.get(clave) or {}
            if plataforma in por_plataforma:
                ambitos = [por_plataforma[plataforma]]
            else:
                ambitos = list(por_plataforma.values())
            nombre = _titulo_kics(query_name, sin_version)
            encontradas = {ambito[nombre] for ambito in ambitos if nombre in ambito}
            if len(encontradas) == 1:
                ruta = encontradas.pop()
                break

    return KICS_BASE + ruta if ruta else KICS_BASE


# ════════════════════════════════════════════════════════════════════════════
# SONARQUBE
# ════════════════════════════════════════════════════════════════════════════

def _issue_publico(regla, estados=None):
    parametros = {"rules": regla, "ps": "1"}
    if estados:
        parametros["issueStatuses"] = estados
    url = f"{SONAR_BASE}/api/issues/search?{urllib.parse.urlencode(parametros)}"
    datos = json.loads(_descargar(url, TIMEOUT_API).decode("utf-8", "replace"))
    issues = datos.get("issues") or []
    return issues[0] if issues and issues[0].get("key") else None


def sonar_reference(rule_key):
    """
    Un issue real de la regla en next.sonarqube.com.

    Muchos issues de la instancia pública son la misma regla en proyectos
    distintos; basta con uno. Se prefiere uno abierto o confirmado, y el filtro
    del enlace se ajusta al estado del issue elegido para que la vista lo
    muestre. Sin issues (security hotspots, reglas externas), la página de la
    regla, que describe el problema y cómo corregirlo.
    """
    regla = str(rule_key or "").strip()
    if not regla:
        return f"{SONAR_BASE}/coding_rules"

    clave = urllib.parse.quote(regla, safe="")
    general = f"{SONAR_BASE}/coding_rules?open={clave}&rule_key={clave}"

    cache = _memoria.get("sonar")
    if cache is None:
        cache = _memoria["sonar"] = _leer_cache("sonar.json") or {}
    if regla in cache:
        return cache[regla]
    if _offline() or "sonar" in _fuentes_caidas:
        return general

    try:
        issue = _issue_publico(regla, "OPEN,CONFIRMED") or _issue_publico(regla)
    except Exception as exc:
        _fuentes_caidas.add("sonar")
        _aviso(f"next.sonarqube.com no respondió ({exc}); los hallazgos de "
               f"SonarQube enlazarán a la página de su regla.")
        return general

    if issue:
        estado = issue.get("issueStatus") or ""
        filtro = ("OPEN%2CCONFIRMED" if estado in ("", "OPEN", "CONFIRMED")
                  else urllib.parse.quote(estado, safe=""))
        url = (f"{SONAR_BASE}/issues?issueStatuses={filtro}"
               f"&open={urllib.parse.quote(issue['key'], safe='')}")
    else:
        url = general

    cache[regla] = url
    _escribir_cache("sonar.json", cache)
    return url

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sm_report_style.py — Base institucional de reportes PDF · Simón Movilidad · Ciberseguridad
===========================================================================================

Módulo compartido por TODOS los generadores de PDF del pipeline DevSecOps.
Centraliza la identidad visual (extraída de "Template SM Ciber.docx") y la
maquetación común, eliminando la duplicación que existía entre los scripts.

Identidad visual (valores exactos del template corporativo):
    Tipografía   : Helvetica Neue (fallback automático a Helvetica)
    Cabecera     : #1C1C1C (negro institucional) con texto #FFFFFF
    Acento       : #00CCAF (turquesa primario) · #5CD2C1 (turquesa claro)
    Texto        : #1F2A36 (azul oscuro) · #666666 (gris secundario)
    Bordes       : #AEAAAA
    Severidades  : #EFB0A8 (crítica) · #F7CFA4 (alta) · #FAE7B5 (media)
                   #CFE7D5 (baja)    · #E8E8E8 (info)
    Marca de agua: escudo Simón centrado, opacidad baja, en todas las páginas
    Pie          : "Confidencial · Página X de Y"

REGLA DE EXTENSIÓN DE CAMPO — RECORTE A 300 CARACTERES
    Todo valor de un hallazgo que supere DETAIL_MAX_CHARS se recorta y termina
    en "...", y su etiqueta pasa a decir "parcial" (p. ej. "Fragmento de código"
    → "Fragmento parcial de código"). Motivo: fragmentos de código, mensajes de
    commit y flujos de ejecución de páginas enteras desbordaban la tabla y
    rompían la lectura del documento. El contenido íntegro sigue disponible en
    el JSON/SARIF nativo que el pipeline adjunta a la misma ejecución.

    Consecuencia técnica útil: con el tope de 300 caracteres ninguna fila de
    tabla puede crecer más que una página, que era el único caso capaz de
    abortar la generación del PDF en reportlab.

Codificación de documentos:
    SM-CYBER-{SIGLAS_REPO}-{MOTOR}-{BUILD_NUMBER}

    Las siglas se derivan de las mayúsculas del nombre del repositorio
    (SimonMobility.Platform.Back.SimonPayment → SMPBSP), de modo que el código
    quepa en el encabezado sin partirse.
"""

import html
import os
import re
from datetime import datetime
from io import BytesIO
from urllib.parse import quote

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.pdfmetrics import registerFontFamily
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    CondPageBreak, HRFlowable, KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer,
    Table, TableStyle,
)

# ════════════════════════════════════════════════════════════════════════════
# PALETA INSTITUCIONAL
# ════════════════════════════════════════════════════════════════════════════

BLACK_HEADER = colors.HexColor("#1C1C1C")     # relleno de fila de encabezado
TURQUOISE = colors.HexColor("#00CCAF")        # Heading 2
TURQUOISE_LIGHT = colors.HexColor("#5CD2C1")  # Heading 3
TURQUOISE_BORDER = colors.HexColor("#3ECAB6") # borde del recuadro de Heading 1
TEXT_DARK = colors.HexColor("#1F2A36")        # Title
TEXT_GRAY = colors.HexColor("#666666")        # Subtitle
BORDER_GRAY = colors.HexColor("#AEAAAA")
TABLE_BORDER = colors.HexColor("#000000")     # w:sz=4 → 0.5 pt, color 000000
WHITE = colors.white

# En el template corporativo NINGUNA celda lleva relleno salvo dos excepciones:
# la fila de encabezado (#1C1C1C) y las celdas que codifican un nivel de riesgo
# (paleta SEV_FILL). No hay bandas alternas ni columnas de etiqueta grises.

# ── Métricas exactas del template (Template SM Ciber.docx) ──────────────────
# Extraídas del XML del documento, no estimadas a ojo.
PAGE_MARGIN_TOP = 75.0      # w:top=1500 twips
PAGE_MARGIN_BOTTOM = 60.0   # w:bottom=1200 twips
PAGE_MARGIN_LEFT = 56.7     # w:left=1134 twips
PAGE_MARGIN_RIGHT = 56.7    # w:right=1134 twips
HEADER_DIST = 35.4          # w:header=708 twips
FOOTER_DIST = 35.4          # w:footer=708 twips

HEADER_LOGO_W = 65.1        # wp:extent cx en header2.xml
HEADER_LOGO_H = 19.2        # wp:extent cy en header2.xml
HEADER_RULE_W = 500.8       # ancho de la línea divisoria del encabezado

WATERMARK_W = 467.3         # v:shape style width en header1.xml
WATERMARK_H = 656.0         # v:shape style height en header1.xml
# gain="19661f" (0.30) + blacklevel="22938f" (0.35) = efecto "decolorado" de Word.
# Su equivalente en reportlab es un alfa bajo sobre la imagen original. El valor
# no se estima a ojo: se mide el gris del escudo en el PDF del template, que es
# #EEEEEE (238). Con el gris de origen #6E6E6E (110) sobre blanco eso da
# 255 - alfa x 145 = 238 --> alfa = 0.12. Con 0.18 el escudo salía en #E5E5E5,
# perceptiblemente más presente que el del template.
WATERMARK_ALPHA = 0.12

# Tamaños y colores medidos sobre el PDF RENDERIZADO del template, no sobre el
# XML: cuando ambos discrepan manda lo que se ve impreso. Diferencias detectadas
# frente al XML — el cuerpo es negro puro (no #1F2A36), el Heading 3 sí va en
# negrita, y el título de portada es de 22 pt (no 28).
FONT_SIZE_BODY = 9.5        # cuerpo y celdas de tabla
FONT_SIZE_H1 = 13.0         # "1. Resumen", "Contenido"
FONT_SIZE_H2 = 11.0         # "2.2 Criterios Estrictos de Exclusión"
FONT_SIZE_H3 = 9.5          # "3.2.1 Núcleos Críticos Transaccionales" (negrita)
FONT_SIZE_TITLE = 22.0      # "REPORTE DE LÍNEAS DE CÓDIGO"
FONT_SIZE_SUBTITLE = 12.0   # "Simon Movilidad - Conteo por servicio y suma total"
FONT_SIZE_COVER_META = 10.0 # "Área de Ciberseguridad"
FONT_SIZE_CAPTION = 8.5     # "Tabla 1 - ..." en itálica
FONT_SIZE_HEADER = 7.6      # texto del encabezado de página
FONT_SIZE_SMALL = 8.5       # tablas densas de hallazgos
TABLE_BORDER_WIDTH = 0.5    # w:sz=4 → 4/8 pt
H1_BORDER_WIDTH = 1.0       # w:sz=8 → 8/8 pt

# Aire alrededor de las tablas: en el template el cuerpo nunca queda pegado a la
# retícula ni al título que sigue.
SPACE_BEFORE_TABLE = 6
SPACE_AFTER_TABLE = 10

# Espacio mínimo que debe quedar en la página para empezar allí una sección.
# Se usa con CondPageBreak en lugar de un PageBreak duro: el salto forzado
# dejaba hojas casi vacías cuando la sección anterior cerraba con una tabla
# corta, y ese hueco era más feo que el corte.
SECTION_MIN_SPACE = 170

# Sitio mínimo para arrancar un título de tabla: el encabezado más unas pocas
# filas. Por debajo de eso se salta de página, de modo que ningún título se
# queda solo al pie sin nada debajo.
TABLE_MIN_SPACE = 95

TEXT_BODY = colors.HexColor("#000000")    # cuerpo, títulos y celdas
CAPTION_GRAY = colors.HexColor("#AEAAAA") # pies de tabla en itálica

SEV_FILL = {
    "CRITICAL": colors.HexColor("#EFB0A8"),
    "HIGH": colors.HexColor("#F7CFA4"),
    "MEDIUM": colors.HexColor("#FAE7B5"),
    "LOW": colors.HexColor("#CFE7D5"),
    "INFO": colors.HexColor("#E8E8E8"),
    "UNKNOWN": colors.HexColor("#E8E8E8"),
}

SEV_TEXT = {
    "CRITICAL": colors.HexColor("#8B1A10"),
    "HIGH": colors.HexColor("#9C4A00"),
    "MEDIUM": colors.HexColor("#7A5C00"),
    "LOW": colors.HexColor("#1E5B33"),
    "INFO": colors.HexColor("#4A4A4A"),
    "UNKNOWN": colors.HexColor("#4A4A4A"),
}

SEV_LABEL_ES = {
    "CRITICAL": "CRÍTICA",
    "HIGH": "ALTA",
    "MEDIUM": "MEDIA",
    "LOW": "BAJA",
    "INFO": "INFORMATIVA",
    "UNKNOWN": "SIN CLASIFICAR",
}

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]

# Tabla CVSSv3 oficial SIMON — idéntica a quality_gate_consolidator.py.
# (umbral_de_bloqueo, rango_cvss, SLA de remediación)
CVSS_TABLE = {
    "CRITICAL": (0, "9.0 – 10.0", "24 horas calendario"),
    "HIGH": (0, "7.0 – 8.9", "7 días calendario"),
    "MEDIUM": (0, "4.0 – 6.9", "30 días calendario"),
    "LOW": (20, "0.1 – 3.9", "90 días calendario"),
    "INFO": (50, "No aplica", "Backlog / mejora continua"),
}

# ════════════════════════════════════════════════════════════════════════════
# TIPOGRAFÍA
# ════════════════════════════════════════════════════════════════════════════

FONT_REGULAR = "Helvetica"
FONT_BOLD = "Helvetica-Bold"
FONT_ITALIC = "Helvetica-Oblique"        # pies de tabla del template
FONT_BOLD_ITALIC = "Helvetica-BoldOblique"
FONT_MONO = "Courier"
FONT_SERIF = "Times-Roman"


def _register_fonts():
    """
    Registra Helvetica Neue y Georgia si están disponibles en el sistema.

    En un agente Jenkins Linux normalmente no lo están: se mantienen entonces
    Helvetica y Times-Roman, que son métricamente equivalentes y vienen
    embebidas en el núcleo del formato PDF. El documento conserva las mismas
    proporciones aunque el trazo difiera ligeramente.
    """
    global FONT_REGULAR, FONT_BOLD, FONT_ITALIC, FONT_BOLD_ITALIC

    # (regular, bold, italic, bold-italic)
    sans = [
        ("/usr/share/fonts/truetype/HelveticaNeue.ttf",
         "/usr/share/fonts/truetype/HelveticaNeue-Bold.ttf",
         "/usr/share/fonts/truetype/HelveticaNeue-Italic.ttf",
         "/usr/share/fonts/truetype/HelveticaNeue-BoldItalic.ttf"),
        ("C:/Windows/Fonts/HelveticaNeue.ttf",
         "C:/Windows/Fonts/HelveticaNeue-Bold.ttf",
         "C:/Windows/Fonts/HelveticaNeue-Italic.ttf",
         "C:/Windows/Fonts/HelveticaNeue-BoldItalic.ttf"),
    ]
    for regular, bold, italic, bolditalic in sans:
        try:
            if not (os.path.exists(regular) and os.path.exists(bold)):
                continue
            pdfmetrics.registerFont(TTFont("HelveticaNeue", regular))
            pdfmetrics.registerFont(TTFont("HelveticaNeue-Bold", bold))
            FONT_REGULAR = "HelveticaNeue"
            FONT_BOLD = "HelveticaNeue-Bold"
            if os.path.exists(italic):
                pdfmetrics.registerFont(TTFont("HelveticaNeue-Italic", italic))
                FONT_ITALIC = "HelveticaNeue-Italic"
            if os.path.exists(bolditalic):
                pdfmetrics.registerFont(TTFont("HelveticaNeue-BoldItalic", bolditalic))
                FONT_BOLD_ITALIC = "HelveticaNeue-BoldItalic"
            # Registrar la familia permite que <b> e <i> dentro de un Paragraph
            # elijan el corte correcto en lugar de simular el grosor.
            registerFontFamily(
                "HelveticaNeue", normal=FONT_REGULAR, bold=FONT_BOLD,
                italic=FONT_ITALIC, boldItalic=FONT_BOLD_ITALIC,
            )
            break
        except Exception:
            continue


_register_fonts()


# ════════════════════════════════════════════════════════════════════════════
# UTILIDADES DE TEXTO — SIN TRUNCAMIENTO
# ════════════════════════════════════════════════════════════════════════════

_URL_RE = re.compile(r"(https?://[^\s<>\"')\]]+)")


def esc(value) -> str:
    """Escapa texto para uso seguro dentro de un Paragraph de reportlab."""
    if value is None:
        return ""
    return html.escape(str(value), quote=False)


def linkify(value) -> str:
    """
    Escapa el texto y convierte las URLs en hipervínculos azules clicables.
    Los enlaces se conservan COMPLETOS — nunca se acortan.
    """
    if value is None:
        return ""
    text = esc(value)

    def _replace(match):
        url = match.group(1)
        return f'<link href="{url}" color="#0563C1"><u>{url}</u></link>'

    return _URL_RE.sub(_replace, text)


# Longitud máxima de cualquier valor impreso en una celda del reporte.
#
# Los motores devuelven campos de extensión ilimitada: Checkov adjunta el
# Dockerfile completo como "fragmento de código", Gitleaks el mensaje íntegro
# del commit y SonarQube el flujo de ejecución de una función entera. Impresos
# tal cual desbordaban la tabla y volvían ilegible el documento.
DETAIL_MAX_CHARS = 300

# Marca visible de recorte. Se escribe con tres puntos ASCII y no con el
# carácter "…" para que se vea igual con Helvetica y con Helvetica Neue TTF.
ELLIPSIS = "..."


# Tamaño de bloque al trocear texto para el anexo. El corte se hace SIEMPRE en
# frontera de línea o de espacio: no parte palabras ni pierde un solo carácter.
# Un `Paragraph` único de decenas de miles de caracteres se compone, pero es
# lento y difícil de paginar bien; troceado fluye igual y sale mucho más rápido.
CHUNK_SIZE = 2500


def split_long_text(value, chunk_size=CHUNK_SIZE):
    """Trocea texto extenso SIN perder contenido: la concatenación es exacta."""
    text = str(value or "")
    if len(text) <= chunk_size:
        return [text] if text else []

    chunks = []
    remaining = text
    while len(remaining) > chunk_size:
        window = remaining[:chunk_size]
        cut = window.rfind("\n")
        if cut < chunk_size // 2:
            cut = window.rfind(" ")
        if cut < chunk_size // 2:
            cut = chunk_size
        chunks.append(remaining[:cut])
        remaining = remaining[cut:]
    if remaining:
        chunks.append(remaining)
    return chunks


def clip_text(value, limit=DETAIL_MAX_CHARS):
    """
    Recorta un valor a `limit` caracteres marcando el corte con "...".

    Devuelve (texto, fue_recortado) para que quien lo llame pueda además
    renombrar la etiqueta del campo a su variante "parcial".
    """
    text = str(value if value is not None else "")
    if len(text) <= limit:
        return text, False
    return text[:limit].rstrip() + ELLIPSIS, True


# Preposición sobre la que se inserta "parcial" dentro de una etiqueta.
_PREP_RE = re.compile(r"\s+(?:de|del|en)\s+")


def partial_label(label) -> str:
    """
    Variante "parcial" de la etiqueta de un campo recortado.

        "Fragmento de código"  → "Fragmento parcial de código"
        "Mensaje del commit"   → "Mensaje parcial del commit"
        "Referencias"          → "Referencias parciales"
        "Descripción"          → "Descripción parcial"
    """
    text = str(label or "").strip()
    if not text:
        return "Contenido parcial"

    match = _PREP_RE.search(text)
    if match:
        return f"{text[:match.start()]} parcial{text[match.start():]}"

    # Sin preposición: concuerda en número con la última palabra de la etiqueta.
    return f"{text} parciales" if text.rstrip(")").endswith("s") else f"{text} parcial"


# Raíces donde el Jenkinsfile deja el código dentro de cada contenedor. Los
# motores que corren en Docker reportan sus rutas respecto de estas raíces
# ("/scan/src/main.go"), y KICS incluso en forma relativa ("../../scan/docs/x").
# Sin normalizar, el reporte entrega al desarrollador rutas que no existen en su
# repositorio y que no puede abrir ni buscar.
CONTAINER_SCAN_ROOTS = ("/scan", "/workspace/src", "/tmp/src", "/src")

# Claves de un hallazgo que contienen rutas de archivo.
PATH_KEYS = ("file", "location", "target", "file_path", "caller_file")


def normalize_path(value) -> str:
    """Traduce una ruta del contenedor a la ruta real dentro del repositorio."""
    text = str(value or "").replace("\\", "/")
    if not text:
        return text

    # "../../scan/docs/x" → "/scan/docs/x"
    text = re.sub(r"^(?:\.\./)+", "/", text)

    for root in CONTAINER_SCAN_ROOTS:
        if text == root:
            return "."
        if text.startswith(root + "/"):
            return text[len(root) + 1:]

    # Checkov emite "/Dockerfile" relativo a la raíz escaneada.
    return text[1:] if text.startswith("/") else text


def normalize_severity(raw) -> str:
    """Normaliza cualquier etiqueta de severidad nativa a la escala institucional."""
    if raw is None:
        return "UNKNOWN"

    value = str(raw).strip().upper()

    mapping = {
        "CRITICAL": "CRITICAL", "CRITICO": "CRITICAL", "CRÍTICO": "CRITICAL",
        "CRITICA": "CRITICAL", "CRÍTICA": "CRITICAL", "BLOCKER": "CRITICAL",
        "ERROR": "HIGH", "HIGH": "HIGH", "ALTA": "HIGH", "ALTO": "HIGH",
        "MAJOR": "HIGH",
        "WARNING": "MEDIUM", "MEDIUM": "MEDIUM", "MEDIA": "MEDIUM",
        "MEDIO": "MEDIUM", "MODERATE": "MEDIUM",
        "LOW": "LOW", "BAJA": "LOW", "BAJO": "LOW", "MINOR": "LOW",
        "NOTE": "LOW", "STYLE": "LOW",
        "INFO": "INFO", "INFORMATIONAL": "INFO", "INFORMATIVA": "INFO",
        "NONE": "INFO",
    }
    return mapping.get(value, "UNKNOWN")


def cvss_to_severity(score) -> str:
    """Convierte un score CVSS numérico a la escala institucional."""
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "UNKNOWN"

    if value >= 9.0:
        return "CRITICAL"
    if value >= 7.0:
        return "HIGH"
    if value >= 4.0:
        return "MEDIUM"
    if value > 0:
        return "LOW"
    return "INFO"


MESES_ES = [
    "enero", "febrero", "marzo", "abril", "mayo", "junio",
    "julio", "agosto", "septiembre", "octubre", "noviembre", "diciembre",
]


def fecha_larga(dt) -> str:
    """Fecha en español sin depender del locale del agente Jenkins."""
    return (f"{dt.day} de {MESES_ES[dt.month - 1]} de {dt.year} · "
            f"{dt.strftime('%H:%M')}")


def mes_anio(dt) -> str:
    """"Septiembre de 2026" — línea de fecha de la portada del template."""
    mes = MESES_ES[dt.month - 1]
    return f"{mes.capitalize()} de {dt.year}"


def abbreviate_repo(repo_name: str) -> str:
    """
    Reduce el nombre del repositorio a las siglas que van en el código del
    documento, tomando las MAYÚSCULAS que el propio nombre ya trae.

        SimonMobility.Platform.Back.SimonPayment → SMPBSP
        BI.DataEngineering-RefactorBulk          → BIDERB
        AppCorto                                 → AC

    Reglas por palabra (separadores: punto, guion, guion bajo, espacio, barra):
      · CamelCase              → una letra por cada mayúscula (DataEngineering → DE)
      · palabra ya en mayúsculas → se conserva hasta 4 letras (BI → BI)
      · palabra en minúsculas  → su inicial (payment → P)

    Un nombre íntegramente en minúsculas y de una sola palabra no tiene siglas
    posibles: en ese caso se usan sus primeras cuatro letras.
    """
    raw = str(repo_name or "").strip()
    if not raw:
        return "REPO"

    palabras = [w for w in re.split(r"[^0-9A-Za-z]+", raw) if w]
    siglas = ""
    for palabra in palabras:
        mayusculas = "".join(ch for ch in palabra if ch.isupper())
        if palabra.isupper():
            siglas += palabra[:4]
        elif mayusculas:
            siglas += mayusculas
        else:
            siglas += palabra[0].upper()

    if len(siglas) < 2:
        siglas = re.sub(r"[^0-9A-Za-z]", "", raw)[:4].upper()

    return (siglas[:12] or "REPO").upper()


def build_run_code(repo_name: str, build_number: str) -> str:
    """
    Código de la EJECUCIÓN, sin motor:

        CYBER-{SIGLAS_REPO}-{BUILD_NUMBER}

    Es el que nombra las carpetas y los archivos del artefacto, donde tiene que
    valer lo mismo para los ocho motores (la carpeta raíz no puede llevar el
    nombre de uno solo de ellos).
    """
    build = re.sub(r"\s+", "", str(build_number or "0"))
    return f"CYBER-{abbreviate_repo(repo_name)}-{build}".upper()


def details_html_filename(repo_name: str, build_number: str) -> str:
    """Nombre del HTML de detalle completo, hermano de los PDF."""
    return (f"{repo_name}_Specific_Details_"
            f"{build_run_code(repo_name, build_number)}.html")


def finding_anchor(tool_key: str, index: int) -> str:
    """
    Ancla de un hallazgo dentro del HTML de detalle.

    El índice es la posición del hallazgo en el orden por severidad de su
    herramienta — el mismo que numera la sección 5 del PDF. Ambos lados lo
    derivan de `_sorted_findings()`, así que el enlace del PDF y la sección del
    HTML no pueden desalinearse.
    """
    return f"{str(tool_key).upper()}-{index}"


def annex_anchor(tool_key: str, index: int) -> str:
    """
    Destino del "Ver más" DENTRO del propio PDF (sección 6, el anexo).

    Por qué el enlace no sale del PDF: un URI sin esquema ("archivo.html#x")
    no es una ruta relativa para un navegador, es un nombre de host. Chrome lo
    resuelve como http://archivo.html/ y responde DNS_PROBE_FINISHED_NXDOMAIN.
    Acrobat sí lo resolvería contra la carpeta del documento, pero el
    comportamiento depende del visor y del origen (artefacto de Jenkins, disco
    local, Drive), así que no hay forma de hacerlo universal.

    Un salto interno, en cambio, se resuelve al construir el PDF y lo soportan
    todos los visores. Funciona igual descargado, dentro de un ZIP, servido por
    Jenkins o previsualizado en Drive, y sin conexión.
    """
    return f"ANEXO-{str(tool_key).upper()}-{index}"


def build_doc_code(repo_name: str, tool: str, build_number: str) -> str:
    """
    Código institucional del DOCUMENTO, siempre en mayúsculas:

        CYBER-{SIGLAS_REPO}-{MOTOR}-{BUILD_NUMBER}

    Las siglas del repositorio van DENTRO del código: eso garantiza unicidad
    entre tareas de Jenkins distintas aunque ambas vayan por su build #1, y a la
    vez mantiene el código corto para que quepa en una línea del encabezado.
    El nombre completo del repositorio queda registrado en la tabla de
    identificación del análisis, de modo que la correspondencia es trazable.
    """
    build = re.sub(r"\s+", "", str(build_number or "0"))
    return f"CYBER-{abbreviate_repo(repo_name)}-{str(tool).upper()}-{build}".upper()


# ════════════════════════════════════════════════════════════════════════════
# CANVAS CON NUMERACIÓN "PÁGINA X DE N"
# ════════════════════════════════════════════════════════════════════════════

# El pie del template dice "Página X de N", y reportlab no conoce N mientras
# compone. Aquí NO se usa el truco habitual de acumular el estado de cada página
# y reemitirlas al guardar: ese canvas nunca llega a cerrar una página durante la
# composición, así que TODOS los destinos con nombre quedan ligados a la página
# 1 — y con ellos los "Ver más" del anexo, que saltaban a la portada.
#
# En su lugar se construye el documento dos veces con el canvas normal: la
# primera solo para contar páginas y la segunda ya con el total en el pie. El
# contenido es determinista (la fecha se fija al instanciar), así que ambas
# pasadas paginan idéntico y los enlaces internos se resuelven bien.


# ════════════════════════════════════════════════════════════════════════════
# BASE DE REPORTE
# ════════════════════════════════════════════════════════════════════════════

class SMReportBase:
    """
    Clase base de todos los reportes PDF de Ciberseguridad Simón.

    Aporta: portada, cabecera/pie con marca de agua, tabla de metadatos del
    escaneo (repo, rama, commit, código del documento), resumen ejecutivo,
    distribución por severidad con porcentajes, tabla CVSSv3 con SLA y los
    bloques de hallazgo detallados — todos SIN truncamiento de contenido.

    Cada generador concreto implementa:
        TOOL_KEY / TOOL_NAME / TOOL_CATEGORY   metadatos de la herramienta
        load()                                  parsea su JSON nativo
        findings_columns()                      encabezados de su tabla resumen
        finding_row(finding)                    fila resumen de un hallazgo
        finding_detail_blocks(finding)          bloques detallados del hallazgo
    """

    TOOL_KEY = "generic"
    TOOL_NAME = "Herramienta"
    TOOL_CATEGORY = "Análisis de seguridad"
    TOOL_DESCRIPTION = ""

    # Homologación de severidad específica de la herramienta.
    #
    # Debe reproducir EXACTAMENTE el mapeo del workflow gemelo en GitHub Actions
    # (pipelines-centrales/.github/workflows/sec-*.yml). Si los dos motores
    # homologan distinto, el mismo hallazgo produce veredictos diferentes en cada
    # pipeline y dejan de ser gemelos. Vacío = se usa la homologación genérica.
    SEVERITY_MAP = {}

    # Anchos relativos de la tabla resumen de hallazgos (deben sumar 1.0)
    SUMMARY_COL_RATIOS = (0.15, 0.21, 0.28, 0.36)

    # Ancho mínimo de la primera columna (severidad) como fracción del ancho
    # útil. 0.15 × 6,5" = 0,975" = 70,2 pt; descontado el relleno lateral quedan
    # 64,2 pt, frente a los 60,0 pt que mide "SIN CLASIFICAR", la etiqueta más
    # larga de la escala. Ninguna severidad parte de renglón.
    SEV_COL_RATIO = 0.15

    def __init__(self, json_path, pdf_path, repo_name="", branch_name="",
                 build_number="0", commit_sha="", repo_url="",
                 logo_filename="Header_Simon.png",
                 watermark_filename="Escudo_Simon_Watermark.png"):
        self.json_path = json_path
        self.pdf_path = pdf_path
        self.repo_name = repo_name or "Repositorio"
        self.branch_name = branch_name or "N/D"
        self.build_number = str(build_number or "0")
        self.commit_sha = commit_sha or ""
        self.repo_url = repo_url or ""

        script_dir = os.path.dirname(os.path.abspath(__file__))
        self.logo_path = os.path.join(script_dir, logo_filename)
        self.watermark_path = os.path.join(script_dir, watermark_filename)

        self.doc_code = build_doc_code(self.repo_name, self.TOOL_KEY, self.build_number)
        self.run_code = build_run_code(self.repo_name, self.build_number)
        self.scan_date = datetime.now()

        # HTML hermano, en la MISMA carpeta que los PDF. El enlace "Ver más" es
        # relativo a propósito: quien descargue solo {REPO}_Reports_{CODE}/ se
        # lleva los ocho PDF y el HTML juntos, y los enlaces siguen abriendo.
        self.details_html = details_html_filename(self.repo_name, self.build_number)

        # Ancla del hallazgo que se está maquetando. La fija el propio flujo de
        # composición para que `cell()` sepa a qué sección del HTML enlazar
        # cuando le toque recortar un valor; fuera de un hallazgo va vacía y
        # entonces no se emite ningún enlace.
        self._current_anchor = ""
        self._annex_cache = None
        self.total_pages = 0

        self.findings = []
        self.raw = None
        self.extra_stats = {}
        self.load_error = ""

        self.styles = getSampleStyleSheet()
        self._setup_styles()

    # ── Estilos ────────────────────────────────────────────────────────────

    def _setup_styles(self):
        add = self.styles.add

        # Cada estilo reproduce una fuente, tamaño y color medidos sobre el PDF
        # del template corporativo. La familia se registra completa para que
        # <b> e <i> dentro de un Paragraph tomen el corte real de la tipografía.
        add(ParagraphStyle(
            name="SMCover", fontName=FONT_BOLD, fontSize=FONT_SIZE_TITLE,
            leading=FONT_SIZE_TITLE * 1.2, textColor=TEXT_BODY,
            alignment=TA_CENTER, spaceAfter=8,
        ))
        add(ParagraphStyle(
            name="SMCoverSub", fontName=FONT_REGULAR, fontSize=FONT_SIZE_SUBTITLE,
            leading=FONT_SIZE_SUBTITLE * 1.3, textColor=TEXT_BODY,
            alignment=TA_CENTER, spaceAfter=10,
        ))
        # "Área de Ciberseguridad" — 10 pt bold, interlineado 1,6 (line 480 tw).
        add(ParagraphStyle(
            name="SMCoverMeta", fontName=FONT_BOLD, fontSize=FONT_SIZE_COVER_META,
            leading=FONT_SIZE_COVER_META * 1.6, textColor=TEXT_BODY,
            alignment=TA_CENTER, spaceAfter=4,
        ))
        # Resto de metadatos de portada — 10 pt regular, interlineado 1,5.
        add(ParagraphStyle(
            name="SMCoverInfo", fontName=FONT_REGULAR, fontSize=FONT_SIZE_COVER_META,
            leading=FONT_SIZE_COVER_META * 1.5, textColor=TEXT_BODY,
            alignment=TA_CENTER, spaceAfter=4,
        ))
        # Heading 1: recuadro completo turquesa #3ECAB6 a 1 pt.
        # El espacio anterior es amplio a propósito: en el template el cuerpo
        # nunca queda pegado al recuadro del título que le sigue.
        # borderRadius=0: en el template el recuadro del Heading 1 es un borde
        # `single` de Word, con esquinas rectas. Redondearlas lo delataba como
        # generado por otra herramienta.
        add(ParagraphStyle(
            name="SMH1", fontName=FONT_BOLD, fontSize=FONT_SIZE_H1,
            leading=FONT_SIZE_H1 * 1.3, textColor=TEXT_BODY,
            spaceBefore=20, spaceAfter=13,
            borderColor=TURQUOISE_BORDER, borderWidth=H1_BORDER_WIDTH,
            borderPadding=7, borderRadius=0,
            keepWithNext=1,
        ))
        # keepWithNext en los tres niveles de título: sin él, un encabezado que
        # cae al final de la página se queda solo y su tabla aparece en la
        # siguiente, que es justo lo que hacía "Secretos por estado en el
        # proyecto". El título viaja siempre con lo que introduce.
        add(ParagraphStyle(
            name="SMH2", fontName=FONT_BOLD, fontSize=FONT_SIZE_H2,
            leading=FONT_SIZE_H2 * 1.35, textColor=TURQUOISE,
            spaceBefore=16, spaceAfter=7, keepWithNext=1,
        ))
        # En el PDF del template el Heading 3 SÍ va en negrita, aunque el XML
        # del estilo diga lo contrario. Manda lo impreso.
        add(ParagraphStyle(
            name="SMH3", fontName=FONT_BOLD, fontSize=FONT_SIZE_H3,
            leading=FONT_SIZE_H3 * 1.35, textColor=TURQUOISE_LIGHT,
            spaceBefore=10, spaceAfter=4, keepWithNext=1,
        ))
        add(ParagraphStyle(
            name="SMBody", fontName=FONT_REGULAR, fontSize=FONT_SIZE_BODY,
            leading=FONT_SIZE_BODY * 1.38, textColor=TEXT_BODY,
            alignment=TA_JUSTIFY, spaceAfter=6,
        ))
        # Pie de tabla en itálica gris, como "Tabla 1 - ..." en el template.
        add(ParagraphStyle(
            name="SMCaption", fontName=FONT_ITALIC, fontSize=FONT_SIZE_CAPTION,
            leading=FONT_SIZE_CAPTION * 1.35, textColor=CAPTION_GRAY,
            alignment=TA_LEFT, spaceBefore=3, spaceAfter=9,
        ))
        add(ParagraphStyle(
            name="SMCell", fontName=FONT_REGULAR, fontSize=FONT_SIZE_BODY,
            leading=FONT_SIZE_BODY * 1.25, textColor=TEXT_BODY,
            alignment=TA_LEFT,
        ))
        add(ParagraphStyle(
            name="SMCellHead", fontName=FONT_BOLD, fontSize=FONT_SIZE_BODY,
            leading=FONT_SIZE_BODY * 1.25, textColor=WHITE, alignment=TA_LEFT,
        ))
        # Tablas densas de hallazgos: mismo estilo, cuerpo reducido para que
        # quepan las columnas sin recortar contenido.
        add(ParagraphStyle(
            name="SMCellDense", fontName=FONT_REGULAR, fontSize=FONT_SIZE_SMALL,
            leading=FONT_SIZE_SMALL * 1.25, textColor=TEXT_BODY,
            alignment=TA_LEFT,
        ))
        # Cuerpo mínimo, para la única tabla de nueve columnas del pipeline
        # (cobertura por herramienta en el reporte consolidado).
        add(ParagraphStyle(
            name="SMCellMicro", fontName=FONT_REGULAR, fontSize=FONT_SIZE_HEADER,
            leading=FONT_SIZE_HEADER * 1.3, textColor=TEXT_BODY,
            alignment=TA_LEFT,
        ))
        # Variante centrada: en el template las columnas numéricas van centradas.
        # Debe ser un estilo propio porque el ALIGN de TableStyle no afecta al
        # contenido de un Paragraph, solo al de una cadena suelta.
        add(ParagraphStyle(
            name="SMCellMicroNum", parent=self.styles["SMCellMicro"],
            alignment=TA_CENTER,
        ))
        # Etiqueta de severidad dentro de una tabla densa. Va un punto más
        # pequeña y con interlineado justo para que "INFORMATIVA" o "SIN
        # CLASIFICAR" quepan en un solo renglón de la columna de severidad.
        add(ParagraphStyle(
            name="SMCellSev", fontName=FONT_BOLD, fontSize=FONT_SIZE_SMALL - 1.0,
            leading=(FONT_SIZE_SMALL - 1.0) * 1.2, textColor=TEXT_BODY,
            alignment=TA_LEFT,
        ))
        add(ParagraphStyle(
            name="SMMono", fontName=FONT_MONO, fontSize=FONT_SIZE_SMALL - 0.5,
            leading=FONT_SIZE_SMALL * 1.25, textColor=TEXT_BODY,
            alignment=TA_LEFT,
        ))
        add(ParagraphStyle(
            name="SMToc", fontName=FONT_REGULAR, fontSize=FONT_SIZE_BODY,
            leading=FONT_SIZE_BODY * 1.55, textColor=TEXT_BODY, leftIndent=12,
        ))

    # ── Cabecera, pie y marca de agua ──────────────────────────────────────

    def _draw_page_furniture(self, canvas, doc):
        """
        Encabezado, pie y marca de agua replicando el template corporativo.

        Medidas tomadas del XML de "Template SM Ciber.docx":
        marca de agua 467.3 × 656 pt centrada, logo de encabezado 65.1 × 19.2 pt,
        regla divisoria de 500.8 pt y pie "Confidencial · Página X".
        """
        canvas.saveState()
        width, height = letter

        # ── Marca de agua ───────────────────────────────────────────────────
        # En el template es una forma VML centrada respecto de los márgenes,
        # con el efecto "decolorado" de Word (gain 0.30 / blacklevel 0.35).
        if os.path.exists(self.watermark_path):
            try:
                canvas.saveState()
                canvas.setFillAlpha(WATERMARK_ALPHA)
                canvas.setStrokeAlpha(WATERMARK_ALPHA)
                canvas.drawImage(
                    self.watermark_path,
                    (width - WATERMARK_W) / 2.0,
                    (height - WATERMARK_H) / 2.0,
                    width=WATERMARK_W, height=WATERMARK_H,
                    preserveAspectRatio=True, mask="auto",
                )
                canvas.restoreState()
            except Exception:
                pass

        left = PAGE_MARGIN_LEFT
        right = width - PAGE_MARGIN_RIGHT
        header_top = height - HEADER_DIST

        self._draw_footer(canvas)

        # ── Logo de encabezado ──────────────────────────────────────────────
        # Va en TODAS las páginas, portada incluida: así es en el template.
        if os.path.exists(self.logo_path):
            try:
                canvas.drawImage(
                    self.logo_path,
                    left, header_top - HEADER_LOGO_H,
                    width=HEADER_LOGO_W, height=HEADER_LOGO_H,
                    preserveAspectRatio=True, mask="auto",
                )
            except Exception:
                pass

        # ── Identificación del documento (alineada a la derecha) ────────────
        # Dos líneas breves: repositorio/fecha y código del documento. No se
        # repite aquí el nombre del motor — el código ya lo lleva — ni la
        # clasificación, que va en el pie de todas las páginas.
        canvas.setFont(FONT_REGULAR, FONT_SIZE_HEADER)
        canvas.setFillColor(TEXT_BODY)
        line_h = FONT_SIZE_HEADER * 1.3
        canvas.drawRightString(
            right, header_top - line_h,
            f"{self.repo_name} · Ciberseguridad · "
            f"{self.scan_date.strftime('%d/%m/%Y')}",
        )
        canvas.drawRightString(right, header_top - line_h * 2, self.doc_code)

        # ── Regla divisoria del encabezado ──────────────────────────────────
        # #3ECAB6 a 1 pt, igual que el `a:ln w=12700` del template. Antes iba en
        # #00CCAF a 1,25 pt: un turquesa más saturado y un trazo más grueso que
        # el del documento corporativo.
        rule_y = header_top - line_h * 2 - 7
        canvas.setStrokeColor(TURQUOISE_BORDER)
        canvas.setLineWidth(1.0)
        canvas.line(left, rule_y, right, rule_y)

        canvas.restoreState()

    def _draw_footer(self, canv):
        """
        "Confidencial · Página X de N". En la pasada de conteo `total_pages`
        vale 0 y ese PDF se descarta; la pasada definitiva ya lleva el total.
        """
        width, _ = letter
        canv.saveState()
        canv.setFont(FONT_REGULAR, FONT_SIZE_HEADER)
        canv.setFillColor(TEXT_BODY)
        canv.drawCentredString(
            width / 2.0, FOOTER_DIST - 8,
            f"Confidencial · Página {canv.getPageNumber()} de {self.total_pages}",
        )
        canv.restoreState()

    # ── Bloques reutilizables ──────────────────────────────────────────────

    def _table_style(self, header_rows=1, body_font_size=8):
        """
        Retícula del template: bordes negros de 0,5 pt, encabezado #1C1C1C con
        texto blanco y CUERPO TRANSPARENTE. Ninguna banda alterna: en el
        template la única celda con relleno, además del encabezado, es la que
        codifica un nivel de riesgo.
        """
        return TableStyle([
            ("BACKGROUND", (0, 0), (-1, header_rows - 1), BLACK_HEADER),
            ("TEXTCOLOR", (0, 0), (-1, header_rows - 1), WHITE),
            ("FONTNAME", (0, 0), (-1, header_rows - 1), FONT_BOLD),
            ("FONTSIZE", (0, 0), (-1, -1), body_font_size),
            ("FONTNAME", (0, header_rows), (-1, -1), FONT_REGULAR),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), TABLE_BORDER_WIDTH, TABLE_BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ])

    def _head_cells(self, labels, dense=False):
        style = self.styles["SMCellHead"]
        if dense:
            style = ParagraphStyle("SMCellHeadDense", parent=style,
                                   fontSize=FONT_SIZE_SMALL,
                                   leading=FONT_SIZE_SMALL * 1.25)
        return [Paragraph(f"<b>{esc(l)}</b>", style) for l in labels]

    def ver_mas(self, anchor=None):
        """
        Enlace "Ver más" al anexo de este mismo PDF (ver `annex_anchor`).

        Solo se emite donde hubo recorte: es la salida al contenido íntegro, no
        un adorno.
        """
        anchor = self._current_anchor if anchor is None else anchor
        if not anchor:
            return ""
        return f' <link href="#{anchor}" color="#0563C1"><u>Ver más</u></link>'

    def cell(self, value, mono=False, dense=False, micro=False):
        """
        Celda de tabla. El texto se envuelve y, si supera DETAIL_MAX_CHARS, se
        recorta terminando en "..." seguido del enlace "Ver más" al HTML de
        detalle (regla de extensión de campo del módulo).
        """
        if mono:
            style = self.styles["SMMono"]
        elif micro:
            style = self.styles["SMCellMicro"]
        elif dense:
            style = self.styles["SMCellDense"]
        else:
            style = self.styles["SMCell"]
        texto, recortado = clip_text(value)
        markup = linkify(texto)
        if recortado:
            markup += self.ver_mas()
        return Paragraph(markup, style)

    def sev_cell(self, severity, dense=False):
        sev = self.sev(severity)
        style = self.styles["SMCellSev" if dense else "SMCell"]
        return Paragraph(
            f'<b><font color="#{SEV_TEXT[sev].hexval()[2:]}">{SEV_LABEL_ES[sev]}</font></b>',
            style,
        )

    def caption(self, text):
        """Pie de tabla en itálica gris, como los del template corporativo."""
        return Paragraph(esc(text), self.styles["SMCaption"])

    @staticmethod
    def spaced(table, before=SPACE_BEFORE_TABLE, after=SPACE_AFTER_TABLE):
        """
        Aire alrededor de una tabla, puesto en la tabla y no en un `Spacer`
        aparte. Con un Spacer de por medio, el `keepWithNext` del título lo
        ataría al espaciador en vez de a la tabla y el encabezado seguiría
        quedándose solo al pie de la página.
        """
        table.spaceBefore = before
        table.spaceAfter = after
        return table

    # ── Portada y metadatos ────────────────────────────────────────────────

    def cover(self):
        """
        Portada exclusiva, con la misma composición del template corporativo:
        dos líneas de texto, regla turquesa y tres líneas de metadatos. La tabla
        de identificación y el índice pasan a la hoja siguiente.
        """
        el = [
            Spacer(1, 2.1 * inch),
            Paragraph("REPORTE DE ANÁLISIS DE SEGURIDAD", self.styles["SMCover"]),
            Paragraph(esc(self.cover_subtitle()), self.styles["SMCoverSub"]),
            Spacer(1, 0.10 * inch),
            HRFlowable(width=HEADER_RULE_W, thickness=1.0, color=TURQUOISE_BORDER,
                       hAlign="CENTER", spaceBefore=0, spaceAfter=0),
            Spacer(1, 0.34 * inch),
            Paragraph(
                f"{esc(self.repo_name)} &nbsp;·&nbsp; rama {esc(self.branch_name)}",
                self.styles["SMCoverInfo"],
            ),
            Paragraph("Área de Ciberseguridad", self.styles["SMCoverMeta"]),
            Paragraph(esc(mes_anio(self.scan_date)), self.styles["SMCoverInfo"]),
            PageBreak(),
        ]

        # Hoja 2: identificación del análisis e índice.
        el.append(self.metadata_table())
        el.append(self.caption(
            f"Tabla 1 — Identificación del análisis · {self.doc_code}"
        ))
        el.append(Spacer(1, 0.30 * inch))
        el.append(self.toc())
        el.append(PageBreak())
        return el

    def cover_subtitle(self):
        """Segunda línea de la portada. El consolidado la sobrescribe."""
        return f"{self.TOOL_NAME} · {self.TOOL_CATEGORY}"

    def metadata_table(self):
        rows = [
            self._head_cells(["Campo", "Detalle"]),
            [self.cell("Aplicación / Repositorio"), self.cell(self.repo_name)],
            [self.cell("Rama analizada"), self.cell(self.branch_name)],
            [self.cell("URL del repositorio"), self.cell(self.repo_url or "No informada")],
            [self.cell("Herramienta"), self.cell(f"{self.TOOL_NAME} — {self.TOOL_CATEGORY}")],
            [self.cell("Fecha de escaneo"), self.cell(fecha_larga(self.scan_date))],
            [self.cell("Código del documento"), self.cell(self.doc_code, mono=True)],
            [self.cell("Ejecución Jenkins"), self.cell(f"Build #{self.build_number}")],
            [self.cell("Clasificación"), self.cell("Confidencial")],
        ]
        t = Table(rows, colWidths=[2.1 * inch, 4.4 * inch], repeatRows=1)
        t.setStyle(self._table_style())
        return t

    def toc_entries(self):
        return [
            "1. Resumen",
            "2. Distribución por severidad y criticidad",
            "3. Umbrales CVSSv3 y acuerdos de nivel de servicio",
            f"4. Hallazgos consolidados ({self.TOOL_NAME})",
            "5. Detalle completo de hallazgos",
            "6. Anexo — contenido completo de los campos recortados",
        ]

    def toc(self):
        el = [Paragraph("Contenido", self.styles["SMH1"])]
        for line in self.toc_entries():
            el.append(Paragraph(esc(line), self.styles["SMToc"]))
        return KeepTogether(el)

    # ── Estadística ────────────────────────────────────────────────────────

    def sev(self, raw):
        """Homologa una severidad aplicando primero el mapeo de la herramienta."""
        if self.SEVERITY_MAP:
            key = str(raw or "").strip().upper()
            if key in self.SEVERITY_MAP:
                return self.SEVERITY_MAP[key]
        return normalize_severity(raw)

    def severity_counts(self):
        counts = {sev: 0 for sev in SEV_ORDER}
        for f in self.findings:
            counts[self.sev(f.get("severity"))] += 1
        return counts

    def is_blocked(self):
        """Aplica la tabla CVSSv3 institucional sobre los hallazgos del reporte."""
        counts = self.severity_counts()
        reasons = []
        for sev, (threshold, _, _) in CVSS_TABLE.items():
            if counts.get(sev, 0) > threshold:
                reasons.append(f"{counts[sev]} {SEV_LABEL_ES[sev].lower()}")
        return bool(reasons), reasons

    def executive_summary(self, extra_paragraphs=None):
        el = [Paragraph("1. Resumen", self.styles["SMH1"])]
        counts = self.severity_counts()
        total = len(self.findings)
        blocked, reasons = self.is_blocked()

        if self.load_error:
            estado = '<font color="#8B1A10"><b>NO EVALUADO</b></font>'
            detalle = (
                f"No fue posible procesar la salida de {esc(self.TOOL_NAME)}: "
                f"{esc(self.load_error)}. El resultado no puede considerarse evidencia "
                f"de ausencia de hallazgos."
            )
        elif total == 0:
            estado = '<font color="#1E5B33"><b>APROBADO</b></font>'
            detalle = (
                f"{esc(self.TOOL_NAME)} completó el análisis sobre el repositorio "
                f"<b>{esc(self.repo_name)}</b> (rama <b>{esc(self.branch_name)}</b>) "
                f"sin registrar hallazgos. El artefacto cumple los umbrales definidos "
                f"en la tabla CVSSv3 institucional."
            )
        elif blocked:
            estado = '<font color="#8B1A10"><b>NO APROBADO</b></font>'
            detalle = (
                f"Se identificaron <b>{total}</b> hallazgos en el repositorio "
                f"<b>{esc(self.repo_name)}</b> (rama <b>{esc(self.branch_name)}</b>). "
                f"Los siguientes conteos superan los umbrales institucionales: "
                f"{esc(', '.join(reasons))}. Se requiere plan de remediación conforme "
                f"a los acuerdos de nivel de servicio de la sección 3."
            )
        else:
            estado = '<font color="#7A5C00"><b>APROBADO CON OBSERVACIONES</b></font>'
            detalle = (
                f"Se identificaron <b>{total}</b> hallazgos en el repositorio "
                f"<b>{esc(self.repo_name)}</b> (rama <b>{esc(self.branch_name)}</b>), "
                f"ninguno de los cuales supera los umbrales de bloqueo institucionales. "
                f"Se recomienda su atención dentro de los plazos de la sección 3."
            )

        el.append(Paragraph(f"<b>Estado del análisis:</b> {estado}", self.styles["SMBody"]))
        el.append(Paragraph(detalle, self.styles["SMBody"]))

        if self.TOOL_DESCRIPTION:
            el.append(Paragraph(
                f"<b>Alcance de la herramienta:</b> {esc(self.TOOL_DESCRIPTION)}",
                self.styles["SMBody"],
            ))

        resumen = (
            f"<b>Total de hallazgos:</b> {total} &nbsp;·&nbsp; "
            f"Críticas: {counts['CRITICAL']} &nbsp;·&nbsp; "
            f"Altas: {counts['HIGH']} &nbsp;·&nbsp; "
            f"Medias: {counts['MEDIUM']} &nbsp;·&nbsp; "
            f"Bajas: {counts['LOW']} &nbsp;·&nbsp; "
            f"Informativas: {counts['INFO']} &nbsp;·&nbsp; "
            f"Sin clasificar: {counts['UNKNOWN']}"
        )
        el.append(Paragraph(resumen, self.styles["SMBody"]))

        for extra in (extra_paragraphs or []):
            el.append(Paragraph(extra, self.styles["SMBody"]))

        return el

    def severity_section(self):
        el = [Paragraph("2. Distribución por severidad y criticidad", self.styles["SMH1"])]
        counts = self.severity_counts()
        total = len(self.findings) or 1

        rows = [self._head_cells(["Severidad", "Cantidad", "Porcentaje", "Criticidad"])]
        for sev in SEV_ORDER:
            count = counts.get(sev, 0)
            pct = count / total * 100 if self.findings else 0.0
            rows.append([
                self.sev_cell(sev),
                self.cell(count),
                self.cell(f"{pct:.1f} %"),
                self.cell(CVSS_TABLE.get(sev, (0, "No aplica", ""))[1]),
            ])
        rows.append([
            Paragraph("<b>TOTAL</b>", self.styles["SMCell"]),
            Paragraph(f"<b>{len(self.findings)}</b>", self.styles["SMCell"]),
            Paragraph("<b>100.0 %</b>", self.styles["SMCell"]),
            self.cell(""),
        ])

        t = Table(rows, colWidths=[1.7 * inch, 1.1 * inch, 1.3 * inch, 2.4 * inch],
                  repeatRows=1)
        style = self._table_style()
        for idx, sev in enumerate(SEV_ORDER, start=1):
            style.add("BACKGROUND", (0, idx), (0, idx), SEV_FILL[sev])
        t.setStyle(style)
        el.append(self.spaced(t, after=0))
        el.append(self.caption(
            "Tabla 2 — Distribución de hallazgos por severidad y rango CVSSv3"
        ))

        for label, data in self.extra_stats.items():
            if not data:
                continue
            # Estas tablas pueden tener cientos de filas. Con keepWithNext,
            # reportlab intenta encajar título y tabla juntos, no puede, y
            # empuja el par a la página siguiente dejando media hoja vacía.
            # Basta con exigir sitio para el título y unas pocas filas: la
            # tabla arranca aquí y se parte sola por donde toque.
            el.append(CondPageBreak(TABLE_MIN_SPACE))
            titulo = Paragraph(esc(label), self.styles["SMH2"])
            titulo.keepWithNext = 0
            el.append(titulo)
            rows = [self._head_cells(["Concepto", "Cantidad"])]
            for key, value in sorted(data.items(), key=lambda kv: kv[1], reverse=True):
                rows.append([self.cell(key), self.cell(value)])
            t = Table(rows, colWidths=[4.8 * inch, 1.7 * inch], repeatRows=1)
            t.setStyle(self._table_style())
            el.append(self.spaced(t))

        return el

    def cvss_section(self):
        el = [
            CondPageBreak(SECTION_MIN_SPACE),
            Paragraph("3. Umbrales CVSSv3 y acuerdos de nivel de servicio",
                      self.styles["SMH1"]),
            Paragraph(
                "La siguiente tabla corresponde al estándar institucional de gestión de "
                "vulnerabilidades de Simón Movilidad. Los umbrales son acumulados entre "
                "todas las herramientas del pipeline DevSecOps y determinan el veredicto "
                "del Quality Gate.",
                self.styles["SMBody"],
            ),
        ]
        counts = self.severity_counts()
        rows = [self._head_cells(
            ["Severidad", "Rango CVSSv3", "Umbral", "SLA de remediación",
             "Detectadas", "Estado"]
        )]
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            threshold, rango, sla = CVSS_TABLE[sev]
            count = counts.get(sev, 0)
            exceeded = count > threshold
            rows.append([
                self.sev_cell(sev),
                self.cell(rango),
                self.cell(f"> {threshold}"),
                self.cell(sla),
                self.cell(count),
                Paragraph(
                    '<b><font color="#8B1A10">EXCEDIDO</font></b>' if exceeded
                    else '<b><font color="#1E5B33">EN UMBRAL</font></b>',
                    self.styles["SMCell"],
                ),
            ])
        # Anchos medidos con las métricas reales de la tipografía, no a ojo:
        # "INFORMATIVA" son 66,0 pt a 9,5 pt en negrita y el encabezado
        # "Detectadas" 50,7 pt. Con 12 pt de relleno lateral, ninguna columna
        # baja de lo que necesita su contenido más largo, así que no hay
        # etiquetas partidas en dos renglones.
        t = Table(rows, colWidths=[1.10 * inch, 1.15 * inch, 0.65 * inch,
                                   1.70 * inch, 0.90 * inch, 1.00 * inch],
                  repeatRows=1)
        style = self._table_style()
        for idx, sev in enumerate(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], start=1):
            style.add("BACKGROUND", (0, idx), (0, idx), SEV_FILL[sev])
        t.setStyle(style)
        el.append(self.spaced(t))
        return el

    # ── Hallazgos ──────────────────────────────────────────────────────────

    def findings_columns(self):
        return ["Sev.", "Regla", "Ubicación", "Descripción"]

    def finding_row(self, finding):
        return [
            self.sev_cell(finding.get("severity")),
            self.cell(finding.get("rule", "")),
            self.cell(finding.get("location", ""), mono=True),
            self.cell(finding.get("description", "")),
        ]

    def findings_table_section(self):
        el = [
            CondPageBreak(SECTION_MIN_SPACE),
            Paragraph(f"4. Hallazgos consolidados ({esc(self.TOOL_NAME)})",
                      self.styles["SMH1"]),
        ]

        if not self.findings:
            el.append(Paragraph(
                "No se registraron hallazgos para esta herramienta en el alcance analizado.",
                self.styles["SMBody"],
            ))
            return el

        el.append(Paragraph(
            f"Se listan la totalidad de los <b>{len(self.findings)}</b> hallazgos "
            f"reportados por {esc(self.TOOL_NAME)}, ordenados por severidad "
            f"descendente. Los campos que superan los {DETAIL_MAX_CHARS} caracteres "
            f"se muestran recortados y terminan en «{ELLIPSIS}».",
            self.styles["SMBody"],
        ))

        el.append(Spacer(1, SPACE_BEFORE_TABLE))
        el.append(self.build_findings_table(
            self._sorted_findings(), self.findings_columns(),
            self.summary_widths(), self.finding_row,
        ))
        return el

    def summary_widths(self, usable=6.5 * inch):
        """
        Convierte SUMMARY_COL_RATIOS en anchos absolutos, garantizando que la
        columna de severidad nunca baje de SEV_COL_RATIO. Con menos ancho que
        ese, etiquetas como "INFORMATIVA" o "SIN CLASIFICAR" se parten en dos
        renglones y desalinean visualmente toda la tabla.
        """
        ratios = list(self.SUMMARY_COL_RATIOS)
        if len(ratios) >= 2 and ratios[0] < self.SEV_COL_RATIO:
            resto = sum(ratios[1:])
            factor = (1.0 - self.SEV_COL_RATIO) / resto if resto else 1.0
            ratios = [self.SEV_COL_RATIO] + [r * factor for r in ratios[1:]]
        return [usable * r for r in ratios]

    def _densify(self, cell_value, sev_column=False):
        """
        Reconstruye una celda con el cuerpo reducido de las tablas de hallazgos.

        Se hace en un único punto — y no en el `finding_row` de cada motor —
        para que las nueve tablas de hallazgos del pipeline compartan tamaño de
        letra. La columna de severidad usa además un cuerpo un punto menor, que
        es lo que permite que "INFORMATIVA" o "SIN CLASIFICAR" quepan en un
        renglón sin robarle ancho a la descripción.
        """
        if not isinstance(cell_value, Paragraph):
            return cell_value
        origen = getattr(cell_value, "text", "")
        actual = getattr(cell_value.style, "name", "")
        if actual == "SMMono":
            return cell_value
        destino = self.styles["SMCellSev" if sev_column else "SMCellDense"]
        return Paragraph(origen, destino)

    def build_findings_table(self, findings, columns, widths, row_builder,
                             font_size=8):
        """
        Tabla resumen de hallazgos: una fila por hallazgo, sin excepciones.

        El recorte a DETAIL_MAX_CHARS que aplica `cell()` acota la altura de
        cualquier fila, de modo que ya no puede darse el caso que reportlab no
        sabe manejar — una fila más alta que la página, que aborta el PDF — ni
        hacen falta filas de continuación.
        """
        rows = [self._head_cells(columns, dense=True)]
        row_severities = []

        # El orden de esta tabla es el mismo de la sección 5 y el del HTML, así
        # que la posición sirve de ancla para el "Ver más" de cada fila.
        entries = self.annex_entries()
        for idx, finding in enumerate(findings, start=1):
            # Sin bloque en el anexo no hay a dónde enlazar: la celda se recorta
            # igual, pero sin "Ver más". Nunca se emite un enlace roto.
            self._current_anchor = (annex_anchor(self.TOOL_KEY, idx)
                                    if idx in entries else "")
            rows.append([self._densify(c, sev_column=(i == 0))
                         for i, c in enumerate(row_builder(finding))])
            row_severities.append(self.sev(finding.get("severity")))
        self._current_anchor = ""

        table = Table(rows, colWidths=widths, repeatRows=1)
        style = self._table_style(body_font_size=font_size)
        # La columna de severidad va con relleno lateral mínimo: cada punto que
        # se le quita al margen es un punto que gana la etiqueta para no partirse.
        style.add("LEFTPADDING", (0, 0), (0, -1), 3)
        style.add("RIGHTPADDING", (0, 0), (0, -1), 3)
        for idx, sev in enumerate(row_severities, start=1):
            style.add("BACKGROUND", (0, idx), (0, idx), SEV_FILL[sev])
        table.setStyle(style)
        return table

    def _sorted_findings(self):
        return sorted(
            self.findings,
            key=lambda f: SEV_ORDER.index(self.sev(f.get("severity"))),
        )

    def finding_detail_blocks(self, finding):
        """
        Bloques detallados de un hallazgo. Cada generador puede sobrescribirlo
        para exponer los campos propios de su herramienta.
        Devuelve una lista de tuplas (etiqueta, valor, es_monoespaciado).
        """
        blocks = [
            ("Severidad", SEV_LABEL_ES[self.sev(finding.get("severity"))], False),
            ("Regla / Identificador", finding.get("rule", ""), True),
            ("Ubicación", finding.get("location", ""), True),
            ("Descripción", finding.get("description", ""), False),
        ]
        for key, label, mono in [
            ("category", "Categoría", False),
            ("cwe", "CWE", False),
            ("owasp", "OWASP", False),
            ("author", "Autor del commit", False),
            ("commit", "Commit", True),
            ("date", "Fecha del commit", False),
            ("snippet", "Fragmento de código", True),
            ("remediation", "Remediación sugerida", False),
            ("references", "Referencias", False),
            ("status_note", "Estado en el proyecto", False),
        ]:
            value = finding.get(key)
            if value:
                blocks.append((label, value, mono))
        return blocks

    def annex_entries(self):
        """
        Campos que hubo que recortar, por hallazgo: {índice: [(etiqueta, valor,
        mono), ...]}. Es lo que va al anexo y lo que decide qué hallazgos
        reciben un "Ver más". Se calcula una sola vez y se reutiliza.
        """
        if getattr(self, "_annex_cache", None) is None:
            cache = {}
            for idx, finding in enumerate(self._sorted_findings(), start=1):
                recortados = [
                    (label, value, mono)
                    for label, value, mono in self.finding_detail_blocks(finding)
                    if len(str(value or "")) > DETAIL_MAX_CHARS
                ]
                if recortados:
                    cache[idx] = recortados
            self._annex_cache = cache
        return self._annex_cache

    def annex_section(self):
        """
        6. Anexo — el contenido íntegro de todo lo que las tablas recortaron.

        Va fuera de la retícula, como párrafos sueltos, que es lo único que
        pagina sin límite en reportlab: una celda más alta que la página aborta
        la generación del PDF, y por eso el cuerpo del informe recorta.
        """
        entries = self.annex_entries()
        if not entries:
            return []

        total_campos = sum(len(v) for v in entries.values())
        el = [
            CondPageBreak(SECTION_MIN_SPACE),
            Paragraph("6. Anexo — contenido completo de los campos recortados",
                      self.styles["SMH1"]),
            Paragraph(
                f"Se reproducen íntegros los <b>{total_campos}</b> campos que las "
                f"secciones anteriores presentaron recortados, correspondientes a "
                f"<b>{len(entries)}</b> hallazgo(s). Cada enlace <b>Ver más</b> del "
                f"documento lleva directamente al bloque de su hallazgo. La "
                f"numeración es la misma de la sección 5.",
                self.styles["SMBody"],
            ),
        ]

        ordenados = self._sorted_findings()
        for idx in sorted(entries):
            finding = ordenados[idx - 1]
            titulo = finding.get("rule") or finding.get("title") or "Hallazgo"
            # El <a name=.../> es el destino al que saltan los "Ver más".
            el.append(Paragraph(
                f'<a name="{annex_anchor(self.TOOL_KEY, idx)}"/>'
                f'6.{idx} Hallazgo {idx} — {esc(clip_text(titulo)[0])}',
                self.styles["SMH2"],
            ))
            ubicacion = finding.get("location") or finding.get("file")
            if ubicacion:
                el.append(Paragraph(
                    f"<b>Ubicación:</b> {esc(clip_text(ubicacion)[0])}",
                    self.styles["SMBody"],
                ))

            for label, value, mono in entries[idx]:
                el.append(Paragraph(esc(label), self.styles["SMH3"]))
                estilo = self.styles["SMMono"] if mono else self.styles["SMBody"]
                for chunk in split_long_text(value):
                    # Los saltos de línea sí se respetan aquí: en un fragmento
                    # de código o un flujo de ejecución son parte del dato.
                    el.append(Paragraph(
                        esc(chunk).replace("\n", "<br/>"), estilo))

        return el

    def findings_detail_section(self):
        el = [
            CondPageBreak(SECTION_MIN_SPACE),
            Paragraph("5. Detalle completo de hallazgos", self.styles["SMH1"]),
        ]

        if not self.findings:
            el.append(Paragraph(
                "Sin hallazgos que detallar.", self.styles["SMBody"],
            ))
            return el

        el.append(Paragraph(
            "Cada hallazgo se presenta con todos los campos que expone la herramienta: "
            "archivo, línea, categoría, descripción, referencias y — cuando la "
            "herramienta lo provee — autor y commit de origen. Los campos que superan "
            f"los {DETAIL_MAX_CHARS} caracteres (fragmentos de código, mensajes de "
            f"commit, flujos de ejecución) se presentan recortados: su etiqueta lo "
            f"indica con la palabra «parcial» y el texto termina en «{ELLIPSIS}» "
            "seguido de un enlace <b>Ver más</b> que salta al anexo de la sección 6 "
            "de este mismo documento, donde ese campo figura completo. El mismo "
            "contenido, junto al de los otros siete motores, está también en el "
            "archivo <b>Specific_Details</b> en formato HTML que acompaña a estos "
            "PDF en la misma carpeta.",
            self.styles["SMBody"],
        ))

        for idx, finding in enumerate(self._sorted_findings(), start=1):
            sev = self.sev(finding.get("severity"))
            title = finding.get("rule") or finding.get("title") or "Hallazgo"

            # Cabecera y detalle van en UNA sola tabla de tres columnas.
            #
            # Antes eran dos tablas unidas con keepWithNext, y cuando la ficha
            # no cabía entera en lo que restaba de página reportlab empujaba el
            # par completo a la siguiente, dejando media hoja en blanco. Siendo
            # una sola tabla se parte por filas allí donde llegue, sin huecos, y
            # el título tampoco puede quedarse suelto: es su primera fila.
            #
            # El reparto de columnas lo resuelven dos SPAN: el título ocupa las
            # dos primeras (5,3") y deja la criticidad en la tercera (1,2");
            # cada valor ocupa la segunda y la tercera (5,0") junto a su
            # etiqueta. Del template se conserva la única celda con relleno
            # además de las de riesgo: la del título, en #1C1C1C sobre blanco.
            anchor = (annex_anchor(self.TOOL_KEY, idx)
                      if idx in self.annex_entries() else "")
            rows = [[
                Paragraph(f'<b>{idx}. {esc(clip_text(title)[0])}</b>',
                          self.styles["SMCellHead"]),
                "",
                Paragraph(f'<b>{SEV_LABEL_ES[sev]}</b>', self.styles["SMCell"]),
            ]]

            # El recorte a DETAIL_MAX_CHARS acota la altura de cada fila; lo
            # recortado gana un "Ver más" hacia su sección del HTML de detalle.
            for label, value, mono in self.finding_detail_blocks(finding):
                texto, recortado = clip_text(value)
                etiqueta = partial_label(label) if recortado else label
                markup = linkify(texto)
                if recortado:
                    markup += self.ver_mas(anchor)
                rows.append([
                    Paragraph(f"<b>{esc(etiqueta)}</b>", self.styles["SMCell"]),
                    Paragraph(markup,
                              self.styles["SMMono" if mono else "SMCell"]),
                    "",
                ])

            ficha = Table(rows,
                          colWidths=[1.5 * inch, 3.8 * inch, 1.2 * inch])
            estilo = TableStyle([
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), TABLE_BORDER_WIDTH, TABLE_BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                # Fila del título
                ("SPAN", (0, 0), (1, 0)),
                ("BACKGROUND", (0, 0), (1, 0), BLACK_HEADER),
                ("BACKGROUND", (2, 0), (2, 0), SEV_FILL[sev]),
                ("VALIGN", (0, 0), (-1, 0), "MIDDLE"),
                ("ALIGN", (2, 0), (2, 0), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, 0), 5),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 5),
            ])
            for fila in range(1, len(rows)):
                estilo.add("SPAN", (1, fila), (2, fila))
            ficha.setStyle(estilo)
            el.append(self.spaced(ficha, before=0.16 * inch, after=0))

        return el

    # ── Construcción ───────────────────────────────────────────────────────

    def load(self):
        raise NotImplementedError

    def run_load(self):
        """
        Ejecuta `load()` y normaliza las rutas de los hallazgos.

        Punto único por el que deben pasar todos los consumidores: los motores
        que corren en contenedor reportan rutas relativas a la raíz de escaneo
        del contenedor, y el reporte debe mostrar la ruta tal como existe en el
        repositorio del desarrollador.
        """
        self.load()

        for finding in self.findings:
            for key in PATH_KEYS:
                if key in finding and finding[key]:
                    original = str(finding[key])
                    # Se conserva el sufijo ":linea" al normalizar la ubicación.
                    if key == "location" and ":" in original:
                        head, _, tail = original.rpartition(":")
                        if head:
                            finding[key] = f"{normalize_path(head)}:{tail}"
                            continue
                    finding[key] = normalize_path(original)

        # Las tablas de "hallazgos por archivo" se agrupan por la ruta cruda que
        # devolvió el motor, así que también hay que normalizarlas. Dos rutas que
        # colapsan en la misma tras normalizar se suman en una sola fila.
        for label, data in list(self.extra_stats.items()):
            if not isinstance(data, dict):
                continue
            agrupado = {}
            for clave, valor in data.items():
                normalizada = normalize_path(clave)
                if isinstance(valor, int):
                    agrupado[normalizada] = agrupado.get(normalizada, 0) + valor
                else:
                    agrupado[normalizada] = valor
            self.extra_stats[label] = agrupado

    def read_json(self):
        """Lee el JSON nativo tolerando archivo ausente, vacío o corrupto."""
        import json
        if not os.path.exists(self.json_path):
            self.load_error = f"archivo no encontrado ({self.json_path})"
            return None
        if os.path.getsize(self.json_path) == 0:
            self.load_error = "archivo vacío"
            return None
        try:
            with open(self.json_path, "r", encoding="utf-8", errors="replace") as fh:
                return json.load(fh)
        except Exception as exc:
            self.load_error = f"JSON inválido ({exc})"
            return None

    def _document(self, destino):
        """Plantilla de documento — idéntica en las dos pasadas."""
        return SimpleDocTemplate(
            destino,
            pagesize=letter,
            topMargin=PAGE_MARGIN_TOP, bottomMargin=PAGE_MARGIN_BOTTOM,
            leftMargin=PAGE_MARGIN_LEFT, rightMargin=PAGE_MARGIN_RIGHT,
            title=f"{self.TOOL_NAME} — {self.repo_name}",
            author="Área de Ciberseguridad · Simón Movilidad",
            subject=self.doc_code,
        )

    def _compose(self):
        """
        Arma la lista de flowables. Se llama una vez por pasada porque platypus
        consume la lista que recibe; el contenido es idéntico entre llamadas.
        """
        elements = []
        elements.extend(self.cover())
        elements.extend(self.executive_summary())
        elements.extend(self.severity_section())
        elements.extend(self.cvss_section())
        elements.extend(self.findings_table_section())
        elements.extend(self.findings_detail_section())
        elements.extend(self.annex_section())
        return elements

    def build(self):
        try:
            self.run_load()
        except Exception as exc:
            self.load_error = self.load_error or f"error de parseo ({exc})"
            self.findings = []

        # Pasada 1: se compone contra un buffer descartable, solo para saber
        # cuántas páginas salen. Pasada 2: la definitiva, ya con ese total en el
        # pie. Ver la nota del canvas sobre por qué no se reemiten páginas.
        self.total_pages = 0
        conteo = self._document(BytesIO())
        conteo.build(self._compose(),
                     onFirstPage=self._draw_page_furniture,
                     onLaterPages=self._draw_page_furniture)

        self.total_pages = conteo.page
        final = self._document(self.pdf_path)
        final.build(self._compose(),
                    onFirstPage=self._draw_page_furniture,
                    onLaterPages=self._draw_page_furniture)

        counts = self.severity_counts()
        print(f"[{self.TOOL_NAME}] PDF generado: {self.pdf_path}")
        print(f"[{self.TOOL_NAME}] {len(self.findings)} hallazgo(s) — "
              f"C:{counts['CRITICAL']} A:{counts['HIGH']} M:{counts['MEDIUM']} "
              f"B:{counts['LOW']} I:{counts['INFO']} ?:{counts['UNKNOWN']}")
        if self.load_error:
            print(f"[{self.TOOL_NAME}] Advertencia: {self.load_error}")


# ════════════════════════════════════════════════════════════════════════════
# CLI COMÚN
# ════════════════════════════════════════════════════════════════════════════

def standard_cli(generator_class, description):
    """
    Interfaz de línea de comandos compartida por todos los generadores.

        script.py <json_entrada> <pdf_salida>
                  [--repo NOMBRE] [--branch RAMA] [--build N]
                  [--commit SHA] [--repo-url URL]
    """
    import argparse

    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("json_report", help="Ruta al JSON nativo de la herramienta")
    parser.add_argument("output_pdf", help="Ruta del PDF a generar")
    parser.add_argument("--repo", default="", help="Nombre del repositorio escaneado")
    parser.add_argument("--branch", default="", help="Rama analizada")
    parser.add_argument("--build", default="0", help="BUILD_NUMBER de Jenkins")
    parser.add_argument("--commit", default="", help="SHA del commit analizado")
    parser.add_argument("--repo-url", default="", help="URL del repositorio")
    args = parser.parse_args()

    generator = generator_class(
        args.json_report, args.output_pdf,
        repo_name=args.repo, branch_name=args.branch,
        build_number=args.build, commit_sha=args.commit,
        repo_url=args.repo_url,
    )
    generator.build()
    return generator

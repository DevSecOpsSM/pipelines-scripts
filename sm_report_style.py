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

REGLA CRÍTICA DE ESTE MÓDULO — CERO TRUNCAMIENTO
    Ninguna función de este archivo corta texto ni agrega puntos suspensivos.
    Todo contenido largo se renderiza en `Paragraph`, que fluye y pagina solo.
    Si algún generador necesita recortar, debe justificarlo explícitamente.

Codificación de documentos:
    SM-CYBER-{REPO_NAME}-{TOOL}-{BUILD_NUMBER}
"""

import html
import os
import re
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.pdfmetrics import registerFontFamily
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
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
ROW_ALT = colors.HexColor("#F7F7F7")
WHITE = colors.white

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
# Su equivalente visual en reportlab es un alfa bajo sobre la imagen original;
# calibrado contra el PDF del template, donde el escudo se distingue con claridad.
WATERMARK_ALPHA = 0.18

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


# Umbral a partir del cual un valor deja de renderizarse dentro de una celda de
# tabla y pasa a fluir como párrafos independientes.
#
# Motivo técnico: reportlab NO sabe partir una fila de tabla entre páginas. Una
# celda cuyo contenido supere el alto de página aborta la generación del PDF.
# Los `Paragraph` sueltos, en cambio, se paginan solos sin límite. Por eso el
# contenido extenso se saca de la tabla en lugar de recortarse: así se cumple la
# regla de cero truncamiento sin romper el documento.
LONG_TEXT_THRESHOLD = 700

# Tamaño de cada bloque al trocear texto muy extenso. El corte se hace SIEMPRE
# en frontera de línea o de espacio: no parte palabras ni pierde caracteres.
CHUNK_SIZE = 2500


def split_long_text(value, chunk_size=CHUNK_SIZE):
    """
    Trocea texto extenso en bloques renderizables SIN perder un solo carácter.

    Corta preferentemente en salto de línea y, en su defecto, en el último
    espacio del bloque. La concatenación de los trozos devueltos reproduce el
    texto original íntegro.
    """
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
        remaining = remaining[cut:].lstrip("\n")
    if remaining:
        chunks.append(remaining)
    return chunks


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


def build_doc_code(repo_name: str, tool: str, build_number: str) -> str:
    """
    Construye el código institucional del documento.

        SM-CYBER-{REPO_NAME}-{TOOL}-{BUILD_NUMBER}

    El nombre del repositorio va DENTRO del código: eso garantiza unicidad
    entre tareas de Jenkins distintas aunque ambas vayan por su build #1.
    """
    repo = (repo_name or "UNKNOWN").strip()
    build = str(build_number or "0").strip()
    return f"SM-CYBER-{repo}-{tool.upper()}-{build}"


# ════════════════════════════════════════════════════════════════════════════
# CANVAS CON NUMERACIÓN "PÁGINA X DE N"
# ════════════════════════════════════════════════════════════════════════════

class NumberedCanvas(canvas.Canvas):
    """
    Canvas de dos pasadas para poder escribir "Página X de N" en el pie.

    reportlab no conoce el total de páginas mientras las va componiendo, así que
    esta subclase acumula el estado de cada página y, al guardar el documento,
    las vuelve a emitir ya con el total conocido — el mismo formato de pie que
    usa el template corporativo.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_states = []

    def showPage(self):
        self._saved_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self._saved_states)
        for state in self._saved_states:
            self.__dict__.update(state)
            self._sm_total_pages = total
            self._sm_redraw_furniture(total)
            super().showPage()
        super().save()

    def _sm_redraw_furniture(self, total):
        """Repinta el pie de esta página incorporando el total de páginas."""
        painter = getattr(self, "_sm_footer_painter", None)
        if painter:
            painter(self, total)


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
    SUMMARY_COL_RATIOS = (0.10, 0.24, 0.30, 0.36)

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
        self.scan_date = datetime.now()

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
        add(ParagraphStyle(
            name="SMCoverMeta", fontName=FONT_BOLD, fontSize=FONT_SIZE_COVER_META,
            leading=FONT_SIZE_COVER_META * 1.4, textColor=TEXT_BODY,
            alignment=TA_CENTER, spaceAfter=22,
        ))
        # Heading 1: recuadro completo turquesa #3ECAB6 a 1 pt.
        add(ParagraphStyle(
            name="SMH1", fontName=FONT_BOLD, fontSize=FONT_SIZE_H1,
            leading=FONT_SIZE_H1 * 1.3, textColor=TEXT_BODY,
            spaceBefore=6, spaceAfter=11,
            borderColor=TURQUOISE_BORDER, borderWidth=H1_BORDER_WIDTH,
            borderPadding=7, borderRadius=2,
        ))
        add(ParagraphStyle(
            name="SMH2", fontName=FONT_BOLD, fontSize=FONT_SIZE_H2,
            leading=FONT_SIZE_H2 * 1.35, textColor=TURQUOISE,
            spaceBefore=12, spaceAfter=6,
        ))
        # En el PDF del template el Heading 3 SÍ va en negrita, aunque el XML
        # del estilo diga lo contrario. Manda lo impreso.
        add(ParagraphStyle(
            name="SMH3", fontName=FONT_BOLD, fontSize=FONT_SIZE_H3,
            leading=FONT_SIZE_H3 * 1.35, textColor=TURQUOISE_LIGHT,
            spaceBefore=10, spaceAfter=4,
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

        # ── Logo de encabezado ──────────────────────────────────────────────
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
        # El template usa una sola línea; aquí se emplean dos porque el código
        # institucional del documento debe figurar en todas las páginas.
        canvas.setFont(FONT_REGULAR, FONT_SIZE_HEADER)
        canvas.setFillColor(TEXT_BODY)
        line_h = FONT_SIZE_HEADER * 1.3
        canvas.drawRightString(
            right, header_top - line_h,
            f"{self.TOOL_NAME} · {self.repo_name} · Ciberseguridad · "
            f"{self.scan_date.strftime('%d/%m/%Y')}",
        )
        canvas.drawRightString(
            right, header_top - line_h * 2,
            f"{self.doc_code} · Clasificación: Confidencial",
        )

        # ── Regla divisoria del encabezado ──────────────────────────────────
        rule_y = header_top - line_h * 2 - 7
        canvas.setStrokeColor(TURQUOISE)
        canvas.setLineWidth(1.25)
        canvas.line(left, rule_y, right, rule_y)

        # ── Pie ─────────────────────────────────────────────────────────────
        # Se pinta en la segunda pasada de NumberedCanvas, cuando ya se conoce
        # el total de páginas. Aquí solo se registra la función que lo hará.
        canvas._sm_footer_painter = self._draw_footer

        canvas.restoreState()

    def _draw_footer(self, canv, total_pages):
        width, _ = letter
        canv.saveState()
        canv.setFont(FONT_REGULAR, FONT_SIZE_HEADER)
        canv.setFillColor(TEXT_BODY)
        canv.drawCentredString(
            width / 2.0, FOOTER_DIST - 8,
            f"Confidencial · Página {canv.getPageNumber()} de {total_pages}",
        )
        canv.restoreState()

    # ── Bloques reutilizables ──────────────────────────────────────────────

    def _table_style(self, header_rows=1, body_font_size=8):
        return TableStyle([
            ("BACKGROUND", (0, 0), (-1, header_rows - 1), BLACK_HEADER),
            ("TEXTCOLOR", (0, 0), (-1, header_rows - 1), WHITE),
            ("FONTNAME", (0, 0), (-1, header_rows - 1), FONT_BOLD),
            ("FONTSIZE", (0, 0), (-1, -1), body_font_size),
            ("FONTNAME", (0, header_rows), (-1, -1), FONT_REGULAR),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("GRID", (0, 0), (-1, -1), TABLE_BORDER_WIDTH, TABLE_BORDER),
            ("ROWBACKGROUNDS", (0, header_rows), (-1, -1), [WHITE, ROW_ALT]),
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

    def cell(self, value, mono=False, dense=False):
        """Celda de tabla con texto COMPLETO — se envuelve, nunca se corta."""
        if mono:
            style = self.styles["SMMono"]
        elif dense:
            style = self.styles["SMCellDense"]
        else:
            style = self.styles["SMCell"]
        return Paragraph(linkify(value), style)

    def sev_cell(self, severity, dense=False):
        sev = self.sev(severity)
        style = self.styles["SMCellDense" if dense else "SMCell"]
        return Paragraph(
            f'<b><font color="#{SEV_TEXT[sev].hexval()[2:]}">{SEV_LABEL_ES[sev]}</font></b>',
            style,
        )

    def caption(self, text):
        """Pie de tabla en itálica gris, como los del template corporativo."""
        return Paragraph(esc(text), self.styles["SMCaption"])

    # ── Portada y metadatos ────────────────────────────────────────────────

    def cover(self):
        el = [Spacer(1, 1.0 * inch)]
        el.append(Paragraph("REPORTE DE ANÁLISIS DE SEGURIDAD", self.styles["SMCover"]))
        el.append(Paragraph(
            f"{esc(self.TOOL_NAME)} · {esc(self.TOOL_CATEGORY)}",
            self.styles["SMCoverSub"],
        ))
        el.append(Paragraph("Área de Ciberseguridad", self.styles["SMCoverMeta"]))
        el.append(Spacer(1, 0.25 * inch))
        el.append(self.metadata_table())
        el.append(self.caption(
            f"Tabla 1 — Identificación del análisis · {self.doc_code}"
        ))
        el.append(Spacer(1, 0.3 * inch))
        el.append(self.toc())
        el.append(PageBreak())
        return el

    def metadata_table(self):
        commit_display = self.commit_sha if self.commit_sha else "No informado"
        rows = [
            self._head_cells(["Campo", "Detalle"]),
            [self.cell("Aplicación / Repositorio"), self.cell(self.repo_name)],
            [self.cell("Rama analizada"), self.cell(self.branch_name)],
            [self.cell("Commit analizado"), self.cell(commit_display, mono=True)],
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

    def toc(self):
        el = [Paragraph("Contenido", self.styles["SMH1"])]
        for line in [
            "1. Resumen ejecutivo",
            "2. Distribución por severidad y criticidad",
            "3. Umbrales CVSSv3 y acuerdos de nivel de servicio",
            f"4. Hallazgos consolidados ({self.TOOL_NAME})",
            "5. Detalle completo de hallazgos",
        ]:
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
        el = [Paragraph("1. Resumen ejecutivo", self.styles["SMH1"])]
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
        style.add("BACKGROUND", (0, len(SEV_ORDER) + 1), (-1, len(SEV_ORDER) + 1),
                  colors.HexColor("#EDEDED"))
        t.setStyle(style)
        el.append(t)
        el.append(self.caption(
            "Tabla 2 — Distribución de hallazgos por severidad y rango CVSSv3"
        ))

        for label, data in self.extra_stats.items():
            if not data:
                continue
            el.append(Paragraph(esc(label), self.styles["SMH2"]))
            rows = [self._head_cells(["Concepto", "Cantidad"])]
            for key, value in sorted(data.items(), key=lambda kv: kv[1], reverse=True):
                rows.append([self.cell(key), self.cell(value)])
            t = Table(rows, colWidths=[4.8 * inch, 1.7 * inch], repeatRows=1)
            t.setStyle(self._table_style())
            el.append(t)

        return el

    def cvss_section(self):
        el = [
            PageBreak(),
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
            ["Severidad", "Rango CVSSv3", "Umbral de bloqueo", "SLA de remediación",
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
        t = Table(rows, colWidths=[1.0 * inch, 0.95 * inch, 0.95 * inch, 1.5 * inch,
                                   0.8 * inch, 1.3 * inch], repeatRows=1)
        style = self._table_style()
        for idx, sev in enumerate(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"], start=1):
            style.add("BACKGROUND", (0, idx), (0, idx), SEV_FILL[sev])
        t.setStyle(style)
        el.append(t)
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
            PageBreak(),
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
            f"descendente. El contenido se presenta completo, sin recortes.",
            self.styles["SMBody"],
        ))

        usable = 6.5 * inch
        widths = [usable * r for r in self.SUMMARY_COL_RATIOS]
        el.append(self.build_findings_table(
            self._sorted_findings(), self.findings_columns(), widths, self.finding_row,
        ))
        return el

    def build_findings_table(self, findings, columns, widths, row_builder,
                             font_size=8):
        """
        Construye una tabla de hallazgos que reparte el contenido extenso en
        filas de continuación en lugar de recortarlo.

        reportlab no puede partir una fila entre páginas: una celda más alta que
        la página aborta el PDF. Este método detecta esos casos y distribuye el
        texto en filas sucesivas, conservando el contenido completo.
        """
        rows = [self._head_cells(columns, dense=True)]
        row_severities = []

        for finding in findings:
            sev = self.sev(finding.get("severity"))
            base_row = row_builder(finding)
            limit = LONG_TEXT_THRESHOLD * 2

            overflow = {}
            first_row = []
            for col, cell_value in enumerate(base_row):
                raw = getattr(cell_value, "text", "") or ""
                if len(raw) > limit:
                    chunks = split_long_text(raw, limit)
                    first_row.append(self.cell(chunks[0], dense=True))
                    if len(chunks) > 1:
                        overflow[col] = chunks[1:]
                else:
                    first_row.append(cell_value)

            rows.append(first_row)
            row_severities.append(sev)

            for extra_index in range(max((len(v) for v in overflow.values()), default=0)):
                cont = []
                for col in range(len(base_row)):
                    chunks = overflow.get(col, [])
                    cont.append(
                        self.cell(chunks[extra_index], dense=True)
                        if extra_index < len(chunks) else self.cell("", dense=True)
                    )
                rows.append(cont)
                row_severities.append(sev)

        table = Table(rows, colWidths=widths, repeatRows=1)
        style = self._table_style(body_font_size=font_size)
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

    def findings_detail_section(self):
        el = [
            PageBreak(),
            Paragraph("5. Detalle completo de hallazgos", self.styles["SMH1"]),
        ]

        if not self.findings:
            el.append(Paragraph(
                "Sin hallazgos que detallar.", self.styles["SMBody"],
            ))
            return el

        el.append(Paragraph(
            "Cada hallazgo se presenta con la totalidad de los campos que expone la "
            "herramienta: archivo, línea, categoría, descripción íntegra, referencias "
            "y — cuando la herramienta lo provee — autor y commit de origen.",
            self.styles["SMBody"],
        ))

        for idx, finding in enumerate(self._sorted_findings(), start=1):
            sev = self.sev(finding.get("severity"))
            title = finding.get("rule") or finding.get("title") or "Hallazgo"

            header = Table(
                [[Paragraph(
                    f'<b>{idx}. {esc(title)}</b>', self.styles["SMCell"],
                ),
                  Paragraph(
                      f'<b>{SEV_LABEL_ES[sev]}</b>', self.styles["SMCell"],
                  )]],
                colWidths=[5.3 * inch, 1.2 * inch],
            )
            header.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#EDEDED")),
                ("BACKGROUND", (1, 0), (1, 0), SEV_FILL[sev]),
                ("GRID", (0, 0), (-1, -1), TABLE_BORDER_WIDTH, TABLE_BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ALIGN", (1, 0), (1, 0), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ]))

            el.append(Spacer(1, 0.16 * inch))
            el.append(header)

            # Los campos cortos se agrupan en tabla; los extensos se emiten como
            # párrafos sueltos para que puedan paginar (ver LONG_TEXT_THRESHOLD).
            pending_rows = []

            def _flush():
                if not pending_rows:
                    return
                detail = Table(list(pending_rows), colWidths=[1.5 * inch, 5.0 * inch])
                detail.setStyle(TableStyle([
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), TABLE_BORDER_WIDTH, TABLE_BORDER),
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F2F2F2")),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ]))
                el.append(detail)
                pending_rows.clear()

            for label, value, mono in self.finding_detail_blocks(finding):
                text = str(value or "")
                if len(text) <= LONG_TEXT_THRESHOLD:
                    pending_rows.append([
                        Paragraph(f"<b>{esc(label)}</b>", self.styles["SMCell"]),
                        self.cell(value, mono=mono),
                    ])
                    continue

                _flush()
                el.append(Paragraph(f"<b>{esc(label)}</b>", self.styles["SMH3"]))
                style = self.styles["SMMono"] if mono else self.styles["SMCell"]
                for chunk in split_long_text(text):
                    el.append(Paragraph(linkify(chunk), style))

            _flush()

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

    def build(self):
        try:
            self.run_load()
        except Exception as exc:
            self.load_error = self.load_error or f"error de parseo ({exc})"
            self.findings = []

        doc = SimpleDocTemplate(
            self.pdf_path,
            pagesize=letter,
            topMargin=PAGE_MARGIN_TOP, bottomMargin=PAGE_MARGIN_BOTTOM,
            leftMargin=PAGE_MARGIN_LEFT, rightMargin=PAGE_MARGIN_RIGHT,
            title=f"{self.TOOL_NAME} — {self.repo_name}",
            author="Área de Ciberseguridad · Simón Movilidad",
            subject=self.doc_code,
        )

        elements = []
        elements.extend(self.cover())
        elements.extend(self.executive_summary())
        elements.extend(self.severity_section())
        elements.extend(self.cvss_section())
        elements.extend(self.findings_table_section())
        elements.extend(self.findings_detail_section())

        doc.build(
            elements,
            onFirstPage=self._draw_page_furniture,
            onLaterPages=self._draw_page_furniture,
            canvasmaker=NumberedCanvas,
        )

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

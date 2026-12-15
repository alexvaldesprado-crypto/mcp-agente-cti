"""Generador del informe PDF con el Modelo Diamante (reportlab, sin dependencias de sistema).

Seguridad:
- Todo texto se **escapa** antes de pasarlo a `Paragraph`: su mini-lenguaje de marcado admite
  `<img src=...>` y `<a href=...>`, que podrían leer archivos locales o URLs remotas. Ningún
  texto del informe puede introducir marcado.
- Todo texto pasa por *defang* (URLs, IPv4 y los dominios de los IOCs del informe).
- No se insertan imágenes ni enlaces externos: generar el PDF no produce tráfico de red.
- La función es pura: devuelve los bytes; la escritura en disco la hace la tool.
"""

from __future__ import annotations

import io
import unicodedata
from datetime import date
from functools import cache
from pathlib import Path
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

import reportlab
from reportlab.graphics.shapes import Circle, Drawing, Line, Polygon, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    KeepTogether,
    ListFlowable,
    ListItem,
    Paragraph,
    SimpleDocTemplate,
    Table,
    TableStyle,
)

from mcp_agente_cti import __version__
from mcp_agente_cti.defang import defang_ioc, defang_texto
from mcp_agente_cti.models import InformeDiamante, VerticeDiamante
from mcp_agente_cti.validators import refang

AVISO_PIE = "Generado con asistencia de IA. Validar los hallazgos antes de actuar."
MESES = ("enero", "febrero", "marzo", "abril", "mayo", "junio", "julio", "agosto",
         "septiembre", "octubre", "noviembre", "diciembre")  # fmt: skip
TIPOS_OBJETIVO = {"cve": "Vulnerabilidad (CVE)", "ioc": "Indicador (IOC)", "actor": "Actor",
                  "campana": "Campaña"}  # fmt: skip
TIPOS_IOC = {"ip": "IP", "dominio": "Dominio", "hash": "Hash", "url": "URL"}
COLOR_CONFIANZA = {
    "alta": colors.HexColor("#2E7D32"),
    "media": colors.HexColor("#B26A00"),
    "baja": colors.HexColor("#B3261E"),
}
COLOR_TEXTO = colors.HexColor("#1F2328")
COLOR_SUAVE = colors.HexColor("#59636E")
COLOR_LINEA = colors.HexColor("#D0D7DE")
COLOR_FONDO = colors.HexColor("#F6F8FA")
#: Sustitutos para caracteres que la fuente Vera no incluye.
_SUSTITUTOS = {"→": "->", "←": "<-", "↔": "<->", "⇒": "=>", "≥": ">=", "≤": "<=", "≠": "!=",
               "✓": "v", "✗": "x", " ": " "}  # fmt: skip
VERTICES = (("adversario", "Adversario"), ("capacidad", "Capacidad"),
            ("infraestructura", "Infraestructura"), ("victima", "Víctima"))  # fmt: skip
FUENTE = "Vera"
FUENTE_NEGRITA = "Vera-Bold"


# --- Fuentes y texto ---------------------------------------------------------------------


@cache
def _registrar_fuentes() -> frozenset[int]:
    """Registra Vera (incluida en reportlab) y devuelve los caracteres que soporta."""
    carpeta = Path(reportlab.__file__).parent / "fonts"
    normal = TTFont(FUENTE, str(carpeta / "Vera.ttf"))
    pdfmetrics.registerFont(normal)
    pdfmetrics.registerFont(TTFont(FUENTE_NEGRITA, str(carpeta / "VeraBd.ttf")))
    pdfmetrics.registerFont(TTFont("Vera-Italic", str(carpeta / "VeraIt.ttf")))
    pdfmetrics.registerFont(TTFont("Vera-BoldItalic", str(carpeta / "VeraBI.ttf")))
    pdfmetrics.registerFontFamily(
        FUENTE,
        normal=FUENTE,
        bold=FUENTE_NEGRITA,
        italic="Vera-Italic",
        boldItalic="Vera-BoldItalic",
    )
    return frozenset(normal.face.charToGlyph)


def _apto_para_fuente(texto: str) -> str:
    """Reemplaza los caracteres sin glifo en la fuente por un equivalente o por `?`."""
    soportados = _registrar_fuentes()
    salida = []
    for c in texto:
        if ord(c) in soportados or c in "\n\t":
            salida.append(c)
        elif c in _SUSTITUTOS:
            salida.append(_SUSTITUTOS[c])
        else:
            base = unicodedata.normalize("NFKD", c).encode("ascii", "ignore").decode()
            salida.append(base or "?")
    return "".join(salida)


def marcado_seguro(texto: str, dominios: tuple[str, ...] = ()) -> str:
    """Texto listo para `Paragraph`: defang, caracteres soportados y marcado escapado."""
    limpio = _apto_para_fuente(defang_texto(texto, dominios))
    return escape(limpio).replace("\n", "<br/>")


def fecha_larga(valor: date) -> str:
    return f"{valor.day} de {MESES[valor.month - 1]} de {valor.year}"


def dominios_del_informe(informe: InformeDiamante) -> tuple[str, ...]:
    """Dominios y hosts de los IOCs (y del objetivo, si es un IOC) para aplicarles defang."""
    dominios: set[str] = set()
    valores = [(i.tipo, i.valor) for i in informe.iocs]
    if informe.tipo_objetivo == "ioc":
        valores.append(("?", informe.objetivo))
    for tipo, valor in valores:
        crudo = refang(valor.strip())
        if tipo == "dominio" or (tipo == "?" and "." in crudo and "://" not in crudo):
            dominios.add(crudo.lower().rstrip("."))
        elif tipo == "url" or "://" in crudo:
            host = urlsplit(crudo).hostname
            if host:
                dominios.add(host.lower())
    return tuple(sorted(d for d in dominios if "." in d))


# --- Estilos -----------------------------------------------------------------------------


def _estilos() -> dict[str, ParagraphStyle]:
    _registrar_fuentes()
    base = ParagraphStyle(
        "base", fontName=FUENTE, fontSize=9.5, leading=13.5, textColor=COLOR_TEXTO
    )
    return {
        "base": base,
        "titulo": ParagraphStyle("titulo", parent=base, fontName=FUENTE_NEGRITA, fontSize=19,
                                 leading=24, spaceAfter=4),
        "subtitulo": ParagraphStyle("subtitulo", parent=base, textColor=COLOR_SUAVE, fontSize=9.5),
        "h1": ParagraphStyle("h1", parent=base, fontName=FUENTE_NEGRITA, fontSize=13.5,
                             leading=17, spaceBefore=14, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=base, fontName=FUENTE_NEGRITA, fontSize=10.5,
                             leading=14, spaceBefore=8, spaceAfter=3),
        "celda": ParagraphStyle("celda", parent=base, fontSize=8.5, leading=11),
        "celda_negrita": ParagraphStyle("celda_negrita", parent=base, fontName=FUENTE_NEGRITA,
                                        fontSize=8.5, leading=11),
        "pequeno": ParagraphStyle("pequeno", parent=base, fontSize=8, leading=10.5,
                                  textColor=COLOR_SUAVE),
        "centro": ParagraphStyle("centro", parent=base, alignment=TA_CENTER, fontSize=8,
                                 textColor=COLOR_SUAVE),
    }  # fmt: skip


# --- Diagrama del Modelo Diamante --------------------------------------------------------


def diagrama_diamante(informe: InformeDiamante, ancho: float = 160 * mm) -> Drawing:
    """Rombo con los cuatro vértices coloreados según su nivel de confianza."""
    _registrar_fuentes()
    alto = 84 * mm
    d = Drawing(ancho, alto)
    cx, cy = ancho / 2, alto / 2 + 1 * mm
    dx, dy = 52 * mm, 27 * mm
    puntos = {
        "adversario": (cx, cy + dy),
        "capacidad": (cx - dx, cy),
        "infraestructura": (cx + dx, cy),
        "victima": (cx, cy - dy),
    }
    a, c, i, v = (puntos[k] for k in ("adversario", "capacidad", "infraestructura", "victima"))
    d.add(Polygon([*a, *c, *v, *i], strokeColor=COLOR_SUAVE, strokeWidth=1.2,
                  fillColor=COLOR_FONDO))  # fmt: skip
    for p, q in ((a, v), (c, i)):
        d.add(Line(*p, *q, strokeColor=COLOR_LINEA, strokeWidth=0.8, strokeDashArray=[3, 3]))
    etiquetas = {"adversario": "Adversario", "capacidad": "Capacidad",
                 "infraestructura": "Infraestructura", "victima": "Víctima"}  # fmt: skip
    for clave, (x, y) in puntos.items():
        vertice: VerticeDiamante = getattr(informe.diamante, clave)
        color = COLOR_CONFIANZA[vertice.confianza]
        d.add(Circle(x, y, 4.2 * mm, fillColor=color, strokeColor=colors.white, strokeWidth=1.5))
        # Etiqueta por fuera del rombo: arriba, abajo o a los lados.
        if clave == "adversario":
            tx, ty, anclaje = x, y + 10.5 * mm, "middle"
        elif clave == "victima":
            tx, ty, anclaje = x, y - 9 * mm, "middle"
        elif clave == "capacidad":
            tx, ty, anclaje = x - 6 * mm, y - 1.5 * mm, "end"
        else:
            tx, ty, anclaje = x + 6 * mm, y - 1.5 * mm, "start"
        d.add(String(tx, ty, etiquetas[clave], fontName=FUENTE_NEGRITA, fontSize=10,
                     fillColor=COLOR_TEXTO, textAnchor=anclaje))  # fmt: skip
        d.add(String(tx, ty - 4.2 * mm, f"confianza {vertice.confianza}", fontName=FUENTE,
                     fontSize=8, fillColor=color, textAnchor=anclaje))  # fmt: skip
    meta = informe.diamante.meta
    if meta.fase_kill_chain:
        d.add(String(cx, cy - 1.2 * mm, _apto_para_fuente(meta.fase_kill_chain)[:40],
                     fontName=FUENTE, fontSize=7.5, fillColor=COLOR_SUAVE,
                     textAnchor="middle"))  # fmt: skip
    return d


# --- Secciones ---------------------------------------------------------------------------


def _hex(color: colors.Color) -> str:
    """`#rrggbb` de un color, para el atributo `color` de `<font>`."""
    return "#" + color.hexval()[2:]


def _tabla(filas: list[list[object]], anchos: list[float], encabezado: bool = True) -> Table:
    tabla = Table(filas, colWidths=anchos, repeatRows=1 if encabezado else 0)
    estilo = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, COLOR_LINEA),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]
    if encabezado:
        estilo += [("BACKGROUND", (0, 0), (-1, 0), COLOR_FONDO),
                   ("LINEBELOW", (0, 0), (-1, 0), 0.8, COLOR_SUAVE)]  # fmt: skip
    tabla.setStyle(TableStyle(estilo))
    return tabla


def _lista(items: list[str], estilo: ParagraphStyle, numerada: bool = False) -> ListFlowable:
    return ListFlowable(
        [ListItem(Paragraph(t, estilo), leftIndent=12) for t in items],
        bulletType="1" if numerada else "bullet",
        start="1" if numerada else "•",
        bulletFontName=FUENTE,
        bulletFontSize=8 if not numerada else 9,
        leftIndent=14,
    )


def _url_referencia(url: str, informe: InformeDiamante) -> str:
    """Las referencias son fuentes, no IOCs: se muestran tal cual (como texto, sin enlace),
    salvo que su host sea un IOC del informe, en cuyo caso llevan defang."""
    host = (urlsplit(url).hostname or "").lower()
    hosts_ioc = set(dominios_del_informe(informe)) | {
        refang(i.valor.strip()) for i in informe.iocs if i.tipo == "ip"
    }
    texto = defang_ioc("url", url) if host in hosts_ioc else url
    return escape(_apto_para_fuente(texto))


def _historia(informe: InformeDiamante) -> list[object]:
    e = _estilos()
    dom = dominios_del_informe(informe)

    def t(texto: str) -> str:
        return marcado_seguro(texto, dom)

    ancho = A4[0] - 40 * mm
    h: list[object] = [
        Paragraph(t(informe.titulo), e["titulo"]),
        Paragraph(
            f"{t(TIPOS_OBJETIVO[informe.tipo_objetivo])}: <b>{t(informe.objetivo)}</b>"
            f" · {fecha_larga(informe.fecha)}"
            f" · Confianza global: <b>{informe.nivel_confianza_global}</b>",
            e["subtitulo"],
        ),
    ]
    if informe.contexto_usuario:
        h.append(Paragraph(f"Contexto: {t(informe.contexto_usuario)}", e["subtitulo"]))

    h += [
        Paragraph("Resumen ejecutivo", e["h1"]),
        Paragraph(t(informe.resumen_ejecutivo), e["base"]),
    ]

    h += [Paragraph("Modelo Diamante", e["h1"]), diagrama_diamante(informe, ancho)]
    for clave, nombre in VERTICES:
        v: VerticeDiamante = getattr(informe.diamante, clave)
        bloque: list[object] = [
            Paragraph(
                f"{nombre} <font color='{_hex(COLOR_CONFIANZA[v.confianza])}'>"
                f"· confianza {v.confianza}</font>",
                e["h2"],
            ),  # fmt: skip
            Paragraph(t(v.descripcion), e["base"]),
        ]
        if v.evidencia:
            bloque.append(_lista([t(x) for x in v.evidencia], e["base"]))
        else:
            bloque.append(Paragraph("Sin evidencia de las fuentes consultadas.", e["pequeno"]))
        h.append(KeepTogether(bloque))

    meta = informe.diamante.meta
    filas_meta = [
        [Paragraph(etiqueta, e["celda_negrita"]), Paragraph(t(valor), e["celda"])]
        for etiqueta, valor in (
            ("Fase de la kill chain", meta.fase_kill_chain),
            ("Resultado", meta.resultado),
            ("Dirección", meta.direccion),
            ("Metodología", meta.metodologia),
            ("Recursos", meta.recursos),
        )
        if valor
    ]
    h.append(
        KeepTogether([
            Paragraph("Meta-características", e["h2"]),
            _tabla(filas_meta, [45 * mm, ancho - 45 * mm], encabezado=False)
            if filas_meta
            else Paragraph("No se determinaron meta-características.", e["pequeno"]),
        ])
    )  # fmt: skip

    h.append(Paragraph("Técnicas MITRE ATT&amp;CK", e["h1"]))
    if informe.tecnicas_attck:
        ids = sorted(set(informe.tecnicas_attck))
        columnas = 5
        filas = [ids[k : k + columnas] for k in range(0, len(ids), columnas)]
        filas[-1] += [""] * (columnas - len(filas[-1]))
        tabla = Table([[Paragraph(x, e["celda"]) for x in f] for f in filas],
                      colWidths=[ancho / columnas] * columnas)  # fmt: skip
        tabla.setStyle(TableStyle([("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
        h.append(tabla)
    else:
        h.append(Paragraph("No se identificaron técnicas.", e["pequeno"]))

    h.append(Paragraph("Indicadores de compromiso", e["h1"]))
    if informe.iocs:
        filas_ioc: list[list[object]] = [
            [Paragraph(x, e["celda_negrita"]) for x in ("Tipo", "Valor (defanged)", "Contexto")]
        ]
        for ioc in informe.iocs:
            valor = defang_ioc(ioc.tipo, refang(ioc.valor.strip()))
            filas_ioc.append([
                Paragraph(TIPOS_IOC[ioc.tipo], e["celda"]),
                Paragraph(escape(_apto_para_fuente(valor)), e["celda"]),
                Paragraph(t(ioc.contexto) if ioc.contexto else "", e["celda"]),
            ])  # fmt: skip
        h.append(_tabla(filas_ioc, [18 * mm, 90 * mm, ancho - 108 * mm]))
    else:
        h.append(Paragraph("No se identificaron IOCs.", e["pequeno"]))

    h.append(Paragraph("Recomendaciones", e["h1"]))
    h.append(
        _lista([t(r) for r in informe.recomendaciones], e["base"], numerada=True)
        if informe.recomendaciones
        else Paragraph("Sin recomendaciones.", e["pequeno"])
    )

    h.append(Paragraph("Limitaciones", e["h1"]))
    h.append(
        _lista([t(x) for x in informe.limitaciones], e["base"])
        if informe.limitaciones
        else Paragraph("No se declararon limitaciones.", e["pequeno"])
    )

    h.append(Paragraph("Referencias", e["h1"]))
    if informe.referencias:
        # Las URLs se muestran como texto (sin enlace) y con defang si apuntan a un IOC.
        h.append(_lista([f"{t(r.titulo)}<br/><font size='8' color='#59636E'>"
                         f"{_url_referencia(str(r.url), informe)}</font>"
                         for r in informe.referencias], e["base"], numerada=True))  # fmt: skip
    else:
        h.append(Paragraph("Sin referencias.", e["pequeno"]))
    return h


# --- Documento ---------------------------------------------------------------------------


class _Pie:
    """Dibuja encabezado y pie en cada página y cuenta las páginas."""

    def __init__(self, objetivo: str) -> None:
        self.objetivo = objetivo
        self.paginas = 0

    def __call__(self, canvas: Canvas, doc: SimpleDocTemplate) -> None:
        self.paginas = max(self.paginas, canvas.getPageNumber())
        ancho, _ = A4
        canvas.saveState()
        canvas.setStrokeColor(COLOR_LINEA)
        canvas.line(20 * mm, 15 * mm, ancho - 20 * mm, 15 * mm)
        canvas.setFont(FUENTE, 7.5)
        canvas.setFillColor(COLOR_SUAVE)
        canvas.drawString(20 * mm, 10.5 * mm, AVISO_PIE)
        canvas.drawRightString(ancho - 20 * mm, 10.5 * mm, f"Página {canvas.getPageNumber()}")
        canvas.drawString(20 * mm, A4[1] - 12 * mm, f"Informe CTI · {self.objetivo}")
        canvas.restoreState()


def generar_pdf(informe: InformeDiamante) -> tuple[bytes, int]:
    """Genera el PDF del informe. Devuelve (bytes, número de páginas)."""
    _registrar_fuentes()
    dominios = dominios_del_informe(informe)
    objetivo = _apto_para_fuente(defang_texto(informe.objetivo, dominios))[:80]
    salida = io.BytesIO()
    doc = SimpleDocTemplate(
        salida,
        pagesize=A4,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=18 * mm,
        bottomMargin=20 * mm,
        title=_apto_para_fuente(defang_texto(informe.titulo, dominios)),
        author=f"mcp-agente-cti {__version__}",
        subject=f"Análisis con el Modelo Diamante: {objetivo}",
        creator=f"mcp-agente-cti {__version__}",
    )
    pie = _Pie(objetivo)
    doc.build(_historia(informe), onFirstPage=pie, onLaterPages=pie)
    return salida.getvalue(), pie.paginas

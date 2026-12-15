"""Modelos pydantic de las respuestas de las tools y del informe `InformeDiamante` (spec §7).

Todo texto que viene de una fuente externa usa el tipo `TextoExterno`, que lo trunca a
`MAX_TEXTO_EXTERNO` caracteres al construir el modelo: el límite no depende de que cada
parser lo recuerde (CLAUDE.md, regla 6).
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    StringConstraints,
    field_validator,
    model_validator,
)

MAX_TEXTO_EXTERNO = 2000
_MARCA_TRUNCADO = " […]"


def truncar(texto: str, maximo: int = MAX_TEXTO_EXTERNO) -> str:
    """Corta el texto a `maximo` caracteres (marca incluida) si lo supera."""
    if len(texto) <= maximo:
        return texto
    return texto[: maximo - len(_MARCA_TRUNCADO)] + _MARCA_TRUNCADO


TextoExterno = Annotated[str, AfterValidator(truncar)]

MAX_ELEMENTOS_EXTERNOS = 50
MAX_PROFUNDIDAD = 6


def sanear(valor: Any, profundidad: int = 0) -> Any:
    """Trunca recursivamente textos y listas de una estructura de datos de terceros."""
    if profundidad > MAX_PROFUNDIDAD:
        return None
    if isinstance(valor, str):
        return truncar(valor)
    if isinstance(valor, list):
        return [sanear(v, profundidad + 1) for v in valor[:MAX_ELEMENTOS_EXTERNOS]]
    if isinstance(valor, dict):
        return {
            truncar(str(k), 100): sanear(v, profundidad + 1)
            for k, v in list(valor.items())[:MAX_ELEMENTOS_EXTERNOS]
        }
    if valor is None or isinstance(valor, (bool, int, float)):
        return valor
    return truncar(str(valor))


class _Modelo(BaseModel):
    model_config = ConfigDict(extra="forbid")


class FuenteConsultada(_Modelo):
    """Trazabilidad: qué fuente se consultó, dónde verlo y cuándo se obtuvo el dato."""

    nombre: str
    url: str
    consultado_en: datetime
    desde_cache: bool = False


class CVSS(_Modelo):
    version: str
    puntaje: float | None = None
    severidad: str | None = None
    vector: TextoExterno | None = None
    fuente: TextoExterno | None = None


class ReferenciaCVE(_Modelo):
    url: TextoExterno
    tags: list[TextoExterno] = []


class EstadoKEV(_Modelo):
    """Presencia en CISA KEV. `incluido: false` significa que no está en el catálogo."""

    incluido: bool
    catalogo_version: str | None = None
    nombre: TextoExterno | None = None
    fecha_agregado: str | None = None
    fecha_limite: str | None = None
    accion_requerida: TextoExterno | None = None
    ransomware_conocido: TextoExterno | None = None
    descripcion: TextoExterno | None = None


class EstadoEPSS(_Modelo):
    puntaje: float | None = None
    percentil: float | None = None
    fecha: str | None = None


class ResultadoCVE(_Modelo):
    """Respuesta de `buscar_cve`. `kev` o `epss` en null significa que no se pudo consultar
    (ver `avisos`); un CVE ausente del catálogo KEV se indica con `kev.incluido: false`."""

    cve_id: str
    encontrado_en_nvd: bool
    estado_nvd: TextoExterno | None = None
    descripcion: TextoExterno | None = None
    publicado: str | None = None
    modificado: str | None = None
    cvss: CVSS | None = None
    cvss_adicionales: list[CVSS] = []
    cwe: list[TextoExterno] = []
    productos_afectados: list[TextoExterno] = []
    total_productos_afectados: int = 0
    referencias: list[ReferenciaCVE] = []
    total_referencias: int = 0
    kev: EstadoKEV | None = None
    epss: EstadoEPSS | None = None
    avisos: list[str] = []
    fuentes: list[FuenteConsultada] = []
    contenido_externo: Literal[True] = True


# --- MITRE ATT&CK ------------------------------------------------------------------------


class TecnicaResumen(_Modelo):
    id: str
    nombre: TextoExterno
    tacticas: list[str] = []


class SoftwareResumen(_Modelo):
    id: str
    nombre: TextoExterno
    tipo: str | None = None


class ReferenciaExterna(_Modelo):
    fuente: TextoExterno | None = None
    url: TextoExterno | None = None


class CandidatoActor(_Modelo):
    id: str
    nombre: TextoExterno
    alias: list[TextoExterno] = []


class ResultadoActor(_Modelo):
    """Respuesta de `buscar_actor`. Con `encontrado: false`, revisar `candidatos` y `nota`."""

    consulta: str
    encontrado: bool
    coincidencia: Literal["id", "exacta", "parcial"] | None = None
    id: str | None = None
    nombre: TextoExterno | None = None
    alias: list[TextoExterno] = []
    descripcion: TextoExterno | None = None
    url: str | None = None
    modificado: str | None = None
    tecnicas: list[TecnicaResumen] = []
    total_tecnicas: int = 0
    software: list[SoftwareResumen] = []
    total_software: int = 0
    referencias: list[ReferenciaExterna] = []
    total_referencias: int = 0
    candidatos: list[CandidatoActor] = []
    total_candidatos: int = 0
    nota: str | None = None
    version_attack: str | None = None
    fuentes: list[FuenteConsultada] = []
    contenido_externo: Literal[True] = True


class MitigacionResumen(_Modelo):
    id: str
    nombre: TextoExterno
    url: str | None = None


class Analitica(_Modelo):
    id: str | None = None
    plataformas: list[str] = []
    descripcion: TextoExterno | None = None
    fuentes_log: list[TextoExterno] = []


class EstrategiaDeteccion(_Modelo):
    id: str
    nombre: TextoExterno
    url: str | None = None
    analiticas: list[Analitica] = []


class ResultadoTecnica(_Modelo):
    """Respuesta de `buscar_tecnica`."""

    tecnica_id: str
    encontrado: bool
    id: str | None = None
    nombre: TextoExterno | None = None
    es_subtecnica: bool = False
    tecnica_padre: TecnicaResumen | None = None
    subtecnicas: list[TecnicaResumen] = []
    tacticas: list[str] = []
    plataformas: list[str] = []
    descripcion: TextoExterno | None = None
    url: str | None = None
    modificado: str | None = None
    mitigaciones: list[MitigacionResumen] = []
    deteccion: list[EstrategiaDeteccion] = []
    nota: str | None = None
    version_attack: str | None = None
    fuentes: list[FuenteConsultada] = []
    contenido_externo: Literal[True] = True


# --- IOCs --------------------------------------------------------------------------------


class Detecciones(_Modelo):
    """Veredictos de los motores de VirusTotal en el último análisis."""

    maliciosos: int = 0
    sospechosos: int = 0
    inofensivos: int = 0
    no_detectados: int = 0


class DetalleFuente(_Modelo):
    """Resultado de una fuente de reputación. `disponible: false` si falta su clave;
    `encontrado: false` si la fuente no conoce el IOC; `error` si la consulta falló."""

    disponible: bool
    motivo: str | None = None
    encontrado: bool | None = None
    error: str | None = None
    datos: dict[str, Any] = {}

    @field_validator("datos", mode="after")
    @classmethod
    def _sanear_datos(cls, valor: dict[str, Any]) -> dict[str, Any]:
        return sanear(valor)


class ResultadoIOC(_Modelo):
    """Respuesta de `consultar_ioc`. Los campos de resumen consolidan las fuentes; el detalle
    de cada una está en `detalle_fuentes`."""

    tipo: Literal["ip", "dominio", "hash", "url"]
    valor: str  # defanged
    tipo_hash: Literal["md5", "sha1", "sha256"] | None = None
    disponible: bool
    motivo: str | None = None
    detecciones: Detecciones | None = None
    etiquetas: list[TextoExterno] = []
    familias: list[TextoExterno] = []
    primera_vez: str | None = None
    ultima_vez: str | None = None
    pais: TextoExterno | None = None
    asn: int | None = None
    propietario_as: TextoExterno | None = None
    detalle_fuentes: dict[str, DetalleFuente] = {}
    avisos: list[str] = []
    fuentes: list[FuenteConsultada] = []
    contenido_externo: Literal[True] = True


# --- Informe con el Modelo Diamante (spec §7) ---------------------------------------------
#
# Entrada de `generar_informe_pdf`: la redacta Claude. Además del esquema de la spec, se
# acotan largos y cantidades (el PDF no puede crecer sin límite) y se validan los formatos
# de técnicas e IOCs. Los textos admiten cualquier carácter imprimible; el generador los
# escapa y aplica defang antes de dibujarlos.

_SIN_CONTROL = r"^[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f]*$"
TextoCorto = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=300, pattern=_SIN_CONTROL),
]
#: Celdas de tabla: acotado para que una fila nunca supere el alto de una página del PDF.
TextoMedio = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=600, pattern=_SIN_CONTROL),
]
TextoLargo = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=4000, pattern=_SIN_CONTROL),
]
Confianza = Literal["alta", "media", "baja"]
Origen = Literal["mcp", "web_leida", "web_resumen", "usuario"]

#: Prefijos de las URLs que las tools emiten en `fuentes`. Una referencia con `origen: "mcp"`
#: debe empezar por uno de ellos (spec §7.1). Detecta errores, no prueba que la tool se usara.
URLS_FUENTES_MCP = (
    "https://nvd.nist.gov/vuln/detail/",
    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    "https://api.first.org/data/v1/epss",
    "https://attack.mitre.org/",
    "https://www.virustotal.com/gui",
    "https://threatfox.abuse.ch/",
    "https://urlhaus.abuse.ch/",
    "https://bazaar.abuse.ch/",
    "https://www.abuseipdb.com/check/",
)


class _Informe(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Fuente(_Informe):
    titulo: TextoCorto
    url: HttpUrl
    origen: Origen | None = Field(
        default=None,
        description="Cómo se obtuvo: mcp (URL del campo `fuentes` de una tool), web_leida (página "
        "leída), web_resumen (solo el resumen de un buscador) o usuario.",
    )

    @field_validator("url")
    @classmethod
    def _solo_http(cls, valor: HttpUrl) -> HttpUrl:
        if valor.scheme not in ("http", "https"):
            raise ValueError("la URL debe ser http o https")
        return valor

    @model_validator(mode="after")
    def _origen_mcp_plausible(self) -> Fuente:
        if self.origen == "mcp" and not str(self.url).startswith(URLS_FUENTES_MCP):
            raise ValueError(
                "origen 'mcp' exige una URL del campo `fuentes` de las tools; "
                "si la página se consultó en la web, usa 'web_leida' o 'web_resumen'"
            )
        return self


class VerticeDiamante(_Informe):
    descripcion: TextoLargo
    evidencia: list[TextoLargo] = Field(
        max_length=20, description="Hechos concretos y su fuente que respaldan el vértice."
    )
    confianza: Confianza


class MetaDiamante(_Informe):
    fase_kill_chain: TextoCorto | None = None
    resultado: TextoCorto | None = None
    direccion: TextoCorto | None = Field(
        default=None, description='Por ejemplo "adversario → infraestructura".'
    )
    metodologia: TextoCorto | None = None
    recursos: TextoCorto | None = None


class Diamante(_Informe):
    adversario: VerticeDiamante
    capacidad: VerticeDiamante
    infraestructura: VerticeDiamante
    victima: VerticeDiamante
    meta: MetaDiamante


class IOC(_Informe):
    tipo: Literal["ip", "dominio", "hash", "url"]
    valor: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2048)]
    contexto: TextoCorto | None = None

    @model_validator(mode="after")
    def _valor_coincide_con_tipo(self) -> IOC:
        # Import local: validators no depende de models y así se evita un ciclo.
        from mcp_agente_cti.validators import ErrorValidacion, detectar_tipo_ioc

        try:
            detectado = detectar_tipo_ioc(self.valor)
        except ErrorValidacion as e:
            raise ValueError(str(e)) from None
        if detectado != self.tipo:
            raise ValueError(f"el valor parece de tipo '{detectado}', no '{self.tipo}'")
        return self


TecnicaId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]


class Hito(_Informe):
    """Entrada de la cronología. La fecha es texto: admite "diciembre de 2025"."""

    fecha: TextoCorto
    hecho: TextoMedio
    fuente: TextoCorto | None = None


class VulnerabilidadRelacionada(_Informe):
    cve_id: Annotated[str, StringConstraints(pattern=r"^CVE-\d{4}-\d{4,}$", max_length=30)]
    componente: TextoCorto | None = None
    cvss: float | None = Field(default=None, ge=0, le=10)
    epss: float | None = Field(default=None, ge=0, le=1, description="Puntaje de 0 a 1.")
    kev: bool | None = Field(default=None, description="En CISA KEV; null si no se consultó.")
    parche: TextoCorto | None = None


class ImpactoAmbito(_Informe):
    ambito: TextoCorto = Field(description='Por ejemplo "Global", "Latinoamérica" o "Chile".')
    hecho: TextoMedio
    vinculo: Literal["confirmado", "probable", "sin_vinculo_conocido", "no_verificable"] = Field(
        description="Vínculo del hecho con la amenaza investigada."
    )
    confianza: Confianza


class TecnicaDetalle(_Informe):
    id: TecnicaId
    nombre: TextoCorto
    tactica: TextoCorto | None = None
    uso: TextoMedio = Field(description="Uso observado en este caso, no la definición general.")
    asignacion: Literal["fuente", "analista"] | None = Field(
        default=None, description="fuente: la cita una fuente; analista: inferida del análisis."
    )


class Deteccion(_Informe):
    que_buscar: TextoMedio
    donde: TextoCorto | None = Field(default=None, description="Log o telemetría.")
    indica: TextoMedio | None = Field(default=None, description="Qué significaría encontrarlo.")


class Recomendacion(_Informe):
    plazo: Literal["inmediato", "corto", "medio"]
    accion: TextoLargo


class InformeDiamante(_Informe):
    """Análisis redactado por Claude. Las secciones opcionales sin evidencia se omiten."""

    titulo: TextoCorto
    tipo_objetivo: Literal["cve", "ioc", "actor", "campana"]
    objetivo: TextoCorto = Field(description='Por ejemplo "CVE-2026-12345" o "APT28".')
    contexto_usuario: TextoLargo | None = Field(default=None, description="Sector, país, etc.")
    resumen_ejecutivo: TextoLargo = Field(description="Máximo unas 150 palabras.")
    diamante: Diamante
    tecnicas_attck: list[TecnicaId] = Field(max_length=150, description="IDs T#### o T####.###")
    iocs: list[IOC] = Field(max_length=200)
    recomendaciones: list[Recomendacion | TextoLargo] = Field(
        max_length=30, description="Preferir objetos con plazo y acción, en orden de prioridad."
    )
    nivel_confianza_global: Confianza
    limitaciones: list[TextoLargo] = Field(max_length=20)
    referencias: list[Fuente] = Field(max_length=100)
    fecha: date
    modelo_analisis: TextoCorto | None = Field(
        default=None,
        description="Modelo que hizo el análisis (nombre e ID). Omitir si no se conoce.",
    )
    cronologia: list[Hito] = Field(default=[], max_length=30)
    vulnerabilidades: list[VulnerabilidadRelacionada] = Field(default=[], max_length=30)
    impacto: list[ImpactoAmbito] = Field(default=[], max_length=30)
    tecnicas_detalle: list[TecnicaDetalle] = Field(default=[], max_length=50)
    deteccion: list[Deteccion] = Field(default=[], max_length=30)

    @field_validator("resumen_ejecutivo")
    @classmethod
    def _resumen_breve(cls, valor: str) -> str:
        palabras = len(valor.split())
        if palabras > 250:
            raise ValueError(f"el resumen ejecutivo tiene {palabras} palabras; máximo ~150")
        return valor

"""Modelos pydantic de las respuestas de las tools (y, en la fase 5, de `InformeDiamante`).

Todo texto que viene de una fuente externa usa el tipo `TextoExterno`, que lo trunca a
`MAX_TEXTO_EXTERNO` caracteres al construir el modelo: el límite no depende de que cada
parser lo recuerde (CLAUDE.md, regla 6).
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, field_validator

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

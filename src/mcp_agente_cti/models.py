"""Modelos pydantic de las respuestas de las tools (y, en la fase 5, de `InformeDiamante`).

Todo texto que viene de una fuente externa usa el tipo `TextoExterno`, que lo trunca a
`MAX_TEXTO_EXTERNO` caracteres al construir el modelo: el límite no depende de que cada
parser lo recuerde (CLAUDE.md, regla 6).
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict

MAX_TEXTO_EXTERNO = 2000
_MARCA_TRUNCADO = " […]"


def truncar(texto: str, maximo: int = MAX_TEXTO_EXTERNO) -> str:
    """Corta el texto a `maximo` caracteres (marca incluida) si lo supera."""
    if len(texto) <= maximo:
        return texto
    return texto[: maximo - len(_MARCA_TRUNCADO)] + _MARCA_TRUNCADO


TextoExterno = Annotated[str, AfterValidator(truncar)]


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

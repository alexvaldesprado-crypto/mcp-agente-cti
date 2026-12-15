"""Configuración: carga de `.env`, constantes de red y logging a stderr.

Decisiones de seguridad:
- El `.env` se lee con `dotenv_values`, sin volcarlo en `os.environ`, para que las claves no
  se hereden a subprocesos. Las variables de entorno reales tienen prioridad sobre el `.env`.
- Las claves se guardan con `repr=False`: nunca aparecen al imprimir o registrar la config.
- El logging va solo a `stderr` (el transporte es stdio) y el formatter enmascara cualquier
  clave configurada que llegue a un mensaje de log por error.
- Las URLs base de las fuentes son constantes: ningún parámetro de usuario cambia el host.
"""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

from mcp_agente_cti import __version__

#: Raíz del proyecto (…/mcp-agente-cti), donde viven `.env`, `cache/` e `informes/`.
RAIZ_PROYECTO = Path(__file__).resolve().parents[2]

USER_AGENT = f"mcp-agente-cti/{__version__}"
HTTP_TIMEOUT_S = 10.0

# --- URLs base de las fuentes (spec §5). Fijas: no dependen de ninguna entrada. ---
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
# Repositorio oficial actual de ATT&CK en STIX 2.1 (mitre/cti es el legado en STIX 2.0).
ATTCK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
VT_URL = "https://www.virustotal.com/api/v3"
# Fuentes opcionales (fase 4)
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

NIVELES_LOG = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
_CLAVES = ("NVD_API_KEY", "VT_API_KEY", "ABUSECH_AUTH_KEY", "ABUSEIPDB_API_KEY")
_FORMATO_LOG = "%(asctime)s %(levelname)s %(name)s: %(message)s"


@dataclass(frozen=True)
class Config:
    """Configuración efectiva del servidor. Las claves ausentes valen `None`."""

    cache_dir: Path
    informes_dir: Path
    log_level: str = "INFO"
    nvd_api_key: str | None = field(default=None, repr=False)
    vt_api_key: str | None = field(default=None, repr=False)
    abusech_auth_key: str | None = field(default=None, repr=False)
    abuseipdb_api_key: str | None = field(default=None, repr=False)

    def secretos(self) -> list[str]:
        """Valores de las claves configuradas (para enmascararlos en los logs)."""
        claves = (
            self.nvd_api_key,
            self.vt_api_key,
            self.abusech_auth_key,
            self.abuseipdb_api_key,
        )
        return [c for c in claves if c]


def _texto(valor: str | None) -> str | None:
    """Normaliza un valor de entorno: vacío o solo espacios → None."""
    if valor is None:
        return None
    valor = valor.strip()
    return valor or None


def _ruta(valor: str | None, por_defecto: str, raiz: Path) -> Path:
    """Ruta absoluta; las relativas se resuelven contra la raíz del proyecto, no el cwd."""
    ruta = Path(valor or por_defecto).expanduser()
    if not ruta.is_absolute():
        ruta = raiz / ruta
    return ruta.resolve()


def cargar_config(
    entorno: Mapping[str, str] | None = None,
    archivo_env: Path | None = None,
    raiz: Path = RAIZ_PROYECTO,
) -> Config:
    """Construye la configuración a partir del `.env` y de las variables de entorno.

    `entorno` y `archivo_env` permiten aislar los tests del entorno real.
    """
    archivo_env = archivo_env if archivo_env is not None else raiz / ".env"
    valores: dict[str, str | None] = {}
    if archivo_env.is_file():
        valores.update(dotenv_values(archivo_env))
    valores.update(os.environ if entorno is None else entorno)

    nivel = (_texto(valores.get("LOG_LEVEL")) or "INFO").upper()
    if nivel not in NIVELES_LOG:
        nivel = "INFO"

    return Config(
        cache_dir=_ruta(_texto(valores.get("CTI_CACHE_DIR")), "cache", raiz),
        informes_dir=_ruta(_texto(valores.get("CTI_INFORMES_DIR")), "informes", raiz),
        log_level=nivel,
        nvd_api_key=_texto(valores.get("NVD_API_KEY")),
        vt_api_key=_texto(valores.get("VT_API_KEY")),
        abusech_auth_key=_texto(valores.get("ABUSECH_AUTH_KEY")),
        abuseipdb_api_key=_texto(valores.get("ABUSEIPDB_API_KEY")),
    )


class FormateadorSinSecretos(logging.Formatter):
    """Formatter que reemplaza por `***` cualquier clave configurada en el texto final.

    Actúa sobre el registro ya formateado, así que también cubre tracebacks y argumentos.
    """

    def __init__(self, secretos: Iterable[str], fmt: str = _FORMATO_LOG) -> None:
        super().__init__(fmt)
        # Los más largos primero, por si una clave contiene a otra.
        self._secretos = sorted({s for s in secretos if s}, key=len, reverse=True)

    def format(self, record: logging.LogRecord) -> str:
        texto = super().format(record)
        for secreto in self._secretos:
            texto = texto.replace(secreto, "***")
        return texto


def configurar_logging(config: Config) -> None:
    """Envía todo el logging a stderr, con el nivel configurado y las claves enmascaradas.

    Usa `force=True` para reemplazar cualquier handler previo (incluido uno hacia stdout).
    """
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(FormateadorSinSecretos(config.secretos()))
    logging.basicConfig(level=config.log_level, handlers=[handler], force=True)
    # httpx registra la URL completa de cada petición a nivel INFO; se sube a WARNING.
    logging.getLogger("httpx").setLevel(logging.WARNING)


def preparar_directorio_informes(config: Config) -> bool:
    """Crea `CTI_INFORMES_DIR` si no existe (spec §6.5). Devuelve True si quedó disponible.

    Se crea con permisos 0o700: los informes pueden contener inteligencia sensible. Si falla
    (p. ej. una carpeta sincronizada que no está montada) se registra y el servidor sigue
    funcionando; la tool de informes reportará el error cuando se use.
    """
    try:
        config.informes_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as e:
        logging.getLogger(__name__).warning(
            "No se pudo crear la carpeta de informes %s: %s", config.informes_dir, e.strerror
        )
        return False
    return config.informes_dir.is_dir()

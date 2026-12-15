"""Tool `generar_informe_pdf`: genera el PDF del análisis con el Modelo Diamante (spec §6.5).

Escritura segura:
- Solo dentro de `CTI_INFORMES_DIR`. El nombre se arma con la fecha y el objetivo sanitizado
  (`[A-Za-z0-9_-]`): el usuario no elige la ruta.
- El archivo se crea con `O_CREAT | O_EXCL` (y `O_NOFOLLOW` donde exista): nunca sobrescribe un
  informe anterior ni sigue un enlace simbólico plantado. Si el nombre existe, sufijo `_2`, `_3`…

Apertura segura (solo con `abrir: true`):
- Solo el archivo recién generado, verificando que su ruta resuelta esté dentro de la carpeta.
- `subprocess.Popen([...], shell=False)` con stdin/stdout/stderr a `/dev/null`: el visor no
  hereda el stdout del servidor, que es el canal del protocolo MCP.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import subprocess  # noqa: S404 - uso acotado: abrir el PDF generado, sin shell
import sys
from pathlib import Path
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from mcp_agente_cti.dependencias import Dependencias
from mcp_agente_cti.models import InformeDiamante
from mcp_agente_cti.pdf.generador import generar_pdf
from mcp_agente_cti.validators import sanitizar_nombre_archivo

log = logging.getLogger(__name__)

MAX_SUFIJOS = 999
ESPERA_VISOR_S = 3.0


def guardar_pdf(contenido: bytes, informe: InformeDiamante, carpeta: Path) -> Path:
    """Escribe el PDF en `carpeta` con un nombre nuevo. Devuelve la ruta absoluta."""
    carpeta = carpeta.resolve()
    carpeta.mkdir(mode=0o700, parents=True, exist_ok=True)
    base = f"{informe.fecha.isoformat()}_{sanitizar_nombre_archivo(informe.objetivo)}"
    banderas = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    banderas |= getattr(os, "O_BINARY", 0)
    for n in range(1, MAX_SUFIJOS + 1):
        ruta = carpeta / (f"{base}.pdf" if n == 1 else f"{base}_{n}.pdf")
        if ruta.parent != carpeta:  # defensa en profundidad: el nombre ya está sanitizado
            raise OSError("ruta de salida fuera de la carpeta de informes")
        try:
            descriptor = os.open(ruta, banderas, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(descriptor, "wb") as archivo:
            archivo.write(contenido)
        return ruta
    raise OSError(f"hay más de {MAX_SUFIJOS} informes con el nombre {base}")


def abrir_pdf(ruta: Path, carpeta: Path) -> tuple[bool, str | None]:
    """Abre el PDF con el visor del sistema. Devuelve (abierto, aviso)."""
    try:
        ruta = ruta.resolve(strict=True)
    except OSError:
        return False, "El PDF no existe; no se abrió."
    if not ruta.is_relative_to(carpeta.resolve()) or ruta.suffix.lower() != ".pdf":
        return False, "Solo se abren PDFs generados en la carpeta de informes."

    if sys.platform.startswith("win"):  # pragma: no cover - probado solo en Linux
        try:
            os.startfile(ruta)  # type: ignore[attr-defined]  # noqa: S606
        except OSError as e:
            return False, f"No se pudo abrir el visor: {e.strerror or e}"
        return True, None

    programa = "open" if sys.platform == "darwin" else "xdg-open"
    ejecutable = shutil.which(programa)
    if ejecutable is None:
        return False, f"No se encontró `{programa}`: abre el archivo manualmente."
    try:
        proceso = subprocess.Popen(  # noqa: S603 - sin shell; único argumento: ruta verificada
            [ejecutable, str(ruta)],
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
    except OSError as e:
        return False, f"No se pudo abrir el visor: {e.strerror or e}"
    try:
        codigo = proceso.wait(timeout=ESPERA_VISOR_S)
    except subprocess.TimeoutExpired:
        return True, None  # sigue en ejecución: el visor se está abriendo
    if codigo != 0:
        return False, (
            f"`{programa}` terminó con código {codigo} (¿sistema sin entorno gráfico?). "
            "El PDF quedó generado: ábrelo manualmente."
        )
    return True, None


async def generar_informe_pdf(
    informe: InformeDiamante, abrir: bool, deps: Dependencias
) -> dict[str, Any]:
    """Implementación de la tool, separada del registro para poder probarla directamente."""
    carpeta = deps.config.informes_dir
    try:
        contenido, paginas = await asyncio.to_thread(generar_pdf, informe)
        ruta = await asyncio.to_thread(guardar_pdf, contenido, informe, carpeta)
    except OSError as e:
        log.warning("No se pudo escribir el informe en %s: %s", carpeta, e)
        return {"error": f"No se pudo escribir el informe en {carpeta}: {e.strerror or e}"}
    except Exception:
        log.exception("Error interno al generar el PDF")
        return {"error": "Error interno al generar el PDF; revisa el log del servidor"}

    log.info("Informe generado: %s (%d páginas)", ruta.name, paginas)
    resultado: dict[str, Any] = {
        "ruta": str(ruta),
        "nombre_archivo": ruta.name,
        "paginas": paginas,
        "abierto": False,
    }
    if abrir:
        abierto, aviso = await asyncio.to_thread(abrir_pdf, ruta, carpeta)
        resultado["abierto"] = abierto
        if aviso:
            resultado["aviso"] = aviso
    return resultado


def registrar(servidor: MCPServer, deps: Dependencias) -> None:
    """Registra `generar_informe_pdf` en el servidor."""

    @servidor.tool(
        name="generar_informe_pdf",
        annotations=ToolAnnotations(
            title="Generar informe PDF",
            read_only_hint=False,
            destructive_hint=False,
            idempotent_hint=False,
            open_world_hint=False,
        ),
    )
    async def generar_informe_pdf_tool(
        informe: Annotated[
            InformeDiamante,
            Field(
                description="Análisis completo con el Modelo Diamante (esquema en "
                "cti://esquema/informe)."
            ),  # fmt: skip
        ],
        abrir: Annotated[
            bool,
            Field(description="Abrir el PDF en el visor del sistema. Solo si el usuario lo pide."),
        ] = False,
    ) -> dict[str, Any]:
        """Genera un informe PDF a partir del análisis con el Modelo Diamante ya redactado.

        Úsala solo cuando el usuario apruebe generar el PDF, después de mostrarle el análisis.
        Completa cada vértice solo con evidencia consultada; si no hay evidencia, dilo y usa
        confianza baja. Declara `modelo_analisis` y el `origen` de cada referencia (no presentes
        evidencia web como `mcp`). Las secciones `cronologia`, `vulnerabilidades`, `impacto`,
        `tecnicas_detalle` y `deteccion` son opcionales: complétalas si hay evidencia, sin
        rellenar. El esquema completo está en el resource `cti://esquema/informe` y la guía en
        `cti://guia/modelo-diamante`.

        Usa `abrir: true` solo si el usuario pide explícitamente abrir el PDF.

        Devuelve `ruta` (absoluta, para que el usuario la copie), `nombre_archivo`, `paginas` y
        `abierto`; si la apertura falla, el PDF igual queda generado y se indica en `aviso`.
        Nunca sobrescribe un informe anterior. Los IOCs se muestran defanged en el PDF.
        Ante un fallo al escribir devuelve `{"error": "..."}`.
        """
        return await generar_informe_pdf(informe, abrir, deps)

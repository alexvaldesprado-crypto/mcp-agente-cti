"""Genera `docs/demo.gif` con las páginas del PDF de ejemplo.

Uso (desde la raíz del proyecto; requiere `pdftoppm`, del paquete poppler-utils):

    uv run python scripts/generar_demo.py

El informe sale de `tests/fixtures/informe_ejemplo.json` (datos inventados), así que el GIF
no contiene datos de investigaciones reales. Script de desarrollo: no forma parte del servidor.
"""

from __future__ import annotations

import json
import logging
import shutil
import subprocess  # noqa: S404 - solo para invocar pdftoppm, sin shell
import sys
import tempfile
from pathlib import Path

from PIL import Image

from mcp_agente_cti.models import InformeDiamante
from mcp_agente_cti.pdf.generador import generar_pdf

RAIZ = Path(__file__).resolve().parents[1]
FIXTURE = RAIZ / "tests" / "fixtures" / "informe_ejemplo.json"
SALIDA = RAIZ / "docs" / "demo.gif"
ANCHO = 760
PAUSA_MS = 4000

log = logging.getLogger("generar_demo")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    pdftoppm = shutil.which("pdftoppm")
    if pdftoppm is None:
        log.error("No se encontró pdftoppm (instala poppler-utils).")
        return 1

    informe = InformeDiamante(**json.loads(FIXTURE.read_text(encoding="utf-8")))
    contenido, paginas = generar_pdf(informe)
    with tempfile.TemporaryDirectory() as tmp:
        pdf = Path(tmp) / "informe.pdf"
        pdf.write_bytes(contenido)
        subprocess.run(  # noqa: S603 - ejecutable resuelto y argumentos fijos
            [pdftoppm, "-png", "-r", "110", str(pdf), str(Path(tmp) / "pagina")],
            check=True,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        )
        cuadros = []
        for png in sorted(Path(tmp).glob("pagina-*.png")):
            with Image.open(png) as imagen:
                alto = round(imagen.height * ANCHO / imagen.width)
                cuadro = imagen.convert("RGB").resize((ANCHO, alto), Image.Resampling.LANCZOS)
                cuadros.append(cuadro.quantize(colors=256, method=Image.Quantize.MEDIANCUT))

    SALIDA.parent.mkdir(parents=True, exist_ok=True)
    cuadros[0].save(
        SALIDA, save_all=True, append_images=cuadros[1:], duration=PAUSA_MS, loop=0, optimize=True
    )
    log.info(
        "%s: %d páginas, %d KB", SALIDA.relative_to(RAIZ), paginas, SALIDA.stat().st_size // 1024
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# mcp-agente-cti

Servidor [MCP](https://modelcontextprotocol.io) local, en Python, que da a Claude (Claude Desktop o
Claude Code) herramientas de **Cyber Threat Intelligence**: consulta CVEs, indicadores de
compromiso (IOCs) y MITRE ATT&CK, y genera **informes PDF con el Modelo Diamante**.

El razonamiento lo hace Claude, con tu propia cuenta. El servidor solo consulta las fuentes,
normaliza los datos y genera el PDF: **no llama a ningún LLM ni necesita una API key de
Anthropic**. Como MCP es un estándar abierto, también se puede conectar a
[otros clientes y modelos](#otros-clientes-y-modelos).

![Informe PDF de ejemplo generado por el servidor](docs/demo.gif)

*Informe de ejemplo sobre CVE-2024-3400. La atribución y los IOCs son inventados.*

## Qué es y qué no es

Es un programa local que le da herramientas a un asistente de IA. **No incluye ninguna IA**: el
producto son las herramientas y el formato del informe, y el modelo es intercambiable.

| Pieza | Qué hace | Ejemplo |
|---|---|---|
| Cliente (*host*) | Conversa contigo y conecta las otras piezas | Claude Code, Claude Desktop |
| Modelo | Razona, elige las tools y redacta el análisis | Claude |
| Servidor MCP | Consulta las fuentes y genera el PDF | `mcp-agente-cti` |

## Cómo funciona

```
Claude Desktop / Claude Code  ── decide qué consultar, analiza y redacta
        │ stdio (local)
mcp-agente-cti                ── valida, consulta, normaliza, cachea y genera el PDF
        │ HTTPS (solo lectura)
NVD · CISA KEV · FIRST EPSS · MITRE ATT&CK · VirusTotal · abuse.ch · AbuseIPDB
```

1. El cliente inicia el servidor en tu equipo y recibe la lista de tools con su descripción.
2. Tú escribes lo que necesitas, por ejemplo "investiga APT28".
3. El modelo lee tu mensaje y las descripciones, y decide qué tools usar.
4. El servidor valida la entrada, consulta las fuentes y devuelve los datos.
5. El modelo los analiza y te responde. Si pides el PDF, envía el análisis al servidor, que lo
   genera en tu equipo.

> **Privacidad:** aunque el servidor es local, tus mensajes y los resultados de las tools llegan
> al proveedor del modelo (salvo que uses un modelo local), y los IOCs que consultas, a las
> fuentes de reputación. Tenlo en cuenta con casos confidenciales.

### Tools

| Tool | Qué hace |
|---|---|
| `buscar_cve(cve_id)` | CVE en NVD (CVSS, CWE, productos, referencias), estado en CISA KEV y probabilidad de explotación EPSS |
| `buscar_actor(nombre)` | Grupo de MITRE ATT&CK por nombre, alias o ID (p. ej. "Fancy Bear" → APT28), con sus técnicas y software |
| `buscar_tecnica(tecnica_id)` | Técnica o subtécnica de ATT&CK con tácticas, mitigaciones y estrategias de detección |
| `consultar_ioc(valor, tipo?)` | Reputación de una IP, dominio, URL o hash en VirusTotal y fuentes opcionales; detecta el tipo solo |
| `generar_informe_pdf(informe, abrir?)` | PDF del análisis con el Modelo Diamante en tu carpeta de informes |

Además expone el prompt **`investigar_amenaza(objetivo, contexto?)`**, que guía a Claude en una
investigación completa (es una plantilla opcional: las tools funcionan igual sin ella), y dos
resources: `cti://esquema/informe` (JSON Schema del informe) y
`cti://guia/modelo-diamante` (vértices y criterios de confianza).

### Contenido del informe

Resumen ejecutivo, Modelo Diamante, técnicas ATT&CK, IOCs *defanged*, recomendaciones por plazo,
limitaciones y referencias. Cuando hay evidencia, también cronología, vulnerabilidades
relacionadas, impacto por ámbito y detección. Las secciones opcionales sin datos no aparecen, así
que la extensión depende del caso.

La sección **Trazabilidad** muestra qué modelo hizo el análisis y de dónde salió cada referencia:

| Origen | Significado |
|---|---|
| `mcp` | Dato devuelto por una tool de este servidor |
| `web_leida` | Página pública que leyó Claude |
| `web_resumen` | Solo se vio el resumen de un buscador (confianza baja) |
| `usuario` | Aportada por el usuario |

El modelo y el origen los **declara Claude**. El servidor solo rechaza un origen `mcp` cuya URL no
corresponda a sus fuentes; no puede comprobar el resto.

### Fuentes

| Fuente | Para qué | Clave |
|---|---|---|
| [NVD](https://nvd.nist.gov/) | Datos del CVE | Opcional ([pedir](https://nvd.nist.gov/developers/request-an-api-key)); sin ella el límite es más bajo |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Explotación activa conocida | No |
| [FIRST EPSS](https://www.first.org/epss/) | Probabilidad de explotación | No |
| [MITRE ATT&CK](https://attack.mitre.org/) | Actores, técnicas, software | No (bundle STIX, caché de 7 días) |
| [VirusTotal](https://www.virustotal.com/) | Reputación de IOCs | Requerida para `consultar_ioc` ([cuenta gratuita](https://www.virustotal.com/gui/my-apikey)) |
| [abuse.ch](https://abuse.ch/) (ThreatFox, URLhaus, MalwareBazaar) | IOCs y familias de malware | Opcional ([Auth-Key](https://auth.abuse.ch/)) |
| [AbuseIPDB](https://www.abuseipdb.com/) | Reputación de IPs | Opcional ([API key](https://www.abuseipdb.com/account/api)) |

Sin ninguna clave funcionan los CVEs y ATT&CK; `consultar_ioc` responde `disponible: false`.

## Requisitos

- [uv](https://docs.astral.sh/uv/getting-started/installation/) (instala por su cuenta la
  versión de Python que fija el proyecto, 3.14; el código es compatible con 3.11 o superior).
- git.
- Un cliente compatible con MCP y acceso a un modelo. El servidor no exige ninguna suscripción,
  pero el cliente puede hacerlo: Claude Code
  [requiere un plan de pago o una cuenta de Console](https://code.claude.com/docs/en/setup).
- Opcional, para abrir el PDF automáticamente: `xdg-open` (Linux) u `open` (macOS).

## Instalación

```bash
git clone https://github.com/alexvaldesprado-crypto/mcp-agente-cti.git
cd mcp-agente-cti
uv sync
uv run pytest -q          # opcional: los tests no usan la red
```

### Claves y carpetas

```bash
cp .env.example .env
chmod 600 .env
```

Edita `.env` y completa las claves que tengas (todas son opcionales):

```ini
NVD_API_KEY=
VT_API_KEY=
ABUSECH_AUTH_KEY=
ABUSEIPDB_API_KEY=
CTI_CACHE_DIR=./cache
CTI_INFORMES_DIR=./informes
LOG_LEVEL=INFO
```

Las rutas relativas se resuelven contra la carpeta del proyecto, no contra el directorio desde el
que Claude lanza el servidor. `CTI_INFORMES_DIR` puede ser absoluta, por ejemplo una carpeta
sincronizada con tu nube.

### Registro en Claude Code

Desde la carpeta del proyecto:

```bash
claude mcp add agente-cti -- uv run --directory "$PWD" mcp-agente-cti
claude mcp list           # debe mostrar agente-cti: ✔ Connected
```

### Registro en Claude Desktop

Agrega esto a `claude_desktop_config.json` (en macOS,
`~/Library/Application Support/Claude/`; en Windows, `%APPDATA%\Claude\`) y reinicia Claude
Desktop:

```json
{
  "mcpServers": {
    "agente-cti": {
      "command": "uv",
      "args": ["run", "--directory", "/ruta/absoluta/mcp-agente-cti", "mcp-agente-cti"]
    }
  }
}
```

Si Claude Desktop no encuentra `uv`, usa su ruta absoluta en `command` (la muestra `which uv`).

### Otros clientes y modelos

El servidor se conecta al **cliente**, no directamente al modelo. Cualquier cliente que admita
servidores MCP locales por stdio lo inicia con el mismo comando:

```bash
uv run --directory /ruta/absoluta/mcp-agente-cti mcp-agente-cti
```

| Cliente | Cómo registrarlo |
|---|---|
| [Codex CLI](https://learn.chatgpt.com/docs/extend/mcp?surface=cli) | `codex mcp add agente-cti -- uv run --directory /ruta/absoluta/mcp-agente-cti mcp-agente-cti` |
| [Gemini CLI](https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md) | El JSON de Claude Desktop, en `~/.gemini/settings.json` |
| [GitHub Copilot en VS Code](https://code.visualstudio.com/docs/copilot/reference/mcp-configuration) | El mismo JSON, en `~/.copilot/mcp-config.json`, con `"type": "stdio"` y `"tools": ["*"]` dentro de `agente-cti` |
| [LM Studio](https://lmstudio.ai/docs/app/mcp) (modelos locales) | El mismo JSON, en *Program > Install > Edit mcp.json* |

Si el archivo ya existe, agrega `agente-cti` dentro de su `mcpServers` en vez de reemplazarlo.

- **Solo se ha probado con Claude Code.** El resto se basa en la documentación de cada cliente,
  revisada en diciembre de 2026, y puede cambiar.
- **La calidad depende del modelo**: uno pequeño puede elegir mal las tools o no completar el
  esquema del informe. Además, no todos los clientes admiten prompts y resources.
- **ChatGPT en la web no puede usarlo**: se conecta a
  [servidores remotos por HTTP](https://developers.openai.com/api/docs/guides/developer-mode), y
  este es local.

### Compartirlo con otra persona

Basta con el enlace de este repositorio. Cada persona instala y ejecuta **su propia copia**, con
su cuenta del cliente y sus propias claves de API: no usa tu equipo ni tus datos. No compartas tu
`.env`.

## Uso

Pídeselo a Claude en lenguaje natural:

> Investiga CVE-2024-3400 para el sector bancario en Chile y analízalo con el Modelo Diamante.

> ¿Qué sabes de Fancy Bear? Dame sus técnicas principales.

> Revisa la reputación de `hxxp://ejemplo[.]example/descarga` *(acepta IOCs defanged)*.

O usa el prompt `investigar_amenaza` (en Claude Code: `/mcp__agente-cti__investigar_amenaza`).
Claude consulta las fuentes, te muestra el análisis y te pregunta si quieres el PDF. La
respuesta de `generar_informe_pdf` trae la ruta absoluta del archivo; si pides abrirlo, se abre
en tu visor de PDF.

## Seguridad

La seguridad del propio servidor es parte del proyecto:

- **Nunca contacta un IOC.** Solo consulta las APIs de reputación, con sus URLs fijas en el
  código; ningún parámetro puede cambiar el host de destino. Las IPs privadas, de loopback y de
  metadatos de nube se rechazan.
- **Validación estricta** de cada entrada (CVE, ID de técnica, IP, dominio, URL, hash) antes de
  cualquier petición.
- **El contenido de terceros es dato, no instrucción**: cada campo se trunca a 2.000 caracteres
  y la respuesta lleva `contenido_externo: true`, para resistir inyección de prompts.
- **Secretos solo en `.env`**: nunca se cargan en el entorno del proceso, se redactan de los
  logs y no aparecen en las respuestas. `gitleaks` revisa el historial.
- **stdio limpio**: nada escribe en `stdout`; los logs van a `stderr`.
- **HTTP defensivo**: timeout de 10 s, sin seguir redirecciones, tamaño máximo de respuesta,
  reintentos acotados y límite de ritmo por fuente.
- **PDF seguro**: el texto se escapa (el marcado de reportlab podría incrustar imágenes locales
  o enlaces), los IOCs se muestran *defanged* y generar el PDF no produce tráfico de red.
- **Escritura acotada**: solo en `CTI_CACHE_DIR` y `CTI_INFORMES_DIR`, con permisos 0600/0700,
  nombres sanitizados, sin sobrescribir informes anteriores ni seguir enlaces simbólicos.
- **Apertura del PDF** sin shell, solo del archivo recién generado y sin heredar el stdout del
  servidor.
- Dependencias revisadas con `pip-audit`.

La especificación completa, con el modelo de amenazas, está en [`docs/spec.md`](docs/spec.md).

## Desarrollo

```bash
uv run pytest -q                              # tests (sin red: respx y fixtures)
uv run ruff check . && uv run ruff format .   # lint y formato
uv run pip-audit                              # vulnerabilidades en dependencias
gitleaks detect -v --source .                 # secretos en el historial
npx @modelcontextprotocol/inspector uv run mcp-agente-cti   # probar las tools a mano
uv run python scripts/generar_demo.py         # regenerar docs/demo.gif (requiere pdftoppm)
```

Los fixtures de `tests/fixtures/` son públicos o inventados; su origen está en
[`tests/fixtures/README.md`](tests/fixtures/README.md).

## Limitaciones

- Los informes se generan con asistencia de IA: **valida los hallazgos antes de actuar**. El
  análisis puede cambiar según el modelo, aunque los datos de las tools sean los mismos.
- Claude puede complementar con fuentes web si el host lo permite; esa parte es menos reproducible
  que los datos de las tools.
- Las APIs gratuitas tienen límites de uso (VirusTotal: 4 consultas por minuto); la caché local
  reduce las repeticiones.
- Solo cubre ATT&CK Enterprise.
- Es un servidor local de un solo usuario; no expone transporte HTTP.

## Licencia

[MIT](LICENSE).

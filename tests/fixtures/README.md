# Fixtures

Respuestas de ejemplo para los tests (sin red). Solo datos públicos o inventados:

- `nvd_cve_2024_3400.json`: extracto de la respuesta pública de NVD para CVE-2024-3400 (la descripción en español es inventada).
- `kev_mini.json`: dos entradas públicas del catálogo CISA KEV; versión y fecha del catálogo inventadas.
- `epss_cve_2024_3400.json`: formato de la API de FIRST EPSS; valores aproximados, fecha inventada.
- `attck_mini_bundle.json`: extracto del bundle público de MITRE ATT&CK Enterprise 20.1 (`mitre-attack/attack-stix-data`): APT28, APT29, T1059, T1059.001, T1566, T1566.001, T1086 (revocada), CHOPSTICK, mitigaciones M1038/M1042/M1049, la estrategia de detección DET0455 con su analítica, las tácticas y sus relaciones. Se quitó `x_mitre_contents` de la colección y se recortaron las fuentes de log de los componentes de datos para reducir el tamaño.

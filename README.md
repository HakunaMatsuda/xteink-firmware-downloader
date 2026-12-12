# XTEINK Firmware Downloader

Herramienta interactiva de línea de comandos para descargar firmware oficial de XTEINK y firmware alternativo (Rescue OS, CrossPoint).

## Características

- **Interactivo**: menú en español para elegir modelo y tipo de firmware
- **Modelos soportados**:
  - XTEINK X4 Pro (ESP32-S3, 8MB flash) — firmware oficial cifrado (.xota)
  - XTEINK X4 (ESP32-C3, 4MB flash) — firmware oficial (.bin)
  - XTEINK X3 (ESP32-C3, 4MB flash) — firmware oficial (.bin)
- **Tipos de firmware**:
  - **Oficial**: descarga del API de XTEINK, descifra si es necesario
  - **Full-flash para otro firmware**: Rescue OS (rescate/region reset), CrossPoint (custom OS)
- **Versiones**: por defecto siempre la última disponible; versiones
  antiguas seleccionables con `--version` / `--list-versions` (ver [Versiones](#versiones))
- **Preparación de SD**: copia el firmware a la tarjeta SD para flasheo manual
- **Verificación**: tamaño y SHA256 del firmware descargado; una discrepancia
  **rechaza la descarga** (el binario no queda en disco) salvo con `--force`

## Uso

```bash
# Ejecutar la herramienta
./bin/xteink-fw

# O con Python directamente
python3 bin/xteink-fw

# Versión concreta y listado de disponibles
./bin/xteink-fw --version 7.6.8
./bin/xteink-fw --list-versions

# Versión de la herramienta (nota: --version <VER> es la versión de FIRMWARE)
./bin/xteink-fw --tool-version

# Aceptar una descarga cuyo tamaño/hash no cuadra (solo avisa)
./bin/xteink-fw --force
```

La herramienta te pedirá:
1. Modelo del dispositivo (X4 Pro, X4, X3)
2. Tipo de firmware (Oficial, Rescue OS, CrossPoint)
3. Región (Inglés/Chino) para firmware oficial
4. Versión de firmware (por defecto **la última disponible**; ver [Versiones](#versiones))
5. Si quieres copiar a la tarjeta SD (ruta montada)

## Versiones

**Por defecto siempre se descarga la última versión disponible**, sin
configuración: el firmware oficial sale de la API en vivo de XTEINK y
CrossPoint de la release más reciente en GitHub. Cuando el fabricante publica
una actualización, la herramienta la sirve sola, sin cambios de código.

- **Elegir una versión antigua**: menú interactivo (opción de versión tras
  elegir tipo) o `--version 7.6.8` en la CLI. El token se acepta con o sin
  prefijo `v`/`V`/`xteink-` y sin distinguir mayúsculas.
- **Ver qué hay disponible**: `--list-versions` muestra el historial local de
  firmware oficial y las releases de CrossPoint en vivo, y sale (funciona sin
  red para la parte oficial).
- **Límite del API oficial**: la API de XTEINK solo expone la última versión,
  no hay endpoint de historial. Las versiones antiguas del firmware oficial
  se sirven desde el historial local `FIRMWARE_VERSIONS` en `lib/firmware.py`
  (instantáneas reales de los CDN oficiales; si una URL rota, se elimina la
  entrada y el resto sigue funcionando). CrossPoint sí expone historial
  completo en GitHub.
- **Añadir una versión al historial**: agregar una entrada al final de la
  lista de `FIRMWARE_VERSIONS[modelo][region]` (más nueva primero) con los
  campos `version`, `download_url`, `size` y `sha256` copiados de la respuesta
  real de la API. Es la única tarea de mantenimiento; la descarga por defecto
  no la necesita.
- **Rescue OS**: una sola versión (v1.1), sin menú de selección.


## Requisitos

- Python 3.10+ (las anotaciones `str | None` de `lib/firmware.py` se evalúan en tiempo de ejecución y exigen 3.10)
- Dependencias de runtime (ver `requirements.txt`):
  ```bash
  pip install -r requirements.txt
  ```
  Solo `cryptography` (para descifrar firmware .xota del X4 Pro); su importación es perezosa, el resto de la herramienta funciona sin ella.
- Opcional: `esptool` (para flashear por USB)
  ```bash
  pip install esptool pyserial
  ```

## Estructura

```
xteink-firmware-downloader/
├── bin/
│   ├── xteink-fw              # Script principal interactivo
│   └── xteink_nvs_region.py   # CLI de región NVS vía esptool (ver docs/nvs-region.md)
├── lib/
│   └── firmware.py            # Lógica de descarga y descifrado
├── docs/
│   ├── sd-flash-guide.md      # Guía de flasheo por SD
│   └── nvs-region.md          # Guía de región NVS
├── tests/
│   ├── correr.py              # Suite de verificación (imports de lib/)
│   ├── comprobar-lint.py      # Lint ratchet (ruff)
│   ├── comprobar-tipos.py     # Compilación de módulos Python
│   └── comprobar-secretos.py  # Búsqueda de secretos offline
├── requirements.txt           # Dependencia de runtime (cryptography)
├── README.md
└── LICENSE
```

## Endpoints de firmware

| Modelo | API Endpoint | device_type |
|--------|-------------|-------------|
| X4 Pro | `api-prod.xteink.cc` | `ESP32S3_X4_TL_SSD1677` |
| X4 | `api-prod.xteink.cc` / `api-prod.xteink.cn` | `ESP32C3` |
| X3 | `api-prod.xteink.cc` / `api-prod.xteink.cn` | `ESP32C3_X3` |

> **Fallback = instantáneas con fecha.** Cuando la API en vivo no responde, se
> usa el historial local `FIRMWARE_VERSIONS` en `lib/firmware.py`. Sus URLs,
> `size` y `sha256` son una **copia puntual** de los CDN oficiales (las rutas
> del CDN llevan marca de subida, p. ej. `.../20260922_.../`), **no son
> estables**: si el proveedor rota o re-subee el binario, la URL puede dejar
> de funcionar y el hash fijado puede quedar desfasado. Una discrepancia de
> tamaño/hash **rechaza la descarga por defecto**: `download_file` borra el
> fichero y lanza `RuntimeError`; si sabes que el binario es correcto (p. ej.
> el CDN re-subió el mismo firmware), repite con `--force` para aceptarlo con
> un aviso. La descarga va a un `.part` y se renombra de forma atómica al
> terminar, así una descarga interrumpida nunca deja un binario parcial. La
> fuente primaria sigue siendo la API de actualización en vivo
> (`query_firmware_api`), que además siempre sirve la última versión.

## Descifrado .xota

El firmware de X4 Pro llega cifrado con AES-128-CTR:
- **Clave**: `4f2791b80dd75a6aef0d728a39a8c05e`
- **IV**: bytes 4-19 del archivo .xota
- **Saltar**: 182 bytes de metadatos después de descifrar

## License

MIT

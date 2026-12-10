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
- **Preparación de SD**: copia el firmware a la tarjeta SD para flasheo manual
- **Verificación**: SHA256 del firmware descargado

## Uso

```bash
# Ejecutar la herramienta
./bin/xteink-fw

# O con Python directamente
python3 bin/xteink-fw
```

La herramienta te pedirá:
1. Modelo del dispositivo (X4 Pro, X4, X3)
2. Tipo de firmware (Oficial, Rescue OS, CrossPoint)
3. Región (Inglés/Chino) para firmware oficial
4. Si quieres copiar a la tarjeta SD (ruta montada)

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

> **Fallback = instantánea con fecha.** Cuando la API en vivo no responde, se usa
> `FIRMWARE_FALLBACK` en `lib/firmware.py`. Esas URLs, `size` y `sha256` son una
> **copia puntual** de los CDN oficiales (las rutas del CDN llevan marca de
> subida, p. ej. `.../20260922_.../`), **no son estables**: si el proveedor rota o
> re-subee el binario, la URL puede dejar de funcionar y el hash fijado puede
> quedar desfasado. `download_file` solo **avisa** de una discrepancia de
> tamaño/hash; no la rechaza. La fuente primaria sigue siendo la API de
> actualización en vivo (`query_firmware_api`).

## Descifrado .xota

El firmware de X4 Pro llega cifrado con AES-128-CTR:
- **Clave**: `4f2791b80dd75a6aef0d728a39a8c05e`
- **IV**: bytes 4-19 del archivo .xota
- **Saltar**: 182 bytes de metadatos después de descifrar

## License

MIT

# Guía de Región NVS — XTEINK X4 Pro

## Resumen
La región del firmware se almacena en la partición NVS de la flash:
- **Clave**: `xteink_sys.hw_calib.region`
- **Valores**: `0` = Unset, `1` = China, `2` = Global

## Ubicación en flash
| Partición | Offset | Tamaño |
|-----------|--------|--------|
| NVS       | 0x9000 | 20 KiB |
| otadata   | 0xE000 | 8 KiB  |
| app0      | 0x10000 | ... |
| app1      | 0x7A0000 | ... |

## Cambiar región

### Método 1: Rescue OS (recomendado)
1. Flashea Rescue OS v1.1 (ver `sd-flash-guide.md`).
2. En el menú Rescue OS, selecciona **"Stock FW Region Reset"**.
3. Elige el valor:
   - `0` = Unset
   - `1` = China
   - `2` = Global
4. Usa "Boot Other Slot" para volver al firmware stock.

> **Nota:** Este método solo cambia el byte de región. Para una globalización completa en Licorice, también se necesita firmware EN-oriented (cuerpo de firmware diferente).

### Método 2: Script Python (esptool + NVS)
```bash
# Requiere esptool y pyserial.
# CLI real del script vendorizado en bin/xteink_nvs_region.py:
#   python3 bin/xteink_nvs_region.py <port> <action>
# Acciones: read | dump | set-0 | set-2
# Ejemplo — leer la región actual:
python3 bin/xteink_nvs_region.py /dev/ttyUSB0 read
# Ejemplo — cambiar a Global (región 2):
python3 bin/xteink_nvs_region.py /dev/ttyUSB0 set-2
```

El script:
1. Conecta al dispositivo en modo ROM (mantén BOOT/IO0 mientras presionas POWER).
2. Lee la partición NVS.
3. Busca la clave `xteink_sys.hw_calib.region`.
4. Modifica el byte de región.
5. Reescribe la partición NVS.

> **Advertencia:** Este método requiere acceso serial. El dispositivo debe estar en modo ROM (pogo pin USB).

## Verificar región
- **Rescue OS**: El menú muestra la región actual.
- **App XTEINK Global**: Si la app se puede vincular, la región es correcta.
- **App XTEINK China (阅星曈)**: Solo funciona con región=1 (China).

## Referencias
- [NVS layout ESP32](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-reference/storage/nvs_flash.html)
- [Snouzy/xteink-x4p-rescue](https://github.com/Snouzy/xteink-x4p-rescue) — wiki

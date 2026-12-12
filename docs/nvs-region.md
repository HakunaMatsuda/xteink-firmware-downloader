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

#### Desviaciones locales (respecto del original vendorizado)
El script se vendorizó del original upstream, pero aplica tres correcciones
locales que NO alteran el comportamiento de escritura en flash:
1. `esptool` se busca en el `PATH` (`shutil.which`) y la ruta del venv
   `/tmp/xteink-venv/bin/esptool` queda solo como fallback (la ruta
   hardcodeada no existe en otras máquinas).
2. El backup de la NVS se guarda en el directorio actual con marca de tiempo
   (`xteink_nvs_backup_<fecha>.bin`) en vez de `/tmp` (se pierde al reiniciar
   y un nombre fijo se sobrescribe entre ejecuciones).
3. Se eliminó una línea placeholder muerta y peligrosa
   (`new_data[find_blob_offset(...)::] = new_data`): mutaba un buffer local
   que se descartaba sin usar; la reescritura real la hace `_rewrite_blob`.
   Pendiente: reportar estas correcciones upstream.

## Verificar región
- **Rescue OS**: El menú muestra la región actual.
- **App XTEINK Global**: Si la app se puede vincular, la región es correcta.
- **App XTEINK China (阅星曈)**: Solo funciona con región=1 (China).

## Referencias
- [NVS layout ESP32](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-reference/storage/nvs_flash.html)
- [Snouzy/xteink-x4p-rescue](https://github.com/Snouzy/xteink-x4p-rescue) — wiki

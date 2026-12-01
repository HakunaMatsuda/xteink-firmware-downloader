# Guía de Flasheo por SD — XTEINK X4 Pro (8MB flash)

## Requisito previo
- SD card FAT32 insertada y formateada
- Firmware `.bin` descargado (o desencriptado si era `.xota`)
- SD card montada en el PC

## Pasos

### 1. Copiar firmware a la SD
```bash
# Ejemplo con X4 Pro
cp firmware.bin /run/media/$USER/SD/
```

El archivo debe estar en la **raíz** de la SD card.

### 2. Apagar completamente el e-reader
- Mantén la tecla **Power** presionada ~10 segundos hasta que la pantalla se apague por completo.

### 3. Activar modo de flasheo desde SD
Con el dispositivo **apagado**:

1. Mantén presionada la tecla **Power** primero.
2. Sin soltar Power, añade **ambas teclas laterales** (Up y Down).
3. Mantén las tres teclas presionadas durante **~5 segundos**.
4. Suelta todas las teclas.

Deberías ver la pantalla **"Flash from SD card"**.

> **Nota:** El orden importa. Power primero, luego las teclas laterales.

### 4. Iniciar flasheo
- Usa las teclas Up/Down para navegar.
- Selecciona **"Flash now"** con la tecla Power.
- El dispositivo flasheará el firmware y se reiniciará automáticamente.

### 5. Verificar
- Espera ~30 segundos para que el dispositivo se reinicie.
- Verifica que el firmware arranca correctamente.

## Solución de problemas

### No aparece "Flash from SD card"
- Asegúrate de que el archivo `.bin` esté en la raíz de la SD.
- Prueba con otra SD card (algunas no son reconocidas).
- Verifica que la SD esté formateada como FAT32.

### Flash loop (pantalla en negro / reinicios)
- El firmware no es compatible con el hardware (8MB vs 16MB).
- Usa Rescue OS para recuperar:
  1. Copia `rescue-firmware.bin` a la raíz de la SD.
  2. Repite el proceso de flasheo.
  3. Desde Rescue OS, usa "Boot Other Slot" para volver al firmware stock.

### Firmware corrupto
- Verifica el SHA256 del firmware descargado.
- Re-descarga el firmware.
- Asegúrate de que la copia a la SD sea completa.

## Referencias
- [Snouzy/xteink-x4p-rescue](https://github.com/Snouzy/xteink-x4p-rescue) — wiki completo
- [CrossPoint issue #4441](https://github.com/crosspoint-reader/crosspoint-reader/issues/4441) — SD flash en X4 Pro CN bloqueada

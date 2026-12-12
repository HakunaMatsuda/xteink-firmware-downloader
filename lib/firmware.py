"""
XTEINK Firmware Downloader - Lógica de descarga y descifrado.

Soporta:
- X4 Pro (ESP32-S3, 8MB flash) — firmware oficial cifrado (.xota)
- X4 (ESP32-C3, 4MB flash) — firmware oficial (.bin)
- X3 (ESP32-C3, 4MB flash) — firmware oficial (.bin)
- Rescue OS (rescate/region reset)
- CrossPoint (custom OS)
"""

import hashlib
import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# Versión de la herramienta (única fuente de verdad; la CLI la imprime)
TOOL_VERSION = "1.1"

# ============================================================
# Configuración
# ============================================================

# API endpoints de XTEINK
API_PRODUCTION = {
    "x4_pro": {
        "url": "https://api-prod.xteink.cc/api/v1/check-update",
        "params": {
            "current_version": "V0.0.1",
            "device_type": "ESP32S3_X4_TL_SSD1677",
            "device_id": "script",
            "lng": "{lng}",
            "ota_type": "1",
        },
        "encrypted": True,  # Firmware .xota cifrado
    },
    "x4": {
        "url_en": "https://api-prod.xteink.cc/api/v1/check-update",
        "url_ch": "https://api-prod.xteink.cn/api/v1/check-update",
        "params": {
            "current_version": "V5.1.0",
            "device_type": "ESP32C3",
            "device_id": "script",
            "lng": "{lng}",
        },
        "encrypted": False,  # Firmware .bin plano
    },
    "x3": {
        "url_en": "https://api-prod.xteink.cc/api/v1/check-update",
        "url_ch": "https://api-prod.xteink.cn/api/v1/check-update",
        "params": {
            "current_version": "V5.1.0",
            "device_type": "ESP32C3_X3",
            "device_id": "script",
            "lng": "{lng}",
        },
        "encrypted": False,
    },
}

# Historial local de versiones de firmware oficial (fallback).
#
# INSTANTÁNEA CON FECHA (snapshot): estas URLs, `size` y `sha256` son una copia
# puntual de los CDN oficiales tomada en el momento de la captura (las rutas del
# CDN llevan marca de subida, p. ej. .../20260922_.../ y .../202610/23/...). No
# son estables: si el proveedor rota, borra o re-subee el binario, la URL puede
# dejar de responder y el `sha256`/`size` fijados pueden quedar desfasados.
# `download_file` RECHAZA la descarga si el tamaño/hash verificados no
# coinciden (el binario no se deja en disco); `--force` permite ignorar la
# verificación conscientemente. Por eso este fallback es un último recurso y la
# fuente primaria sigue siendo `query_firmware_api` (API de actualización en
# vivo).
#
# LISTA APPEND-ONLY (más nueva primero): nunca borrar ni modificar entradas
# viejas; una versión nueva se inserta al principio de la lista. La API oficial
# SOLO expone la última versión (no hay endpoint público de historial), así que
# las versiones antiguas solo existen aquí. Añade una entrada nueva cuando se
# capture una versión nueva (misma captura que el fallback anterior: versión,
# URL, size y sha256 reales; no inventar URLs).
FIRMWARE_VERSIONS = {
    "x4_pro": {
        "en": [
            {
                "version": "V7.6.8",
                "download_url": "https://overseas-cdn-file.xteink.com/firmware/encrypted/ESP32S3_X4_TL_SSD1677/457f03d2-0171-45fc-a18b-0792042bc40e/ota_type_1/xteink_app_update_x4pro_7.6.8_20260922_191833_227B_E7F6.xota",
                "size": 6250842,
                "sha256": "f68533a8c55c55144303605e6497a0178215d477ec2642375814e00612afe087",
            },
        ],
        "ch": [
            # Nunca se ha capturado una URL CH para X4 Pro; la entrada existe
            # para que `--list-versions` la muestre y el error sea explícito.
            {
                "version": "V7.6.8",
                "download_url": None,
                "size": 0,
                "sha256": None,
            },
        ],
    },
    "x4": {
        "en": [
            {
                "version": "V6.5.5",
                "download_url": "https://overseas-cdn-file.xteink.com/admin_uploads/firmware/202610/23/b9dced8c-45d7-4a2b-a13a-aed22e9e0bc0/V6.5.5-X4-EN-PROD-1023_101750.bin",
                "size": 0,
                "sha256": None,
            },
        ],
        "ch": [
            {
                "version": "V6.5.5",
                "download_url": "https://domestic-cdn-file.xteink.cn/admin_uploads/firmware/202610/23/751e134f-22b1-4a00-bbfa-0942593ef867/V6.5.5-X4-CH-PROD-1023_101750.bin",
                "size": 0,
                "sha256": None,
            },
        ],
    },
    "x3": {
        "en": [
            {
                "version": "V6.5.5",
                "download_url": "https://overseas-cdn-file.xteink.com/admin_uploads/firmware/202610/23/b9dced8c-45d7-4a2b-a13a-aed22e9e0bc0/V6.5.5-X3-EN-PROD-1023_101750.bin",
                "size": 0,
                "sha256": None,
            },
        ],
        "ch": [
            {
                "version": "V6.5.5",
                "download_url": "https://domestic-cdn-file.xteink.cn/admin_uploads/firmware/202610/23/751e134f-22b1-4a00-bbfa-0942593ef867/V6.5.5-X3-CH-PROD-1023_101750.bin",
                "size": 0,
                "sha256": None,
            },
        ],
    },
}


def _normalize_version_token(version: str) -> str:
    """Normalizar un token de versión: sin prefijo v/V, sin espacios, casefold."""
    token = version.strip()
    if token[:1] in ("v", "V"):
        token = token[1:]
    return token.casefold()


def _version_tokens(value: str) -> set:
    """
    Tokens comparables de una cadena de versión.

    Devuelve el token normalizado (sin prefijo v/V, casefold) y, si lleva el
    prefijo `xteink-`, también la variante sin ese prefijo. Sirve para emparejar
    el token que pide el usuario contra `tag_name`/`name` de una release de
    CrossPoint, que a veces viene como `xteink-2.1.0` y a veces como `2.1.0`.
    """
    token = _normalize_version_token(value)
    tokens = {token}
    if token.startswith("xteink-"):
        tokens.add(token[len("xteink-"):])
    return tokens


def get_fallback_info(model: str, region: str, version: str | None = None) -> dict:
    """
    Obtener una entrada del historial local (FIRMWARE_VERSIONS).

    Por defecto (version=None) devuelve la entrada MÁS NUEVA (primera de la
    lista). Con `version` busca en el historial local; si no existe, lanza un
    error listando las versiones disponibles.

    Args:
        model: 'x4_pro', 'x4', 'x3'
        region: 'en' o 'ch'
        version: Versión solicitada (None = la más nueva)

    Returns:
        Entrada de versión (dict con version, download_url, size, sha256)
    """
    if model not in FIRMWARE_VERSIONS or region not in FIRMWARE_VERSIONS[model]:
        raise RuntimeError(f"No hay historial local para {model} {region}")

    entries = FIRMWARE_VERSIONS[model][region]
    if not entries:
        raise RuntimeError(f"No hay versiones registradas para {model} {region}")

    if version is None:
        return entries[0]

    wanted = _normalize_version_token(version)
    for entry in entries:
        if _normalize_version_token(entry["version"]) == wanted:
            return entry

    disponibles = ", ".join(entry["version"] for entry in entries)
    raise RuntimeError(
        f"Versión {version} no registrada para {model} {region}. "
        f"Disponibles: {disponibles}"
    )

# URLs de firmware alternativo
# Rescue OS v1.1 se distribuye como adjunto de note.com (no hay release en GitHub).
# El ZIP contiene firmware.bin y bootloader-bin/x4pro_custom_idf601_bootloader.bin.
# `size`/`sha256` fijados de la captura real del adjunto (2026-12-12); si note.com
# re-subee el archivo, la verificación fallará y hay que recapturarlos.
RESCUE_OS_URLS = {
    "x4_pro": {
        "zip": "https://note.com/api/v2/attachments/download/76e13b99b10e57bdcf65ae3b8ea050e5",
        "version": "v1.1",
        "size": 343218,
        "sha256": "20e490bc83499539f2417770830a9ef718d0298d2a92920f174d472ab70ad3eb",
    },
}

CROSSPOINT_URLS = {
    "x4_pro": {
        "release": "https://api.github.com/repos/crosspoint-reader/crosspoint-reader/releases/latest",
        "releases": "https://api.github.com/repos/crosspoint-reader/crosspoint-reader/releases",
    },
}

# Clave de descifrado AES-128-CTR para .xota
XOTA_AES_KEY = bytes.fromhex("4f2791b80dd75a6aef0d728a39a8c05e")
XOTA_METADATA_SKIP = 182

# ============================================================
# Funciones de API
# ============================================================

def query_firmware_api(model: str, region: str = "en") -> dict:
    """
    Consultar la API de XTEINK para obtener información de firmware.

    Args:
        model: 'x4_pro', 'x4', 'x3'
        region: 'en' o 'ch'

    Returns:
        dict con version, download_url, size, sha256, etc.
    """
    config = API_PRODUCTION[model]

    # Seleccionar URL según región
    if "url" in config:
        # X4 Pro: solo una URL
        url = config["url"]
    else:
        # X4/X3: URL según región
        url_key = "url_en" if region == "en" else "url_ch"
        url = config[url_key]

    # Construir query string (valores URL-encodeados)
    params = dict(config["params"])
    params["lng"] = region

    query_string = urllib.parse.urlencode(params)
    full_url = f"{url}?{query_string}"

    # Hacer request
    try:
        req = urllib.request.Request(full_url, headers={"User-Agent": "xteink-fw/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as e:
        raise RuntimeError(f"Error consultando API: {e}") from e
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Error consultando API: JSON inválido: {e}") from e

    if "data" not in data or data["data"] is None:
        raise RuntimeError("API no devolvió datos de firmware")

    return data["data"]


def download_file(
    url: str,
    output_path: str,
    expected_size: int = 0,
    expected_sha256: str | None = None,
    force: bool = False,
) -> str:
    """
    Descargar un archivo desde URL.

    La descarga va a un fichero `.part` y se renombra de forma atómica al
    terminar (una descarga interrumpida no deja un binario parcial que parezca
    válido). Si se proveen `expected_size`/`expected_sha256` y no coinciden, la
    descarga se RECHAZA: el fichero se borra y se lanza RuntimeError. Con
    `force=True` la discrepancia solo se advierte y el fichero se conserva.

    Args:
        url: URL a descargar
        output_path: Ruta de salida
        expected_size: Tamaño esperado en bytes (0 = no verificar)
        expected_sha256: SHA256 esperado (None = no verificar)
        force: Ignorar discrepancias de tamaño/hash (solo avisa)

    Returns:
        Ruta del archivo descargado

    Raises:
        RuntimeError: Si la verificación falla y force es False
    """
    print(f"  Descargando: {url}")
    print(f"  Guardando en: {output_path}")

    req = urllib.request.Request(url, headers={"User-Agent": "xteink-fw/1.0"})
    part_path = f"{output_path}.part"

    # Descargar con progreso
    try:
        with urllib.request.urlopen(req, timeout=60) as resp, open(part_path, "wb") as f:
            length_header = resp.headers.get("Content-Length") if resp.headers else None
            try:
                total_size = int(length_header) if length_header else 0
            except ValueError:
                total_size = 0
            downloaded = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                f.write(chunk)
                downloaded += len(chunk)
                mb_downloaded = downloaded / 1024 / 1024
                if total_size > 0:
                    percent = min(100, int(downloaded * 100 / total_size))
                    mb_total = total_size / 1024 / 1024
                    print(f"\r  Progreso: {percent}% ({mb_downloaded:.1f}/{mb_total:.1f} MB)", end="", flush=True)
                else:
                    print(f"\r  Progreso: {mb_downloaded:.1f} MB", end="", flush=True)
    except Exception as e:
        print(f"\n  Error de descarga: {e}")
        if os.path.exists(part_path):
            os.remove(part_path)
        raise

    print()  # Nueva línea
    os.replace(part_path, output_path)

    # Verificar tamaño
    actual_size = os.path.getsize(output_path)
    if expected_size > 0 and actual_size != expected_size:
        detail = f"tamaño esperado {expected_size}, obtenido {actual_size}"
        if not force:
            os.remove(output_path)
            raise RuntimeError(
                f"Verificación fallida: {detail}. "
                "No se deja el binario en disco; usa --force para ignorarlo."
            )
        print(f"  ⚠️  Advertencia (--force): {detail}")

    # Verificar SHA256
    if expected_sha256:
        sha256 = _compute_sha256(output_path)
        if sha256.lower() != expected_sha256.lower():
            detail = f"SHA256 no coincide (esperado {expected_sha256}, obtenido {sha256})"
            if not force:
                os.remove(output_path)
                raise RuntimeError(
                    f"Verificación fallida: {detail}. "
                    "No se deja el binario en disco; usa --force para ignorarlo."
                )
            print(f"  ⚠️  Advertencia (--force): {detail}")
        else:
            print(f"  ✓ SHA256 verificado: {sha256[:16]}...")

    return output_path


def _compute_sha256(file_path: str) -> str:
    """Calcular SHA256 de un archivo."""
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def _decrypt_xota(xota_path: str, output_path: str) -> str:
    """
    Descifrar firmware .xota (AES-128-CTR).

    Estructura del .xota:
    - Bytes 0-3: Magic (0x58544F54 = "XOT")
    - Bytes 4-19: IV (16 bytes)
    - Bytes 20+: Ciphertext

    Después de descifrar:
    - Saltar 182 bytes de metadatos
    - El resto es el firmware .bin
    """
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        raise RuntimeError(
            "Se requiere el paquete 'cryptography' para descifrar .xota.\n"
            "Instálalo con: pip install cryptography"
        )

    print("  Descifrando .xota (AES-128-CTR)...")

    with open(xota_path, "rb") as f:
        data = f.read()

    # Extraer IV
    if len(data) < 20:
        raise RuntimeError("Archivo .xota demasiado pequeño")

    iv = data[4:20]  # 16 bytes
    ciphertext = data[20:]

    # Descifrar
    cipher = Cipher(algorithms.AES(XOTA_AES_KEY), modes.CTR(iv))
    decryptor = cipher.decryptor()
    plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    # Saltar metadatos
    firmware = plaintext[XOTA_METADATA_SKIP:]

    # Guardar
    with open(output_path, "wb") as f:
        f.write(firmware)

    size = len(firmware)
    print(f"  ✓ Descifrado: {size} bytes ({size/1024/1024:.2f} MB)")

    return output_path


# ============================================================
# Funciones principales
# ============================================================

def default_download_dir() -> str:
    """
    Directorio de descarga por defecto, respetando el locale del sistema.

    Preferencia: ~/Descargas si existe; si no, la carpeta de descargas del
    escritorio (xdg-user-dir DOWNLOAD) y, como último recurso, ~/Downloads.
    Nunca se crea un directorio con nombre inventado.
    """
    descargas = Path.home() / "Descargas"
    if descargas.is_dir():
        return str(descargas)
    try:
        result = subprocess.run(
            ["xdg-user-dir", "DOWNLOAD"], capture_output=True, text=True, timeout=5,
            check=False,
        )
        xdg_dir = result.stdout.strip()
        if result.returncode == 0 and xdg_dir and os.path.isdir(xdg_dir):
            return xdg_dir
    except (OSError, subprocess.SubprocessError):
        pass
    return str(Path.home() / "Downloads")


def download_official_firmware(
    model: str,
    region: str,
    output_dir: str | None = None,
    version: str | None = None,
    force: bool = False,
) -> str:
    """
    Descargar firmware oficial de XTEINK.

    Por defecto (`version=None`) descarga LA ÚLTIMA versión disponible: consulta
    la API en vivo (fuente primaria) y, si falla, usa la entrada más nueva del
    historial local (FIRMWARE_VERSIONS). Con `version` explícita usa directamente
    la entrada de ese historial (la API solo expone la última versión, así que
    para versiones antiguas el historial local es la única fuente).

    Args:
        model: 'x4_pro', 'x4', 'x3'
        region: 'en' o 'ch'
        output_dir: Directorio de salida (default: carpeta de descargas del sistema)
        version: Versión solicitada; None/'latest'/'última' = la más nueva
        force: Ignorar discrepancias de tamaño/hash en la verificación

    Returns:
        Ruta del firmware descargado
    """
    if output_dir is None:
        output_dir = default_download_dir()

    os.makedirs(output_dir, exist_ok=True)

    # "latest"/"última"/vacío equivalen a None (la más nueva)
    if version is not None and version.strip().casefold() in ("latest", "ultima", "última", ""):
        version = None

    if version is not None:
        # Versión concreta: el historial local es la única fuente fiable
        # (la API oficial solo expone la última versión).
        print(f"\nBuscando {version} en el historial local para {model.upper()} ({region})...")
        info = get_fallback_info(model, region, version)
    else:
        # Última versión: API en vivo primero, historial local como fallback
        print(f"\nConsultando API de XTEINK para {model.upper()} ({region})...")
        try:
            info = query_firmware_api(model, region)
        except (RuntimeError, urllib.error.URLError, KeyError):
            print("  API no disponible, usando fallback...")
            info = get_fallback_info(model, region)

    firmware_version = info.get("version", "desconocida")
    download_url = info.get("download_url")
    size = info.get("size", 0)
    sha256 = info.get("sha256")

    if not download_url:
        raise RuntimeError(f"No hay URL de descarga para {model} {region} {firmware_version}")

    print(f"  Versión: {firmware_version}")
    print(f"  Tamaño: {size/1024/1024:.2f} MB" if size > 0 else "")

    # Descargar
    # Determinar extensión
    if download_url.endswith(".xota"):
        ext = ".xota"
    else:
        ext = ".bin"

    filename = f"xteink_{model}_{firmware_version}{ext}"
    output_path = os.path.join(output_dir, filename)

    download_file(download_url, output_path, size, sha256, force=force)

    # Descifrar si es .xota
    if download_url.endswith(".xota"):
        firmware_path = os.path.join(output_dir, f"xteink_{model}_{firmware_version}.bin")
        _decrypt_xota(output_path, firmware_path)
        # Limpiar .xota
        os.remove(output_path)
        return firmware_path
    else:
        return output_path


def download_rescue_os(model: str, output_dir: str | None = None, force: bool = False) -> dict:
    """
    Descargar Rescue OS (rescate/region reset).

    El firmware se distribuye como un único ZIP (adjunto de note.com) que
    contiene firmware.bin y el bootloader. Se descarga el ZIP y se extraen
    ambos binarios del mismo paquete. El ZIP se verifica contra el tamaño y
    sha256 fijados en RESCUE_OS_URLS (captura de 2026-12-12).

    Args:
        model: 'x4_pro'
        output_dir: Directorio de salida
        force: Ignorar discrepancias de tamaño/hash en la verificación del ZIP

    Returns:
        dict con paths de firmware y bootloader
    """
    import zipfile

    if output_dir is None:
        output_dir = os.path.join(default_download_dir(), "rescue-os")

    os.makedirs(output_dir, exist_ok=True)

    if model not in RESCUE_OS_URLS:
        raise RuntimeError(f"Rescue OS no disponible para {model}")

    urls = RESCUE_OS_URLS[model]

    # Descargar el ZIP (verificado contra size/sha256 fijados)
    zip_path = os.path.join(output_dir, f"rescue-os-{model}-{urls.get('version', 'latest')}.zip")
    download_file(
        urls["zip"],
        zip_path,
        urls.get("size", 0),
        urls.get("sha256"),
        force=force,
    )

    # Validar que es un ZIP
    if not zipfile.is_zipfile(zip_path):
        raise RuntimeError(f"El archivo descargado no es un ZIP válido: {zip_path}")

    # Extraer firmware y bootloader del ZIP
    firmware_path = os.path.join(output_dir, "rescue-os-firmware.bin")
    bootloader_path = os.path.join(output_dir, "rescue-bootloader.bin")

    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()

        # Buscar firmware.bin
        fw_entry = None
        for name in names:
            if name == "firmware.bin" or (name.endswith("firmware.bin") and "bootloader" not in name.lower()):
                fw_entry = name
                break
        if not fw_entry:
            raise RuntimeError(f"No se encontró firmware.bin en el ZIP. Contenido: {names}")

        # Buscar bootloader
        bl_entry = None
        for name in names:
            if "bootloader" in name.lower() and name.endswith(".bin"):
                bl_entry = name
                break
        if not bl_entry:
            raise RuntimeError(f"No se encontró el bootloader en el ZIP. Contenido: {names}")

        # Extraer
        print(f"  Extrayendo firmware: {fw_entry}")
        with zf.open(fw_entry) as src, open(firmware_path, "wb") as dst:
            dst.write(src.read())
        print(f"  ✓ Firmware: {os.path.getsize(firmware_path)} bytes")

        print(f"  Extrayendo bootloader: {bl_entry}")
        with zf.open(bl_entry) as src, open(bootloader_path, "wb") as dst:
            dst.write(src.read())
        print(f"  ✓ Bootloader: {os.path.getsize(bootloader_path)} bytes")

    return {
        "firmware": firmware_path,
        "bootloader": bootloader_path,
        "zip": zip_path,
    }


def list_crosspoint_releases(per_page: int = 30) -> list:
    """
    Listar releases de CrossPoint desde GitHub (más recientes primero).

    GitHub permite consultas sin autenticación (rate limit 60 req/h por IP).
    Devuelve la lista cruda de la API: cada elemento trae `tag_name`, `name`,
    `assets`, etc.

    Args:
        per_page: número máximo de releases a pedir (máximo 100 en GitHub)

    Returns:
        Lista de dicts (releases)
    """
    url = f"{CROSSPOINT_URLS['x4_pro']['releases']}?per_page={per_page}"
    req = urllib.request.Request(url, headers={"User-Agent": "xteink-fw/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as e:
        if getattr(e, "code", None) == 403:
            raise RuntimeError(
                "GitHub API devolvió 403 (límite de peticiones sin autenticación). "
                "Prueba de nuevo en unos minutos."
            ) from e
        raise RuntimeError(f"Error consultando API de GitHub: {e}") from e
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Error consultando API de GitHub: JSON inválido: {e}") from e

    if isinstance(data, list):
        return data

    raise RuntimeError("Respuesta inesperada de la API de GitHub")


def download_crosspoint(
    model: str,
    output_dir: str | None = None,
    version: str | None = None,
    force: bool = False,
) -> str:
    """
    Descargar firmware CrossPoint (custom OS).

    Por defecto (`version=None`) descarga LA ÚLTIMA release publicada en
    GitHub. Con `version` explícita busca esa versión entre las releases más
    recientes (la API de GitHub sí expone historial completo); el token se
    compara contra `tag_name`/`name` de cada release ignorando prefijos
    `v`/`V`/`xteink-` y mayúsculas.

    Si el asset de GitHub incluye `digest` (sha256), se verifica la descarga
    contra él además del tamaño.

    Args:
        model: 'x4_pro'
        output_dir: Directorio de salida
        version: Versión/release solicitada; None = la más reciente
        force: Ignorar discrepancias de tamaño/hash en la verificación

    Returns:
        Ruta del firmware descargado
    """
    if output_dir is None:
        output_dir = os.path.join(default_download_dir(), "crosspoint")

    os.makedirs(output_dir, exist_ok=True)

    if model not in CROSSPOINT_URLS:
        raise RuntimeError(f"CrossPoint no disponible para {model}")

    # Seleccionar la release
    if version is None:
        # Última release: endpoint /releases/latest
        print("\nObteniendo la última release de CrossPoint...")
        release_url = CROSSPOINT_URLS[model]["release"]
        req = urllib.request.Request(release_url, headers={"User-Agent": "xteink-fw/1.0"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            release_data = json.loads(resp.read().decode("utf-8"))
    else:
        # Versión concreta: listar releases y emparejar tag/name localmente
        print(f"\nBuscando {version} en las releases de CrossPoint...")
        wanted = _version_tokens(version)
        release_data = None
        disponibles = []
        for release in list_crosspoint_releases():
            tag = release.get("tag_name") or ""
            name = release.get("name") or ""
            disponibles.append(tag or name or "(sin nombre)")
            candidates = set()
            if tag:
                candidates |= _version_tokens(tag)
            if name:
                candidates |= _version_tokens(name)
            if candidates & wanted:
                release_data = release
                break

        if release_data is None:
            listado = ", ".join(disponibles) if disponibles else "(ninguna release publicada)"
            raise RuntimeError(
                f"Versión {version} no encontrada en las releases de CrossPoint. "
                f"Disponibles: {listado}"
            )

    # Buscar firmware.bin
    firmware_asset = None
    for asset in release_data.get("assets", []):
        if asset["name"].endswith("firmware.bin"):
            firmware_asset = asset
            break

    if not firmware_asset:
        raise RuntimeError("No se encontró firmware.bin en la release de CrossPoint")

    version_label = release_data.get("tag_name") or "unknown"
    download_url = firmware_asset["browser_download_url"]
    size = firmware_asset.get("size", 0)

    # GitHub expone `digest` (sha256) en los assets; usarlo si está disponible
    sha256 = None
    digest = firmware_asset.get("digest")
    if isinstance(digest, dict) and digest.get("algorithm") == "sha256":
        sha256 = digest.get("digest")

    print(f"  Versión: {version_label}")
    print(f"  Tamaño: {size/1024/1024:.2f} MB" if size > 0 else "")

    output_path = os.path.join(output_dir, f"crosspoint-{version_label}.bin")
    download_file(download_url, output_path, size, sha256, force=force)

    return output_path


def copy_to_sd(firmware_path: str, sd_mount: str) -> str:
    """
    Copiar firmware a la tarjeta SD montada.

    Args:
        firmware_path: Ruta del firmware
        sd_mount: Ruta del montado de la SD

    Returns:
        Ruta del firmware en la SD
    """
    import shutil

    if not os.path.isdir(sd_mount):
        raise RuntimeError(f"La SD no está montada en {sd_mount}")

    filename = os.path.basename(firmware_path)
    dest_path = os.path.join(sd_mount, filename)

    print(f"  Copiando a SD: {dest_path}")
    shutil.copy2(firmware_path, dest_path)

    # Verificar
    size = os.path.getsize(dest_path)
    print(f"  ✓ Copiado: {size/1024/1024:.2f} MB")

    return dest_path


# ============================================================
# Utilidades
# ============================================================

def list_sd_mounts() -> list:
    """Listar posibles montajes de SD."""
    mounts = []

    # Buscar en /media y /run/media
    for base in ["/media", "/run/media"]:
        if not os.path.isdir(base):
            continue
        for user in os.listdir(base):
            user_path = os.path.join(base, user)
            if not os.path.isdir(user_path):
                continue
            for mount in os.listdir(user_path):
                mount_path = os.path.join(user_path, mount)
                if os.path.isdir(mount_path):
                    mounts.append(mount_path)

    # También buscar en /mnt
    if os.path.isdir("/mnt"):
        for mount in os.listdir("/mnt"):
            mount_path = os.path.join("/mnt", mount)
            if os.path.isdir(mount_path):
                mounts.append(mount_path)

    return mounts


def print_sd_flash_instructions(model: str, sd_mount: str | None = None):
    """Imprimir instrucciones de flasheo por SD."""

    print("\n" + "=" * 60)
    print("INSTRUCCIONES DE FLASHEO POR SD CARD")
    print("=" * 60)

    if model == "x4_pro":
        print("""
1. Copia el firmware a la RAÍZ de la tarjeta SD
   (no en una subcarpeta)

2. Apaga completamente el dispositivo
   (mantén Power ~10 segundos)

3. Mantén presionado el botón POWER

4. Mientras mantienes Power, presiona AMBOS botones laterales

5. Suelta los botones cuando aparezca "Flash from SD card"

6. Selecciona "Flash now"

7. Espera a que termine el flasheo (~2-3 minutos)

8. El dispositivo se reiniciará automáticamente
""")
    else:
        print("""
1. Copia el firmware a la RAÍZ de la tarjeta SD
   (no en una subcarpeta)

2. Apaga completamente el dispositivo

3. Mantén presionado el botón de RESET (o Power + BOOT)

4. Suelta cuando aparezca la pantalla de flasheo

5. Selecciona "Flash now"

6. Espera a que termine el flasheo
""")

    print("=" * 60)
    print("AVISO: El flasheo borra todos los datos del dispositivo")
    print("       (excepto la tarjeta SD). Haz backup si es necesario.")
    print("=" * 60)


if __name__ == "__main__":
    # Test rápido
    print("Módulo firmware.py cargado correctamente")
    print(f"API endpoints disponibles: {list(API_PRODUCTION.keys())}")
    print(f"Versiones disponibles (historial local): {list(FIRMWARE_VERSIONS.keys())}")

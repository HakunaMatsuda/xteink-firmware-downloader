#!/usr/bin/env python3
"""Suite de pruebas offline de xteink-firmware-downloader.

No toca la red: la API se simula con `unittest.mock` y el fallback se
fuerza con un monkeypatch. Cifrado AES real contra `cryptography`
(round-trip de un .xota sintético).

Formato de salida (obligado para el gate `suite`):
    <n> pruebas | <n> comprobaciones ok | <n> fallos
Exit 0 si 0 fallos, 1 en caso contrario.

Uso:
    python3 tests/correr.py [--repo RUTA]
"""

import argparse
import importlib.util
import io
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

REPO = Path(os.environ.get("XTEINK_REPO") or Path(__file__).resolve().parents[1])

# ---------------------------------------------------------------------------
# Carga del módulo bajo prueba (cacheada)
# ---------------------------------------------------------------------------

_fw_module = None


def _firmware():
    global _fw_module
    if _fw_module is None:
        path = REPO / "lib" / "firmware.py"
        spec = importlib.util.spec_from_file_location("xteink_firmware", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _fw_module = mod
    return _fw_module


def _make_xota(plaintext: bytes) -> bytes:
    """Construye un .xota sintético cifrado (formato real: magic(4) + IV(16) +
    AES-128-CTR(metadata(182) + payload)). No usa la red ni claves reales de
    firmware; usa la propia clave del repo, que es pública ( hardcoded en
    download_x4pro_firmware.sh )."""
    fw = _firmware()
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    assert len(plaintext) >= fw.XOTA_METADATA_SKIP, (
        "el round-trip exige payload >= 182 bytes tras los 182 de metadata")
    metadata = bytes(range(fw.XOTA_METADATA_SKIP))
    iv = bytes(range(16))
    cipher = Cipher(algorithms.AES(fw.XOTA_AES_KEY), modes.CTR(iv))
    enc = cipher.encryptor()
    ciphertext = enc.update(metadata + plaintext) + enc.finalize()
    return b"XTOR" + iv + ciphertext  # magic 4 bytes no validado por el descifrado


def _fake_urlopen(payload):
    """Simula urlopen devolviendo `payload` (bytes JSON) y captura las
    peticiones. Devuelve `(fake, captured)`; `captured` acumula los objetos
    `Request` recibidos para poder inspeccionar `full_url` y headers."""
    captured = []

    class _Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.close()

    def fake(req, timeout=None):
        captured.append(req)
        return _Resp(payload)

    return fake, captured


class QueryApiTests(unittest.TestCase):
    def test_query_string_contains_lng_and_params(self):
        fw = _firmware()
        cfg = fw.API_PRODUCTION["x4_pro"]
        base = cfg["url"].split("?")[0]
        payload = (b'{"code":0,"data":{"software_version":"V9.9.9",'
                   b'"download_url":"https://example.test/fw.xota"}}')
        fake, captured = _fake_urlopen(payload)
        with patch.object(urllib.request, "urlopen", fake):
            info = fw.query_firmware_api("x4_pro", region="ch")
        self.assertEqual(info["software_version"], "V9.9.9")
        req = captured[0]
        self.assertIsInstance(req, urllib.request.Request)
        self.assertTrue(req.full_url.startswith(base), req.full_url)
        self.assertIn("lng=ch", req.full_url)
        self.assertIn("device_type=ESP32S3_X4_TL_SSD1677", req.full_url)
        self.assertEqual(req.get_header("User-agent"), "xteink-fw/1.0")

    def test_x4_region_urls_differ_and_carry_lng(self):
        fw = _firmware()
        payload = (b'{"code":0,"data":{"software_version":"V1.0.0",'
                   b'"download_url":"https://example.test/fw.bin"}}')
        fake, captured = _fake_urlopen(payload)
        with patch.object(urllib.request, "urlopen", fake):
            fw.query_firmware_api("x4", region="en")
            url_en = captured[0].full_url
            fw.query_firmware_api("x4", region="ch")
            url_ch = captured[1].full_url
        self.assertNotEqual(url_en, url_ch)
        # x4/x3: en -> .cc, ch -> .cn (distintos hosts por región)
        self.assertIn("api-prod.xteink.cc", url_en)
        self.assertIn("api-prod.xteink.cn", url_ch)
        self.assertIn("lng=en", url_en)
        self.assertIn("lng=ch", url_ch)

    def test_missing_data_raises_runtime_error(self):
        fw = _firmware()
        fake, _ = _fake_urlopen(b'{"code":0,"data":null}')
        with (
            patch.object(urllib.request, "urlopen", fake),
            self.assertRaises(RuntimeError),
        ):
            fw.query_firmware_api("x4", region="en")

    def test_api_down_wraps_error_as_runtime_error(self):
        # query_firmware_api envuelve URLError/JSONDecodeError en RuntimeError
        fw = _firmware()
        with (
            patch.object(urllib.request, "urlopen",
                         side_effect=urllib.error.URLError("offline")),
            self.assertRaises(RuntimeError),
        ):
            fw.query_firmware_api("x4_pro", region="en")


class DecryptXotaRoundTripTests(unittest.TestCase):
    def test_round_trip_with_real_aes(self):
        fw = _firmware()
        try:
            import cryptography  # noqa: F401
        except ImportError:
            self.skipTest("cryptography no instalado")
        payload = b"FIRMWARE-BINARIOS-" * 50  # 900 bytes > 182
        xota = _make_xota(payload)
        with tempfile.TemporaryDirectory() as td:
            xota_path = Path(td) / "fake.xota"
            out_path = Path(td) / "fake.bin"
            xota_path.write_bytes(xota)
            returned = fw._decrypt_xota(str(xota_path), str(out_path))
            self.assertEqual(returned, str(out_path))
            out = out_path.read_bytes()
            self.assertEqual(len(out), len(payload))
            self.assertEqual(out, payload)

    def test_too_small_file_raises(self):
        fw = _firmware()
        with tempfile.TemporaryDirectory() as td:
            xota_path = Path(td) / "small.xota"
            xota_path.write_bytes(b"x" * 10)
            out_path = Path(td) / "small.bin"
            with self.assertRaises(RuntimeError):
                fw._decrypt_xota(str(xota_path), str(out_path))


class FallbackInvariantsTests(unittest.TestCase):
    def test_fallback_entries_have_exact_keys(self):
        fw = _firmware()
        expected = {"version", "download_url", "size", "sha256"}
        for model, regions in fw.FIRMWARE_FALLBACK.items():
            for region, entry in regions.items():
                self.assertEqual(set(entry.keys()), expected,
                                 f"{model}/{region} claves {set(entry.keys())}")

    def test_x4_pro_ch_url_is_none(self):
        fw = _firmware()
        self.assertIsNone(fw.FIRMWARE_FALLBACK["x4_pro"]["ch"]["download_url"])

    def test_x4_pro_en_xota_metadata(self):
        fw = _firmware()
        entry = fw.FIRMWARE_FALLBACK["x4_pro"]["en"]
        self.assertEqual(entry["version"], "V7.6.8")
        self.assertEqual(entry["size"], 6250842)
        self.assertEqual(len(entry["sha256"]), 64)
        self.assertTrue(entry["download_url"].endswith(".xota"))


class FallbackDownloadRegressionTests(unittest.TestCase):
    """PR-6: la clave del fallback debe ser `download_url` (la que lee
    download_official_firmware). Antes era `url` y el fallback lanzaba
    RuntimeError en cuanto la API caía."""

    def _run(self, model, region, ext):
        """Ejecuta el flujo completo de fallback y devuelve un dict de
        comprobaciones calculadas DENTRO del TemporaryDirectory (fuera ya
        no existe el fichero)."""
        fw = _firmware()
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td)

            def fake_download(url, output_path, expected_size=0,
                              expected_sha256=None):
                Path(output_path).write_bytes(b"FALLOFFAKE")
                return str(output_path)

            def fake_decrypt(src, dst):
                Path(dst).write_bytes(b"DECR")
                return dst

            with (
                patch.object(fw, "query_firmware_api",
                             side_effect=urllib.error.URLError("offline")),
                patch.object(fw, "download_file", side_effect=fake_download),
            ):
                if ext == ".xota":
                    with patch.object(fw, "_decrypt_xota", fake_decrypt):
                        result = fw.download_official_firmware(model, region, str(out_dir))
                else:
                    result = fw.download_official_firmware(model, region, str(out_dir))
            p = Path(result)
            checks = {
                "path": result,
                "exists": p.exists(),
                "size": p.stat().st_size if p.exists() else -1,
            }
            if ext == ".xota":
                # el .xota intermedio debe haberse borrado tras descifrar
                checks["xota_removed"] = not p.with_suffix(".xota").exists()
            return checks

    def test_x4_en_bin_fallback_works(self):
        checks = self._run("x4", "en", ".bin")
        self.assertTrue(checks["path"].endswith("xteink_x4_V6.5.5.bin"),
                        checks["path"])
        self.assertTrue(checks["exists"])
        self.assertEqual(checks["size"], 10)  # b"FALLOFFAKE"

    def test_x4_pro_en_xota_fallback_works(self):
        checks = self._run("x4_pro", "en", ".xota")
        self.assertTrue(checks["path"].endswith("xteink_x4_pro_V7.6.8.bin"),
                        checks["path"])
        self.assertTrue(checks["exists"])
        self.assertEqual(checks["size"], 4)  # b"DECR" del fake decrypt
        self.assertTrue(checks["xota_removed"])

    def test_x4_pro_ch_none_url_raises(self):
        fw = _firmware()
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(fw, "query_firmware_api",
                         side_effect=urllib.error.URLError("offline")),
            self.assertRaises(RuntimeError),
        ):
            fw.download_official_firmware("x4_pro", "ch", td)


class CliSyntaxTests(unittest.TestCase):
    def test_help_exits_zero(self):
        import subprocess

        script = REPO / "bin" / "xteink-fw"
        proc = subprocess.run(
            [sys.executable, str(script), "--help"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--model", proc.stdout)

    def test_suite_help_exits_zero(self):
        import subprocess

        proc = subprocess.run(
            [sys.executable, str(REPO / "tests" / "correr.py"), "--help"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--repo", proc.stdout)


def main() -> int:
    global REPO, _fw_module
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=str(REPO), help="ruta del repo")
    args = parser.parse_args()
    REPO = Path(args.repo).resolve()
    _fw_module = None

    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(sys.modules[__name__])
    with open(os.devnull, "w") as devnull:
        runner = unittest.TextTestRunner(verbosity=0, stream=devnull)
        result = runner.run(suite)

    pruebas = result.testsRun
    fallos = len(result.failures) + len(result.errors)
    omitidas = len(result.skipped)
    ok = pruebas - fallos - omitidas
    print(f"{pruebas} pruebas | {ok} comprobaciones ok | {fallos} fallos")
    if omitidas:
        print(f"({omitidas} omitidas)")
    for test, tb in result.failures + result.errors:
        print(f"\n--- FALLO: {test} ---\n{tb}", file=sys.stderr)
    return 0 if fallos == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

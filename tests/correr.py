#!/usr/bin/env python3
"""Suite de pruebas offline de xteink-firmware-downloader.

No toca la red: la API se simula con `unittest.mock`, el historial local
de versiones (FIRMWARE_VERSIONS) y las releases de CrossPoint se fuerzan
con monkeypatch. Cifrado AES real contra `cryptography` (round-trip de un
.xota sintético).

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
from typing import ClassVar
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
        payload = (b'{"code":0,"data":{"version":"V9.9.9",'
                   b'"download_url":"https://example.test/fw.xota"}}')
        fake, captured = _fake_urlopen(payload)
        with patch.object(urllib.request, "urlopen", fake):
            info = fw.query_firmware_api("x4_pro", region="ch")
        self.assertEqual(info["version"], "V9.9.9")
        req = captured[0]
        self.assertIsInstance(req, urllib.request.Request)
        self.assertTrue(req.full_url.startswith(base), req.full_url)
        self.assertIn("lng=ch", req.full_url)
        self.assertIn("device_type=ESP32S3_X4_TL_SSD1677", req.full_url)
        self.assertEqual(req.get_header("User-agent"), "xteink-fw/1.0")

    def test_x4_region_urls_differ_and_carry_lng(self):
        fw = _firmware()
        payload = (b'{"code":0,"data":{"version":"V1.0.0",'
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
    """Invariants de `FIRMWARE_VERSIONS` (historial local, append-only)."""

    MODELS = ("x4_pro", "x4", "x3")
    REGIONS = ("en", "ch")

    def test_every_model_region_has_a_nonempty_history(self):
        fw = _firmware()
        for model in self.MODELS:
            self.assertIn(model, fw.FIRMWARE_VERSIONS)
            for region in self.REGIONS:
                entries = fw.FIRMWARE_VERSIONS[model][region]
                self.assertIsInstance(entries, list, f"{model}/{region}")
                self.assertGreater(len(entries), 0, f"{model}/{region} vacía")

    def test_entries_have_exact_keys(self):
        fw = _firmware()
        expected = {"version", "download_url", "size", "sha256"}
        for model, regions in fw.FIRMWARE_VERSIONS.items():
            for region, entries in regions.items():
                for entry in entries:
                    self.assertEqual(set(entry.keys()), expected,
                                     f"{model}/{region} claves {set(entry.keys())}")

    def test_x4_pro_ch_url_is_none(self):
        fw = _firmware()
        entries = fw.FIRMWARE_VERSIONS["x4_pro"]["ch"]
        for entry in entries:
            self.assertIsNone(entry["download_url"])
            self.assertIsNone(entry["sha256"])
            self.assertEqual(entry["size"], 0)

    def test_x4_pro_en_xota_metadata(self):
        fw = _firmware()
        entry = fw.get_fallback_info("x4_pro", "en")
        self.assertEqual(entry["version"], "V7.6.8")
        self.assertEqual(entry["size"], 6250842)
        self.assertEqual(len(entry["sha256"]), 64)
        self.assertTrue(entry["download_url"].endswith(".xota"))

    def test_get_fallback_info_defaults_to_newest_entry(self):
        fw = _firmware()
        for model in self.MODELS:
            for region in self.REGIONS:
                entries = fw.FIRMWARE_VERSIONS[model][region]
                newest = fw.get_fallback_info(model, region)
                self.assertIs(newest, entries[0], f"{model}/{region}")

    def test_get_fallback_info_matches_version_case_insensitively(self):
        fw = _firmware()
        entries = fw.FIRMWARE_VERSIONS["x4_pro"]["en"]
        version = entries[0]["version"]  # "V7.6.8"
        for variant in (version, version.lower(), version[1:], f"v{version.lower()[1:]}"):
            found = fw.get_fallback_info("x4_pro", "en", variant)
            self.assertEqual(found, entries[0], f"variante {variant!r}")

    def test_unknown_model_or_region_raises(self):
        fw = _firmware()
        with self.assertRaises(RuntimeError):
            fw.get_fallback_info("x99", "en")
        with self.assertRaises(RuntimeError):
            fw.get_fallback_info("x4", "jp")

    def test_unknown_version_raises_listing_available(self):
        fw = _firmware()
        version = fw.FIRMWARE_VERSIONS["x4_pro"]["en"][0]["version"]
        with self.assertRaises(RuntimeError) as ctx:
            fw.get_fallback_info("x4_pro", "en", "99.99.99")
        self.assertIn("no registrada", str(ctx.exception))
        self.assertIn(version, str(ctx.exception))  # lista las disponibles


class VersionSelectionTests(unittest.TestCase):
    """Selección de versión en `download_official_firmware` (sin red)."""

    SYNTHETIC: ClassVar[dict] = {
        "x4_pro": {
            "en": [
                {"version": "V9.9.9", "download_url": "https://example.test/new.xota",
                 "size": 10, "sha256": None},
                {"version": "V7.6.8", "download_url": "https://example.test/old.xota",
                 "size": 20, "sha256": None},
                {"version": "V6.5.5", "download_url": "https://example.test/oldest.bin",
                 "size": 30, "sha256": None},
            ],
            "ch": [
                {"version": "V7.6.8", "download_url": None, "size": 0, "sha256": None},
            ],
        },
    }

    def _run(self, model, region, version, *, api_down=False):
        """Ejecuta download_official_firmware con FIRMWARE_VERSIONS sintético,
        download_file y _decrypt_xota simulados."""
        fw = _firmware()
        with tempfile.TemporaryDirectory() as td:
            downloaded = []

            def fake_download(url, output_path, expected_size=0, expected_sha256=None):
                downloaded.append(url)
                Path(output_path).write_bytes(b"FAKE")
                return str(output_path)

            def fake_decrypt(src, dst):
                Path(dst).write_bytes(b"DECR")
                return dst

            api = (patch.object(fw, "query_firmware_api",
                                side_effect=urllib.error.URLError("offline"))
                   if api_down else
                   patch.object(fw, "query_firmware_api",
                                return_value={"version": "V9.9.9",
                                              "download_url": "https://example.test/api.xota",
                                              "size": 1, "sha256": None}))
            with (
                patch.dict(fw.FIRMWARE_VERSIONS, self.SYNTHETIC, clear=True),
                patch.object(fw, "download_file", side_effect=fake_download),
                api,
            ):
                if any(e["download_url"] and e["download_url"].endswith(".xota")
                       for e in fw.FIRMWARE_VERSIONS[model][region]):
                    with patch.object(fw, "_decrypt_xota", fake_decrypt):
                        result = fw.download_official_firmware(
                            model, region, td, version=version)
                else:
                    result = fw.download_official_firmware(
                        model, region, td, version=version)
            return result, downloaded

    def test_default_version_uses_api_latest(self):
        result, downloaded = self._run("x4_pro", "en", None)
        self.assertTrue(result.endswith("xteink_x4_pro_V9.9.9.bin"), result)
        self.assertEqual(downloaded, ["https://example.test/api.xota"])

    def test_latest_alias_is_treated_as_default(self):
        for alias in ("latest", "ultima", "última", ""):
            with self.subTest(alias=alias):
                _result, downloaded = self._run("x4_pro", "en", alias)
                self.assertEqual(downloaded, ["https://example.test/api.xota"])

    def test_explicit_older_version_uses_history_skipping_api(self):
        # la API está simulada pero NUNCA debe consultarse con versión explícita
        fw = _firmware()

        def forbidden(*_args, **_kwargs):
            raise AssertionError("la API no debe consultarse con versión explícita")

        with tempfile.TemporaryDirectory() as td:
            downloaded = []

            def fake_download(url, output_path, expected_size=0, expected_sha256=None):
                downloaded.append(url)
                Path(output_path).write_bytes(b"FAKE")
                return str(output_path)

            def fake_decrypt(src, dst):
                Path(dst).write_bytes(b"DECR")
                return dst

            with (
                patch.dict(fw.FIRMWARE_VERSIONS, self.SYNTHETIC, clear=True),
                patch.object(fw, "download_file", side_effect=fake_download),
                patch.object(fw, "query_firmware_api", side_effect=forbidden),
                patch.object(fw, "_decrypt_xota", fake_decrypt),
            ):
                result = fw.download_official_firmware("x4_pro", "en", td,
                                                       version="7.6.8")
        self.assertTrue(result.endswith("xteink_x4_pro_V7.6.8.bin"), result)
        self.assertEqual(downloaded, ["https://example.test/old.xota"])

    def test_unknown_version_error_does_not_touch_network(self):
        fw = _firmware()
        with (
            tempfile.TemporaryDirectory() as td,
            patch.dict(fw.FIRMWARE_VERSIONS, self.SYNTHETIC, clear=True),
            patch.object(fw, "query_firmware_api",
                         side_effect=AssertionError("no debe consultarse")),
            self.assertRaises(RuntimeError) as ctx,
        ):
            fw.download_official_firmware("x4_pro", "en", td, version="99.99.99")
        self.assertIn("no registrada", str(ctx.exception))
        self.assertIn("V9.9.9", str(ctx.exception))  # enumera lo disponible

    def test_api_down_falls_back_to_newest_history_entry(self):
        result, downloaded = self._run("x4_pro", "en", None, api_down=True)
        # con la API caída y un historial sintético, la más nueva es V9.9.9
        self.assertTrue(result.endswith("xteink_x4_pro_V9.9.9.bin"), result)
        self.assertEqual(downloaded, ["https://example.test/new.xota"])


class CrossPointVersionTests(unittest.TestCase):
    """Selección de release de CrossPoint con `list_crosspoint_releases`
    simulada (sin red)."""

    RELEASES: ClassVar[list] = [
        {"tag_name": "xteink-2.1.0", "name": "CrossPoint 2.1.0",
         "assets": [
             {"name": "firmware.bin",
              "browser_download_url": "https://example.test/new-firmware.bin",
              "size": 100},
             {"name": "bootloader.bin",
              "browser_download_url": "https://example.test/bootloader.bin",
              "size": 50},
         ]},
        {"tag_name": "2.0.0", "name": "CrossPoint 2.0.0",
         "assets": [
             {"name": "crosspoint-firmware.bin",
              "browser_download_url": "https://example.test/old-firmware.bin",
              "size": 90},
         ]},
    ]

    def _run(self, version):
        fw = _firmware()
        with tempfile.TemporaryDirectory() as td:
            downloaded = []

            def fake_download(url, output_path, expected_size=0, expected_sha256=None):
                downloaded.append((url, expected_size))
                Path(output_path).write_bytes(b"FAKE")
                return str(output_path)

            with (
                patch.object(fw, "list_crosspoint_releases",
                             return_value=self.RELEASES),
                patch.object(fw, "download_file", side_effect=fake_download),
            ):
                result = fw.download_crosspoint("x4_pro", td, version=version)
            return result, downloaded

    def test_explicit_version_matches_tag(self):
        result, downloaded = self._run("2.0.0")
        self.assertTrue(result.endswith("crosspoint-2.0.0.bin"), result)
        self.assertEqual(downloaded,
                         [("https://example.test/old-firmware.bin", 90)])

    def test_explicit_version_ignores_v_prefix_and_case(self):
        for variant in ("v2.1.0", "V2.1.0", "2.1.0"):
            with self.subTest(variant=variant):
                result, downloaded = self._run(variant)
                self.assertTrue(result.endswith("crosspoint-xteink-2.1.0.bin"),
                                result)
                self.assertEqual(len(downloaded), 1)

    def test_explicit_version_matches_name_when_tag_missing(self):
        releases = [
            {"tag_name": "", "name": "xteink-3.0.0",
             "assets": [{"name": "firmware.bin",
                         "browser_download_url": "https://example.test/f.bin",
                         "size": 1}]},
        ]
        fw = _firmware()
        with tempfile.TemporaryDirectory() as td:
            with (
                patch.object(fw, "list_crosspoint_releases", return_value=releases),
                patch.object(fw, "download_file",
                             side_effect=lambda u, o, s=0: Path(o).write_bytes(b"X")),
            ):
                result = fw.download_crosspoint("x4_pro", td, version="3.0.0")
            self.assertTrue(result.endswith("crosspoint-unknown.bin"), result)
            self.assertTrue(Path(result).exists())

    def test_unknown_version_error_lists_available_tags(self):
        fw = _firmware()
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(fw, "list_crosspoint_releases",
                         return_value=self.RELEASES),
            self.assertRaises(RuntimeError) as ctx,
        ):
            fw.download_crosspoint("x4_pro", td, version="9.9.9")
        msg = str(ctx.exception)
        self.assertIn("no encontrada", msg)
        self.assertIn("xteink-2.1.0", msg)
        self.assertIn("2.0.0", msg)

    def test_release_without_firmware_bin_raises(self):
        releases = [
            {"tag_name": "1.0.0", "name": "1.0.0",
             "assets": [{"name": "bootloader.bin",
                         "browser_download_url": "https://example.test/b.bin",
                         "size": 1}]},
        ]
        fw = _firmware()
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(fw, "list_crosspoint_releases", return_value=releases),
            self.assertRaises(RuntimeError) as ctx,
        ):
            fw.download_crosspoint("x4_pro", td, version="1.0.0")
        self.assertIn("firmware.bin", str(ctx.exception))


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

    def test_help_lists_version_flags(self):
        import subprocess

        proc = subprocess.run(
            [sys.executable, str(REPO / "bin" / "xteink-fw"), "--help"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--version", proc.stdout)
        self.assertIn("--list-versions", proc.stdout)
        # Epílogo: por defecto siempre la última versión disponible
        self.assertIn("ÚLTIMA", proc.stdout)

    def test_list_versions_exits_zero(self):
        # Seguro sin red: un fallo de la API de GitHub se captura e imprime,
        # y el proceso debe salir con código 0.
        import subprocess

        proc = subprocess.run(
            [sys.executable, str(REPO / "bin" / "xteink-fw"), "--list-versions"],
            capture_output=True, text=True, timeout=90, check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Versiones oficiales disponibles", proc.stdout)
        # Entradas reales del historial local
        self.assertIn("V7.6.8", proc.stdout)
        self.assertIn("V6.5.5", proc.stdout)
        self.assertIn("Rescue OS", proc.stdout)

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

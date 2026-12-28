from __future__ import annotations

import http.cookiejar
import json
import mimetypes
import os
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.config import discover_toolchain
from backend.sample_builder import build_sample_apk

BASE_URL = os.environ.get("APK_SHIELD_TEST_URL", "http://127.0.0.1:8765")


class HttpSession:
    def __init__(self, base_url: str = BASE_URL) -> None:
        self.base_url = base_url.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def request(
        self,
        method: str,
        path: str,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes]:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers or {},
            method=method,
        )
        try:
            with self.opener.open(req, timeout=60) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, err.read()

    def get_json(self, path: str) -> tuple[int, dict | list]:
        code, raw = self.request("GET", path)
        return code, json.loads(raw.decode("utf-8")) if raw else {}

    def post_multipart(
        self,
        path: str,
        fields: dict[str, str] | None = None,
        files: list[tuple[str, str, bytes, str]] | None = None,
    ) -> tuple[int, dict]:
        boundary = f"----ShieldBoundary{uuid.uuid4().hex}"
        body = bytearray()
        for k, v in (fields or {}).items():
            body.extend(f"--{boundary}\r\n".encode())
            body.extend(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode())
            body.extend(f"{v}\r\n".encode("utf-8"))
        for field_name, filename, content, ctype in (files or []):
            mime = ctype or mimetypes.guess_type(filename)[0] or "application/octet-stream"
            body.extend(f"--{boundary}\r\n".encode())
            body.extend(
                f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode()
            )
            body.extend(f"Content-Type: {mime}\r\n\r\n".encode())
            body.extend(content)
            body.extend(b"\r\n")
        body.extend(f"--{boundary}--\r\n".encode())
        headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
        code, raw = self.request("POST", path, data=bytes(body), headers=headers)
        return code, json.loads(raw.decode("utf-8")) if raw else {}


def _make_custom_keystore(path: Path) -> tuple[str, str]:
    tc = discover_toolchain()
    alias = "custom_release"
    pw = secrets.token_urlsafe(12)
    subprocess.run(
        [
            tc.keytool, "-genkeypair",
            "-keystore", str(path), "-storetype", "PKCS12",
            "-storepass", pw, "-keypass", pw, "-alias", alias,
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "365",
            "-dname", "CN=Custom Test Signer,O=UnitTest,C=US", "-noprompt",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return alias, pw


class TestPipelineE2E(unittest.TestCase):
    def setUp(self) -> None:
        self.client_a = HttpSession()
        self.client_b = HttpSession()

    def _wait_for_job(self, client: HttpSession, job_id: str, timeout_s: float = 45.0) -> dict:
        deadline = time.time() + timeout_s
        while time.time() < deadline:
            code, data = client.get_json(f"/api/jobs/{job_id}")
            self.assertEqual(code, 200)
            assert isinstance(data, dict)
            if data["status"] in ("completed", "failed"):
                return data
            time.sleep(0.15)
        self.fail(f"Job {job_id} timed out")

    def test_health_and_frontend_served(self) -> None:
        code, data = self.client_a.get_json("/api/health")
        self.assertEqual(code, 200)
        assert isinstance(data, dict)
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["toolchain"]["runtime_stub_ready"])
        self.assertEqual(len(data["stages"]), 9)

        html_code, html_raw = self.client_a.request("GET", "/")
        self.assertEqual(html_code, 200)
        self.assertIn(b"APK Shield Studio", html_raw)

    def test_all_sample_apks_end_to_end(self) -> None:
        for sample_type, expected_dex in [
            ("single-dex", 1),
            ("multidex", 3),
            ("native-libs", 1),
            ("custom-app", 2),
        ]:
            with self.subTest(sample=sample_type):
                code, job = self.client_a.post_multipart(f"/api/samples/{sample_type}")
                self.assertEqual(code, 200, str(job))
                job_id = job["job_id"]
                self.assertEqual(job["inspection"]["total_dex_files"], expected_dex)

                if sample_type == "native-libs":
                    self.assertIn("arm64-v8a", job["inspection"]["native_abis"])
                    self.assertIn("armeabi-v7a", job["inspection"]["native_abis"])
                if sample_type == "custom-app":
                    self.assertEqual(job["inspection"]["application_class"], ".SampleApp")

                # Session B must NOT access Session A's job.
                self.assertEqual(self.client_b.request("GET", f"/api/jobs/{job_id}")[0], 404)
                self.assertEqual(self.client_b.request("GET", f"/api/jobs/{job_id}/download")[0], 404)

                # Download must be rejected before completion & verification.
                self.assertEqual(self.client_a.request("GET", f"/api/jobs/{job_id}/download")[0], 409)

                settings = {
                    "enable_dex_protection": True,
                    "algorithm": "aes-256-gcm-chunked-v1",
                    "key_length": 32,
                    "unique_key_per_build": True,
                    "runtime_integrity_verification": True,
                    "apk_signing": True,
                    "signing_mode": "test_keystore",
                    "debug_logging": True,
                    "output_verification": True,
                    "acknowledge_signing_warning": True,
                }
                p_code, p_resp = self.client_a.post_multipart(
                    f"/api/jobs/{job_id}/process",
                    fields={"settings_json": json.dumps(settings)},
                )
                self.assertEqual(p_code, 200, str(p_resp))

                final = self._wait_for_job(self.client_a, job_id)
                self.assertEqual(final["status"], "completed", final.get("error_message"))
                self.assertTrue(final["download_ready"])
                self.assertTrue(final["verification"]["verified"])

                checks_by_name = {c["name"]: c for c in final["verification"]["checks"]}
                self.assertEqual(
                    checks_by_name["Android device/emulator runtime test"]["status"],
                    "not_performed",
                )
                self.assertEqual(checks_by_name["APK signature verification"]["status"], "pass")
                self.assertEqual(checks_by_name["Protected DEX payload integrity"]["status"], "pass")

                dl_code, dl_bytes = self.client_a.request("GET", f"/api/jobs/{job_id}/download")
                self.assertEqual(dl_code, 200)
                self.assertGreater(len(dl_bytes), 10_000)

                with tempfile.NamedTemporaryFile(suffix=".apk") as tmp_apk:
                    tmp_apk.write(dl_bytes)
                    tmp_apk.flush()
                    with zipfile.ZipFile(tmp_apk.name, "r") as zf:
                        names = set(zf.namelist())
                        self.assertIn("classes.dex", names)
                        self.assertNotIn("classes2.dex", names)
                        self.assertNotIn("classes3.dex", names)
                        self.assertIn("assets/shield/manifest.json", names)
                        self.assertIn("assets/shield/k_a.dat", names)
                        self.assertIn("assets/shield/k_b.dat", names)
                        self.assertNotIn("assets/shield/key.bin", names)
                        cfg = json.loads(zf.read("assets/shield/manifest.json").decode("utf-8"))
                        self.assertEqual(cfg["algorithm"], "aes-256-gcm-chunked-v1")
                        self.assertEqual(len(cfg["payloads"]), expected_dex)
                        for p in cfg["payloads"]:
                            self.assertTrue(p["assetPath"].endswith(".dat"))
                            raw_enc = zf.read(f"assets/{p['assetPath']}")
                            self.assertNotIn(b"dex\n035\x00", raw_enc)
                            self.assertNotIn(b"dex\n039\x00", raw_enc)
                        if sample_type == "custom-app":
                            self.assertEqual(
                                cfg["originalApplication"],
                                "com.example.shieldtest.customapp.SampleApp",
                            )
                        if sample_type == "native-libs":
                            self.assertIn("lib/arm64-v8a/libsamplecore.so", names)
                            self.assertIn("lib/armeabi-v7a/libsamplecore.so", names)

                # Delete job cleanly.
                self.assertEqual(self.client_a.request("DELETE", f"/api/jobs/{job_id}")[0], 200)
                self.assertEqual(self.client_a.request("GET", f"/api/jobs/{job_id}")[0], 404)

    def test_custom_keystore_signing_and_large_dex(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            apk = t / "large.apk"
            build_sample_apk("single-dex", apk)

            large_dex = b"dex\n035\x00" + (b"\x5a\xa5" * (1024 * 1024))
            large_apk = t / "large_with_big_dex.apk"
            with zipfile.ZipFile(apk, "r") as zin, zipfile.ZipFile(large_apk, "w") as zout:
                for item in zin.infolist():
                    if item.filename.startswith("META-INF/"):
                        continue
                    zout.writestr(item, zin.read(item.filename))
                zout.writestr("classes2.dex", large_dex)

            ks_path = t / "custom.p12"
            alias, pw = _make_custom_keystore(ks_path)

            up_code, up_data = self.client_a.post_multipart(
                "/api/upload",
                files=[("file", "large_app.apk", large_apk.read_bytes(), "application/vnd.android.package-archive")],
            )
            self.assertEqual(up_code, 200, str(up_data))
            job_id = up_data["job_id"]
            self.assertEqual(up_data["inspection"]["total_dex_files"], 2)

            settings = {
                "enable_dex_protection": True,
                "algorithm": "aes-256-gcm-chunked-v1",
                "key_length": 32,
                "unique_key_per_build": True,
                "runtime_integrity_verification": True,
                "apk_signing": True,
                "signing_mode": "custom_keystore",
                "debug_logging": False,
                "output_verification": True,
                "acknowledge_signing_warning": True,
                "keystore_alias": alias,
                "keystore_password": pw,
            }
            p_code, p_data = self.client_a.post_multipart(
                f"/api/jobs/{job_id}/process",
                fields={"settings_json": json.dumps(settings)},
                files=[("keystore_file", "custom.p12", ks_path.read_bytes(), "application/octet-stream")],
            )
            self.assertEqual(p_code, 200, str(p_data))
            final = self._wait_for_job(self.client_a, job_id)
            self.assertEqual(final["status"], "completed", final.get("error_message"))
            self.assertIn("CN=Custom Test Signer", final["verification"]["signer_subject"] or "")
            _, logs_resp = self.client_a.get_json(f"/api/jobs/{job_id}/logs")
            self.assertNotIn(pw, json.dumps(logs_resp))
            self.assertNotIn(pw, json.dumps(final["settings"]))

            self.client_a.request("DELETE", f"/api/jobs/{job_id}")

    def test_zip_path_traversal_and_invalid_upload_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            evil_apk = Path(tmp) / "evil.apk"
            with zipfile.ZipFile(evil_apk, "w") as zf:
                zf.writestr("../../etc/passwd", "root:x:0:0")
            code, data = self.client_a.post_multipart(
                "/api/upload",
                files=[("file", "evil.apk", evil_apk.read_bytes(), "application/vnd.android.package-archive")],
            )
            self.assertEqual(code, 400)
            self.assertIn("traversal", str(data.get("detail", "")).lower())

        code2, _ = self.client_a.post_multipart(
            "/api/upload",
            files=[("file", "not_an_apk.txt", b"hello", "text/plain")],
        )
        self.assertEqual(code2, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)

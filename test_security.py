"""Automated Security & Functional Test Suite for Secure Parking Calculator App.

Covers the 5 mandatory security tests in the assignment:
  Test 1 - Login valid (ADMIN & USER)
  Test 2 - Wrong password rejected
  Test 3 - USER accessing /admin and admin-only Web/REST API CRUD -> 403 ACCESS DENIED
  Test 4 - Secret Management (no hardcoded secrets in app.py)
  Test 5 - Container config check (non-root user, .dockerignore) + Parking Fee Calc & CRUD
"""

from __future__ import annotations

import atexit
import os
import re
import tempfile
import unittest

_IMPORT_TMP_DIR = tempfile.TemporaryDirectory()
atexit.register(_IMPORT_TMP_DIR.cleanup)

# Configure test environment variables BEFORE importing app
_TEST_ENV = {
    "FLASK_SECRET_KEY": "test-only-ephemeral-secret-key-for-unit-tests",
    "ADMIN_USERNAME": "testadmin",
    "ADMIN_PASSWORD": "AdminTest!Password99",
    "USER_USERNAME": "testuser",
    "USER_PASSWORD": "UserTest!Password99",
    "DATABASE_PATH": os.path.join(_IMPORT_TMP_DIR.name, "import_init.db"),
}
for _k, _v in _TEST_ENV.items():
    os.environ[_k] = _v

from app import (  # noqa: E402
    BASE_DIR,
    calculate_parking_bill_values,
    create_app,
    parse_duration_hours,
)


class SecureParkingCalculatorTestCase(unittest.TestCase):
    """Test suite verifying Parking Calculator CRUD, RBAC, Secrets, and Docker config."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_calculator.db")
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE_PATH": self.db_path,
                "SECRET_KEY": os.environ["FLASK_SECRET_KEY"],
            }
        )
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _get_csrf_token(self, path: str = "/login") -> str:
        resp = self.client.get(path)
        html = resp.get_data(as_text=True)
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(match, f"CSRF token not found on {path}")
        return match.group(1)

    def _login(self, username: str, password: str):
        token = self._get_csrf_token("/login")
        return self.client.post(
            "/login",
            data={"csrf_token": token, "username": username, "password": password},
            follow_redirects=True,
        )

    def test_1_login_valid(self) -> None:
        """Test 1: Username & password benar -> login berhasil."""
        resp = self._login("testadmin", "AdminTest!Password99")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        self.assertIn("Selamat datang, testadmin (ADMIN)", body)
        self.assertIn("Kalkulator Biaya Parkir", body)

    def test_2_login_wrong_password_rejected(self) -> None:
        """Test 2: Username benar + password salah -> login ditolak."""
        resp = self._login("testadmin", "WrongPassword123")
        self.assertEqual(resp.status_code, 401)
        body = resp.get_data(as_text=True)
        self.assertIn("Login gagal", body)

        dash_resp = self.client.get("/dashboard")
        self.assertEqual(dash_resp.status_code, 302)

    def test_3_user_access_admin_denied(self) -> None:
        """Test 3: USER mengakses /admin & fitur CRUD Web/API -> 403 ACCESS DENIED."""
        login_resp = self._login("testuser", "UserTest!Password99")
        self.assertEqual(login_resp.status_code, 200)
        self.assertIn("testuser", login_resp.get_data(as_text=True))

        # Access /admin -> 403 ACCESS DENIED
        admin_resp = self.client.get("/admin")
        self.assertEqual(admin_resp.status_code, 403)
        self.assertIn("ACCESS DENIED", admin_resp.get_data(as_text=True))

        # Attempt to Create/Delete via Web -> 403 ACCESS DENIED
        token = self._get_csrf_token("/dashboard")
        create_resp = self.client.post(
            "/calculations",
            data={
                "csrf_token": token,
                "plat_nomor": "B 1111 TES",
                "jenis_kendaraan": "Mobil",
                "jam_masuk": "08:00",
                "jam_keluar": "10:00",
            },
        )
        self.assertEqual(create_resp.status_code, 403)

        del_resp = self.client.post("/calculations/1/delete", data={"csrf_token": token})
        self.assertEqual(del_resp.status_code, 403)

        # REST API Read allowed (200), but API Create/Delete -> 403 ACCESS DENIED
        api_list = self.client.get("/api/calculations")
        self.assertEqual(api_list.status_code, 200)
        api_create = self.client.post(
            "/api/calculations",
            json={"plat_nomor": "B 2222 TES", "jenis_kendaraan": "Motor", "lama_parkir": 2},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(api_create.status_code, 403)
        api_del = self.client.delete("/api/calculations/1", headers={"X-CSRF-Token": token})
        self.assertEqual(api_del.status_code, 403)

    def test_4_no_hardcoded_secrets_in_source(self) -> None:
        """Test 4: Buktikan credential/secret tidak ditulis langsung di app.py."""
        app_py_path = os.path.join(BASE_DIR, "app.py")
        with open(app_py_path, "r", encoding="utf-8") as f:
            source = f.read()

        self.assertIn('os.environ.get("FLASK_SECRET_KEY")', source)
        self.assertIn('os.environ.get("ADMIN_PASSWORD")', source)
        self.assertIn('os.environ.get("USER_PASSWORD")', source)
        self.assertNotIn("admin123", source.lower())
        self.assertNotIn('password = "', source.lower())

    def test_5_container_security_and_parking_crud(self) -> None:
        """Test 5: Konfigurasi container non-root + Logika Tarif Parkir + CRUD Admin."""
        dockerfile_path = os.path.join(BASE_DIR, "Dockerfile")
        dockerignore_path = os.path.join(BASE_DIR, ".dockerignore")

        with open(dockerfile_path, "r", encoding="utf-8") as f:
            dockerfile = f.read()
        with open(dockerignore_path, "r", encoding="utf-8") as f:
            dockerignore = f.read()

        self.assertIn("FROM python:3.12-slim", dockerfile)
        self.assertIn("USER appuser", dockerfile)
        self.assertIn(".env", dockerignore)
        self.assertIn("*.db", dockerignore)

        # Verify Parking fee logic (matches Parking REST API project)
        self.assertEqual(parse_duration_hours("08:00", "10:15"), 3.0)
        bill = calculate_parking_bill_values("Mobil", "08:00", "11:00")
        self.assertEqual(bill["total_biaya"], 9000)
        self.assertEqual(bill["total_biaya_formatted"], "Rp9.000")

        with self.assertRaises(ValueError):
            calculate_parking_bill_values("Pesawat", lama_parkir_raw=2)
        with self.assertRaises(ValueError):
            calculate_parking_bill_values("Mobil", lama_parkir_raw=-3)

        # Verify ADMIN preview, Web CRUD, REST API CRUD, and security headers
        self._login("testadmin", "AdminTest!Password99")
        token = self._get_csrf_token("/dashboard")

        preview_resp = self.client.post(
            "/api/preview",
            json={"jenis_kendaraan": "Truk", "jam_masuk": "07:00", "jam_keluar": "10:00"},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(preview_resp.status_code, 200)
        self.assertEqual(preview_resp.get_json()["total_biaya"], 18000)
        self.assertEqual(preview_resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(preview_resp.headers.get("X-Frame-Options"), "DENY")

        create_resp = self.client.post(
            "/calculations",
            data={
                "csrf_token": token,
                "plat_nomor": "B 7777 PRK",
                "jenis_kendaraan": "Mobil",
                "jam_masuk": "09:00",
                "jam_keluar": "13:00",
                "note": "Uji Web CRUD",
            },
            follow_redirects=True,
        )
        self.assertEqual(create_resp.status_code, 200)
        self.assertIn("B 7777 PRK", create_resp.get_data(as_text=True))
        self.assertIn("Rp12.000", create_resp.get_data(as_text=True))

        # REST API CRUD by ADMIN (POST -> PUT -> DELETE)
        api_post = self.client.post(
            "/api/calculations",
            json={
                "plat_nomor": "D 9999 API",
                "jenis_kendaraan": "Motor",
                "lama_parkir": 4,
                "note": "API test",
            },
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(api_post.status_code, 201)
        self.assertEqual(api_post.get_json()["data"]["total_biaya"], 8000)
        created_id = api_post.get_json()["data"]["id"]

        api_put = self.client.put(
            f"/api/calculations/{created_id}",
            json={"lama_parkir": 5, "note": "Updated via API"},
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(api_put.status_code, 200)
        self.assertEqual(api_put.get_json()["data"]["total_biaya"], 10000)

        api_del = self.client.delete(
            f"/api/calculations/{created_id}",
            headers={"X-CSRF-Token": token},
        )
        self.assertEqual(api_del.status_code, 200)

        admin_resp = self.client.get("/admin")
        self.assertEqual(admin_resp.status_code, 200)
        self.assertIn("Security Audit Log", admin_resp.get_data(as_text=True))


if __name__ == "__main__":
    unittest.main(verbosity=2)

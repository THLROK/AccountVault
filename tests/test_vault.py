"""Automated verification tests for AccountVault (crypto, vault storage, and UI)."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from crypto import (
    AMBIGUOUS_CHARS,
    AuthenticationError,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    evaluate_password_strength,
    generate_password,
)
from vault import AccountEntry, VaultManager


class TestCrypto(unittest.TestCase):
    def test_nist_aes_256_gcm_test_case_14(self) -> None:
        # Official NIST SP 800-38D / McGrew-Viega Test Case 14 (AES-256-GCM)
        key = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
        iv = bytes.fromhex("000000000000000000000000")
        pt = bytes.fromhex("00000000000000000000000000000000")
        expected_ct = bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18")
        expected_tag = bytes.fromhex("d0d1c8a799996bf0265b98b5d48ab919")

        ct, tag = aes_gcm_encrypt(key, iv, pt, aad=b"")
        self.assertEqual(ct, expected_ct)
        self.assertEqual(tag, expected_tag)
        self.assertEqual(aes_gcm_decrypt(key, iv, ct, tag, aad=b""), pt)

    def test_nist_aes_256_gcm_test_case_16_with_aad(self) -> None:
        # Official NIST SP 800-38D / McGrew-Viega Test Case 16 (AES-256-GCM with AAD)
        key = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
        iv = bytes.fromhex("cafebabefacedbaddecaf888")
        pt = bytes.fromhex(
            "d9313225f88406e5a55909c5aff5269a"
            "86a7a9531534f7da2e4c303d8a318a72"
            "1c3c0c95956809532fcf0e2449a6b525"
            "b16aedf5aa0de657ba637b39"
        )
        aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        expected_ct = bytes.fromhex(
            "522dc1f099567d07f47f37a32a84427d"
            "643a8cdcbfe5c0c97598a2bd2555d1aa"
            "8cb08e48590dbb3da7b08b1056828838"
            "c5f61e6393ba7a0abcc9f662"
        )
        expected_tag = bytes.fromhex("76fc6ece0f4e1768cddf8853bb2d551b")

        ct, tag = aes_gcm_encrypt(key, iv, pt, aad=aad)
        self.assertEqual(ct, expected_ct)
        self.assertEqual(tag, expected_tag)
        self.assertEqual(aes_gcm_decrypt(key, iv, ct, tag, aad=aad), pt)

        # Tampering with AAD, ciphertext, or tag must fail
        with self.assertRaises(AuthenticationError):
            aes_gcm_decrypt(key, iv, ct, tag, aad=aad + b"\x00")
        with self.assertRaises(AuthenticationError):
            tampered_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]
            aes_gcm_decrypt(key, iv, tampered_ct, tag, aad=aad)
        with self.assertRaises(AuthenticationError):
            tampered_tag = bytes([tag[0] ^ 0x01]) + tag[1:]
            aes_gcm_decrypt(key, iv, ct, tampered_tag, aad=aad)

    def test_empty_plaintext_gcm(self) -> None:
        key = bytes(range(32))
        iv = bytes(range(12))
        ct, tag = aes_gcm_encrypt(key, iv, b"", aad=b"header")
        self.assertEqual(ct, b"")
        self.assertEqual(len(tag), 16)
        self.assertEqual(aes_gcm_decrypt(key, iv, ct, tag, aad=b"header"), b"")

    def test_password_generator_and_strength(self) -> None:
        pwd = generate_password(length=20, exclude_ambiguous=True)
        self.assertEqual(len(pwd), 20)
        self.assertFalse(any(c in AMBIGUOUS_CHARS for c in pwd))
        score, label, _ = evaluate_password_strength(pwd)
        self.assertGreaterEqual(score, 85)
        self.assertEqual(label, "极强")


class TestVaultManager(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.data_dir = Path(self._tmp.name) / "data"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_full_lifecycle_and_tamper_detection(self) -> None:
        vm = VaultManager(data_dir=self.data_dir)
        self.assertFalse(vm.exists)
        vm.create_vault("MySuperSecret#2026")
        self.assertTrue(vm.exists)
        self.assertTrue(vm.is_unlocked)

        e1 = vm.add_entry(
            AccountEntry(
                title="某某政务网",
                category="政务证件",
                username="zhangsan",
                password="GovPassword!99",
                url="https://gov.example.com",
                bind_info="手机号 13800138000",
                notes="密保问题：小学名称",
                favorite=True,
            )
        )
        e2 = vm.add_entry(
            AccountEntry(
                title="GitHub",
                category="开发技术",
                username="dev@example.com",
                password="GitPassword#88",
            )
        )

        # Ensure ciphertext file does not leak plaintext secrets
        raw_disk = vm.vault_path.read_text(encoding="utf-8")
        self.assertNotIn("GovPassword!99", raw_disk)
        self.assertNotIn("某某政务网", raw_disk)

        # Rolling backups created
        backups = list(vm.backup_dir.glob("vault_*.enc"))
        self.assertGreaterEqual(len(backups), 2)

        # Lock and verify wrong password fails
        vm.lock()
        self.assertFalse(vm.is_unlocked)
        with self.assertRaises(AuthenticationError):
            vm.unlock("WrongPassword")

        # Unlock with right password
        vm.unlock("MySuperSecret#2026")
        self.assertEqual(len(vm.entries), 2)

        # Search by bind_info & notes
        found = vm.search_entries(query="13800138000")
        self.assertEqual([e.id for e in found], [e1.id])
        found_note = vm.search_entries(query="小学名称")
        self.assertEqual([e.id for e in found_note], [e1.id])

        # Mark used and verify least_used sorting puts unused entry first
        vm.mark_used(e1.id)
        least = vm.search_entries(sort_by="least_used")
        self.assertEqual(least[0].id, e2.id)

        # Change master password
        vm.change_master_password("MySuperSecret#2026", "NewMaster$2026")
        vm.lock()
        with self.assertRaises(AuthenticationError):
            vm.unlock("MySuperSecret#2026")
        vm.unlock("NewMaster$2026")
        self.assertEqual(len(vm.entries), 2)

        # Tamper with vault envelope header -> must raise AuthenticationError
        env = json.loads(vm.vault_path.read_text(encoding="utf-8"))
        env["ciphertext"] = env["ciphertext"][:-4] + "AAAA"
        vm.vault_path.write_text(json.dumps(env), encoding="utf-8")
        vm.lock()
        with self.assertRaises(AuthenticationError):
            vm.unlock("NewMaster$2026")

    def test_encrypted_backup_merge_and_csv(self) -> None:
        vm1 = VaultManager(data_dir=self.data_dir / "v1")
        vm1.create_vault("PassOne123")
        vm1.add_entry(AccountEntry(title="旧论坛", username="olduser", password="p1", category="其他"))

        backup_file = Path(self._tmp.name) / "backup.enc"
        vm1.export_encrypted_backup(backup_file)

        vm2 = VaultManager(data_dir=self.data_dir / "v2")
        vm2.create_vault("PassTwo456")
        vm2.add_entry(AccountEntry(title="银行App", username="bankuser", password="p2", category="金融支付"))

        added, updated = vm2.import_encrypted_backup(backup_file, "PassOne123")
        self.assertEqual(added, 1)
        self.assertEqual(updated, 0)
        self.assertEqual(len(vm2.entries), 2)

        # Export & import CSV round-trip
        csv_file = Path(self._tmp.name) / "export.csv"
        n_exp = vm2.export_plaintext_csv(csv_file)
        self.assertEqual(n_exp, 2)

        vm3 = VaultManager(data_dir=self.data_dir / "v3")
        vm3.create_vault("PassThree789")
        n_imp = vm3.import_csv(csv_file)
        self.assertEqual(n_imp, 2)
        titles = {e.title for e in vm3.entries}
        self.assertEqual(titles, {"旧论坛", "银行App"})


class TestUISmoke(unittest.TestCase):
    def test_tkinter_app_smoke(self) -> None:
        from app import AccountVaultApp, AccountEditorDialog, PasswordGeneratorDialog, SettingsBackupDialog

        with tempfile.TemporaryDirectory() as tmp:
            app = AccountVaultApp(data_dir=Path(tmp) / "data")
            try:
                app.withdraw()
                app.update_idletasks()

                # First-run setup via UI handlers
                app._auth_pwd_var.set("MasterPass#1")
                app._auth_confirm_var.set("MasterPass#1")
                app._handle_create_vault()
                app.update_idletasks()
                self.assertTrue(app.vault.is_unlocked)

                # Add account and verify selection & detail panel
                added = app.vault.add_entry(
                    AccountEntry(
                        title="测试网站",
                        category="常用",
                        username="tester@example.com",
                        password="TestPassword!123",
                        url="https://example.com",
                        bind_info="微信登录",
                        notes="测试备注",
                    )
                )
                app._selected_entry_id = added.id
                app._refresh_all()
                app.update_idletasks()

                # Toggle password reveal & copy secret
                app._toggle_detail_pwd()
                self.assertTrue(app._detail_pwd_visible)
                app._copy_secret(added.password, added.id)

                # Open & close all dialogs
                d1 = PasswordGeneratorDialog(app, on_copy=lambda _: None)
                d1.update_idletasks()
                d1.destroy()

                d2 = AccountEditorDialog(
                    app,
                    categories=app.vault.get_categories(),
                    on_save=lambda _: None,
                    on_copy=lambda _: None,
                    entry=added,
                )
                d2.update_idletasks()
                d2.destroy()

                d3 = SettingsBackupDialog(app, app.vault, on_changed=lambda _: None)
                d3.update_idletasks()
                d3.destroy()

                # Lock & unlock again
                app._lock_vault("测试锁定")
                app.update_idletasks()
                self.assertFalse(app.vault.is_unlocked)

                app._auth_pwd_var.set("MasterPass#1")
                app._handle_unlock()
                app.update_idletasks()
                self.assertTrue(app.vault.is_unlocked)
                self.assertEqual(len(app.vault.entries), 1)
            finally:
                app._on_close()


class TestLocalHTTPServer(unittest.TestCase):
    def test_api_security_and_full_flow(self) -> None:
        import base64
        import http.client
        import threading
        from server import AccountVaultHTTPServer, find_chromium_app_browser

        self.assertIsNotNone(find_chromium_app_browser())

        with tempfile.TemporaryDirectory() as tmp:
            vm = VaultManager(data_dir=Path(tmp) / "data")
            token = "test_secret_token_256bit_value"
            srv = AccountVaultHTTPServer(vault=vm, token=token, host="127.0.0.1", port=0)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()

            def req(method: str, path: str, body=None, tok=token, extra_headers=None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                headers = {}
                if tok is not None:
                    headers["X-Vault-Token"] = tok
                if body is not None:
                    data = json.dumps(body).encode("utf-8")
                    headers["Content-Type"] = "application/json"
                else:
                    data = None
                if extra_headers:
                    headers.update(extra_headers)
                conn.request(method, path, body=data, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                conn.close()
                return resp.status, raw

            try:
                # 1. Security checks: missing token, wrong token, evil Origin
                st, _ = req("GET", "/api/status", tok=None)
                self.assertEqual(st, 403)
                st, _ = req("GET", "/api/status", tok="wrong")
                self.assertEqual(st, 403)
                st, _ = req("GET", "/api/status", extra_headers={"Origin": "https://evil.example"})
                self.assertEqual(st, 403)

                # Entry HTML without token rejected; with token succeeds
                st, _ = req("GET", "/", tok=None)
                self.assertEqual(st, 403)
                st, html_raw = req("GET", f"/?token={token}", tok=None)
                self.assertEqual(st, 200)
                self.assertIn(token.encode("utf-8"), html_raw)

                # Static CSS/JS served
                st, _ = req("GET", "/styles.css", tok=None)
                self.assertEqual(st, 200)
                st, _ = req("GET", "/app.js", tok=None)
                self.assertEqual(st, 200)

                # 2. Create vault & query state/dashboard
                st, raw = req("GET", "/api/status")
                self.assertEqual(st, 200)
                self.assertFalse(json.loads(raw)["exists"])

                st, _ = req("POST", "/api/vault/create", {"password": "MasterPassword!2026"})
                self.assertEqual(st, 200)

                st, raw = req(
                    "POST",
                    "/api/entries",
                    {
                        "title": "国家政务服务平台",
                        "category": "政务证件",
                        "username": "13800138000",
                        "password": "StrongGov#Password99",
                        "url": "https://gjzwfw.www.gov.cn",
                        "bind_info": "实名认证手机号",
                        "notes": "每年查社保用",
                        "favorite": True,
                    },
                )
                self.assertEqual(st, 201)
                entry_id = json.loads(raw)["entry"]["id"]

                st, raw = req("GET", "/api/state")
                self.assertEqual(st, 200)
                state_data = json.loads(raw)
                self.assertEqual(state_data["dashboard"]["stats"]["total"], 1)
                self.assertEqual(state_data["dashboard"]["stats"]["favorites"], 1)
                self.assertEqual(state_data["dashboard"]["stats"]["strong_passwords"], 1)

                # 3. Update, toggle favorite, and drag-drop category change
                st, raw = req("PUT", f"/api/entries/{entry_id}/favorite", {})
                self.assertEqual(st, 200)
                self.assertFalse(json.loads(raw)["favorite"])

                st, raw = req("PUT", f"/api/entries/{entry_id}/category", {"category": "工作"})
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw)["entry"]["category"], "工作")

                # 4. Password generator & settings
                st, raw = req("POST", "/api/password/generate", {"length": 20})
                self.assertEqual(st, 200)
                self.assertEqual(len(json.loads(raw)["password"]), 20)

                st, raw = req("POST", "/api/settings", {"auto_lock_minutes": 15, "theme": "dark"})
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(raw)["settings"]["theme"], "dark")

                # 5. Encrypted backup export + CSV export/import
                st, enc_bytes = req("GET", "/api/backup/export")
                self.assertEqual(st, 200)
                self.assertIn(b"AccountVault-Local", enc_bytes)

                st, csv_bytes = req("GET", "/api/csv/export")
                self.assertEqual(st, 200)
                self.assertIn("国家政务服务平台".encode("utf-8"), csv_bytes)

                # 6. Lock & verify 401 -> wrong unlock 401 -> right unlock 200
                st, _ = req("POST", "/api/vault/lock", {"reason": "test"})
                self.assertEqual(st, 200)
                st, _ = req("GET", "/api/state")
                self.assertEqual(st, 401)
                st, _ = req("POST", "/api/vault/unlock", {"password": "bad"})
                self.assertEqual(st, 401)
                st, _ = req("POST", "/api/vault/unlock", {"password": "MasterPassword!2026"})
                self.assertEqual(st, 200)

                # 7. Import encrypted backup merge
                st, raw = req(
                    "POST",
                    "/api/backup/import",
                    {
                        "content_b64": base64.b64encode(enc_bytes).decode("ascii"),
                        "password": "MasterPassword!2026",
                    },
                )
                self.assertEqual(st, 200)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_favicon_fetch_and_edge_profile_hardening(self) -> None:
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading
        from server import _configure_isolated_browser_profile, fetch_site_favicon

        # Minimal valid 1x1 PNG bytes
        png_1x1 = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
            b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
        )

        class MockSiteHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if self.path == "/":
                    body = b'<html><head><link rel="icon" type="image/png" href="/brand.png"></head></html>'
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/brand.png":
                    self.send_response(200)
                    self.send_header("Content-Type", "image/png")
                    self.end_headers()
                    self.wfile.write(png_1x1)
                else:
                    self.send_response(404)
                    self.end_headers()

        mock_srv = HTTPServer(("127.0.0.1", 0), MockSiteHandler)
        mock_port = mock_srv.server_address[1]
        threading.Thread(target=mock_srv.serve_forever, daemon=True).start()
        try:
            data_uri = fetch_site_favicon(f"http://127.0.0.1:{mock_port}/")
            self.assertIsNotNone(data_uri)
            self.assertTrue(data_uri.startswith("data:image/png;base64,"))
        finally:
            mock_srv.shutdown()
            mock_srv.server_close()

        # Verify isolated Edge profile disables Save Password prompts
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp) / ".ui_profile"
            _configure_isolated_browser_profile(pdir)
            prefs = json.loads((pdir / "Default" / "Preferences").read_text(encoding="utf-8"))
            self.assertFalse(prefs["credentials_enable_service"])
            self.assertFalse(prefs["profile"]["password_manager_enabled"])
            self.assertFalse(prefs["password_manager"]["offer_to_save_passwords"])

        # Verify no <input type="password"> triggers Edge's password bubble
        html = (Path(__file__).resolve().parents[1] / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn('type="password"', html)


if __name__ == "__main__":
    unittest.main(verbosity=2)

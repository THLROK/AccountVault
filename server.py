"""Local-only HTTP API server and standalone Edge App Mode launcher for AccountVault.

Security architecture:
- Listens strictly on 127.0.0.1 with an OS-assigned ephemeral port (port=0).
- Requires a per-launch 256-bit cryptographic session token on every API request.
- Validates Host and Origin headers to prevent cross-site / DNS-rebinding access.
- Sends Cache-Control: no-store on all API responses.
- Launches Microsoft Edge / Chrome in standalone `--app=` window mode with a
  dedicated isolated profile directory (`--disable-extensions --disable-sync`).
- Handles clipboard auto-clear natively via Windows Win32 API (`user32.dll`).
- Automatically locks the vault and exits when the desktop window closes.
"""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
from datetime import datetime
from html.parser import HTMLParser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import mimetypes
import os
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from typing import Any, Dict, List, Optional, Tuple

from crypto import (
    AuthenticationError,
    CryptoError,
    evaluate_password_strength,
    generate_password,
)
from vault import AccountEntry, VaultManager


BASE_DIR = Path(__file__).resolve().parent
UI_DIR = BASE_DIR / "ui"


# =============================================================================
# Windows Native Clipboard Helper (ctypes user32/kernel32, zero dependencies)
# =============================================================================

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002

_user32 = ctypes.WinDLL("user32.dll", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)

_user32.OpenClipboard.argtypes = [wintypes.HWND]
_user32.OpenClipboard.restype = wintypes.BOOL
_user32.CloseClipboard.argtypes = []
_user32.CloseClipboard.restype = wintypes.BOOL
_user32.EmptyClipboard.argtypes = []
_user32.EmptyClipboard.restype = wintypes.BOOL
_user32.GetClipboardData.argtypes = [wintypes.UINT]
_user32.GetClipboardData.restype = wintypes.HANDLE
_user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
_user32.SetClipboardData.restype = wintypes.HANDLE
_user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
_user32.IsClipboardFormatAvailable.restype = wintypes.BOOL

_kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
_kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
_kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
_kernel32.GlobalLock.restype = ctypes.c_void_p
_kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
_kernel32.GlobalUnlock.restype = wintypes.BOOL
_kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
_kernel32.GlobalFree.restype = wintypes.HGLOBAL


def _win_clipboard_get() -> Optional[str]:
    if not _user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
        return None
    if not _user32.OpenClipboard(None):
        return None
    try:
        handle = _user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return None
        ptr = _kernel32.GlobalLock(handle)
        if not ptr:
            return None
        try:
            return ctypes.wstring_at(ptr)
        finally:
            _kernel32.GlobalUnlock(handle)
    finally:
        _user32.CloseClipboard()


def _win_clipboard_set(text: str) -> bool:
    for _ in range(5):
        if _user32.OpenClipboard(None):
            break
        time.sleep(0.02)
    else:
        return False

    try:
        _user32.EmptyClipboard()
        encoded = (text + "\x00").encode("utf-16-le")
        h_mem = _kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
        if not h_mem:
            return False
        ptr = _kernel32.GlobalLock(h_mem)
        if not ptr:
            _kernel32.GlobalFree(h_mem)
            return False
        try:
            ctypes.memmove(ptr, encoded, len(encoded))
        finally:
            _kernel32.GlobalUnlock(h_mem)
        if not _user32.SetClipboardData(CF_UNICODETEXT, h_mem):
            _kernel32.GlobalFree(h_mem)
            return False
        return True
    finally:
        _user32.CloseClipboard()


def _win_clipboard_clear_if_matches(expected: str) -> bool:
    for _ in range(5):
        if _user32.OpenClipboard(None):
            break
        time.sleep(0.02)
    else:
        return False
    try:
        if not _user32.IsClipboardFormatAvailable(CF_UNICODETEXT):
            return False
        handle = _user32.GetClipboardData(CF_UNICODETEXT)
        if not handle:
            return False
        ptr = _kernel32.GlobalLock(handle)
        if not ptr:
            return False
        try:
            current = ctypes.wstring_at(ptr)
        finally:
            _kernel32.GlobalUnlock(handle)
        if current == expected:
            _user32.EmptyClipboard()
            return True
        return False
    finally:
        _user32.CloseClipboard()


class ClipboardGuard:
    """Manages copying secrets to Windows clipboard with scheduled auto-clear."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._timer: Optional[threading.Timer] = None
        self._secret: Optional[str] = None
        self._clear_at: float = 0.0

    def copy(self, text: str, is_secret: bool = False, clear_seconds: int = 20) -> Dict[str, Any]:
        ok = _win_clipboard_set(text)
        with self._lock:
            self._cancel_locked()
            if ok and is_secret and clear_seconds > 0:
                self._secret = text
                self._clear_at = time.time() + clear_seconds
                t = threading.Timer(clear_seconds, self._on_timeout, args=(text,))
                t.daemon = True
                self._timer = t
                t.start()
        return {
            "ok": ok,
            "is_secret": is_secret,
            "clear_seconds": clear_seconds if (ok and is_secret and clear_seconds > 0) else 0,
        }

    def clear_now(self) -> None:
        with self._lock:
            secret = self._secret
            self._cancel_locked()
        if secret:
            _win_clipboard_clear_if_matches(secret)

    def _on_timeout(self, expected: str) -> None:
        with self._lock:
            if self._secret != expected:
                return
            self._secret = None
            self._timer = None
            self._clear_at = 0.0
        _win_clipboard_clear_if_matches(expected)

    def _cancel_locked(self) -> None:
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        self._secret = None
        self._clear_at = 0.0


# =============================================================================
# Website Favicon Fetcher (runs only when user saves a URL or requests icon)
# =============================================================================

MAX_FAVICON_BYTES = 128 * 1024  # 128 KiB cap for clean storage in encrypted vault
FAVICON_TIMEOUT = 4.0
_BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class _IconLinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.candidates: List[Tuple[int, str]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() != "link":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        rel = attr_map.get("rel", "").lower()
        href = attr_map.get("href", "").strip()
        if not href:
            return
        tokens = set(rel.split())
        if "icon" in tokens or "shortcut" in tokens or "apple-touch-icon" in tokens or "apple-touch-icon-precomposed" in tokens:
            # Prefer high-res PNG/SVG icons, then standard icon, then apple-touch-icon
            priority = 20
            if "icon" in tokens and "apple-touch-icon" not in rel:
                priority = 10
            if href.lower().endswith(".svg") or "svg" in attr_map.get("type", "").lower():
                priority = 5
            elif "32" in attr_map.get("sizes", "") or "64" in attr_map.get("sizes", "") or "128" in attr_map.get("sizes", ""):
                priority = 6
            elif "apple-touch-icon" in rel:
                priority = 12
            self.candidates.append((priority, href))


def _detect_image_mime(raw: bytes, content_type_hint: str = "") -> Optional[str]:
    if not raw or len(raw) > MAX_FAVICON_BYTES:
        return None
    head = raw[:32]
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith((b"\x00\x00\x01\x00", b"\x00\x00\x02\x00")):
        return "image/x-icon"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if head.startswith(b"RIFF") and raw[8:12] == b"WEBP":
        return "image/webp"
    text_head = raw[:512].lstrip()
    if text_head.startswith(b"<svg") or (text_head.startswith(b"<?xml") and b"<svg" in raw[:1024]):
        return "image/svg+xml"
    hint = (content_type_hint or "").split(";")[0].strip().lower()
    if hint.startswith("image/") and not text_head.lower().startswith((b"<!doctype", b"<html")):
        return hint
    return None


def _http_fetch_bytes(url: str, max_bytes: int, timeout: float = FAVICON_TIMEOUT) -> Tuple[bytes, str, str]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": _BROWSER_UA,
            "Accept": "image/avif,image/webp,image/png,image/svg+xml,image/*,*/*;q=0.8",
        },
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        final_url = resp.geturl()
        ctype = resp.headers.get("Content-Type", "")
        data = resp.read(max_bytes + 1)
        return data, ctype, final_url


def normalize_site_url(raw_url: str) -> Optional[str]:
    s = (raw_url or "").strip()
    if not s:
        return None
    if "://" not in s:
        s = "https://" + s
    parsed = urllib.parse.urlparse(s)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return s


def fetch_site_favicon(raw_url: str) -> Optional[str]:
    """Fetch website favicon directly from the site and return a data: URI, or None."""
    url = normalize_site_url(raw_url)
    if not url:
        return None

    parsed = urllib.parse.urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    candidate_urls: List[str] = []

    # Step 1: Try parsing <link rel="icon"> from the page HTML (first 96 KB)
    try:
        html_bytes, ctype, final_url = _http_fetch_bytes(url, max_bytes=96 * 1024, timeout=3.5)
        if "html" in ctype.lower() or b"<head" in html_bytes[:4096].lower() or b"<link" in html_bytes[:8192].lower():
            parser = _IconLinkParser()
            parser.feed(html_bytes.decode("utf-8", errors="ignore"))
            parser.candidates.sort(key=lambda item: item[0])
            for _, href in parser.candidates[:5]:
                if href.startswith("data:image/"):
                    if len(href) <= MAX_FAVICON_BYTES * 2:
                        return href
                else:
                    abs_url = urllib.parse.urljoin(final_url, href)
                    if abs_url not in candidate_urls:
                        candidate_urls.append(abs_url)
            final_parsed = urllib.parse.urlparse(final_url)
            final_origin = f"{final_parsed.scheme}://{final_parsed.netloc}"
            if final_origin != origin:
                candidate_urls.append(f"{final_origin}/favicon.ico")
    except Exception:
        pass

    # Step 2: Standard /favicon.ico fallback
    default_ico = f"{origin}/favicon.ico"
    if default_ico not in candidate_urls:
        candidate_urls.append(default_ico)

    # Step 3: Download first valid icon candidate
    for icon_url in candidate_urls:
        try:
            raw, ctype, _ = _http_fetch_bytes(icon_url, max_bytes=MAX_FAVICON_BYTES, timeout=3.0)
            if len(raw) > MAX_FAVICON_BYTES:
                continue
            mime = _detect_image_mime(raw, ctype)
            if mime:
                return f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"
        except Exception:
            continue

    return None


# =============================================================================
# Dashboard & Entry Serialization Helpers
# =============================================================================

def _parse_iso(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def _entry_to_api(e: AccountEntry) -> Dict[str, Any]:
    score, label, color = evaluate_password_strength(e.password)
    d = e.to_dict()
    d["strength"] = {"score": score, "label": label, "color": color}
    return d


def _build_dashboard(vault: VaultManager) -> Dict[str, Any]:
    now = datetime.now()
    entries = vault.entries
    total = len(entries)
    favorites = sum(1 for e in entries if e.favorite)

    cat_counts: Dict[str, int] = {}
    strong_count = 0
    weak_count = 0
    dormant_entries = []

    for e in entries:
        cat_counts[e.category] = cat_counts.get(e.category, 0) + 1
        score, _, _ = evaluate_password_strength(e.password)
        if score >= 60:
            strong_count += 1
        elif e.password:
            weak_count += 1

        ref_dt = _parse_iso(e.last_used_at) or _parse_iso(e.updated_at) or _parse_iso(e.created_at)
        days_idle = (now - ref_dt).days if ref_dt else 999
        is_never_used = not bool(e.last_used_at)
        if is_never_used or days_idle >= 30:
            dormant_entries.append((days_idle, is_never_used, e))

    # Recent activity: sorted by max(last_used_at, updated_at) descending
    recent_sorted = sorted(
        entries,
        key=lambda e: max(e.last_used_at or "", e.updated_at or "", e.created_at or ""),
        reverse=True,
    )[:6]

    # Dormant list: never used or longest idle first
    dormant_sorted = sorted(
        entries,
        key=lambda e: (e.last_used_at != "", e.last_used_at or e.updated_at or ""),
    )[:6]

    backup_count = len(list(vault.backup_dir.glob("vault_*.enc"))) if vault.backup_dir.is_dir() else 0

    return {
        "stats": {
            "total": total,
            "favorites": favorites,
            "categories_used": len(cat_counts),
            "strong_passwords": strong_count,
            "weak_passwords": weak_count,
            "dormant_count": len(dormant_entries),
            "backup_count": backup_count,
        },
        "category_counts": cat_counts,
        "categories": vault.get_categories(),
        "recent": [_entry_to_api(e) for e in recent_sorted],
        "dormant": [_entry_to_api(e) for e in dormant_sorted],
    }


# =============================================================================
# Local HTTP Server
# =============================================================================

class AccountVaultHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, vault: VaultManager, token: str, host: str = "127.0.0.1", port: int = 0) -> None:
        self.vault = vault
        self.token = token
        self.vault_lock = threading.RLock()
        self.clipboard = ClipboardGuard()
        self.last_activity = time.monotonic()
        self.last_heartbeat = 0.0
        self.lock_reason = ""
        super().__init__((host, port), AccountVaultRequestHandler)

    def touch_activity(self) -> None:
        self.last_activity = time.monotonic()
        self.last_heartbeat = time.monotonic()

    def check_auto_lock(self) -> bool:
        with self.vault_lock:
            if not self.vault.is_unlocked:
                return False
            mins = int(self.vault.settings.get("auto_lock_minutes", 10))
            if mins > 0 and (time.monotonic() - self.last_activity) >= mins * 60:
                self.clipboard.clear_now()
                self.vault.lock()
                self.lock_reason = f"超过 {mins} 分钟无操作，已自动锁定"
                return True
        return False


class AccountVaultRequestHandler(BaseHTTPRequestHandler):
    server: AccountVaultHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Silence console logging for clean desktop experience
        pass

    def _allowed_host(self) -> str:
        host, port = self.server.server_address[:2]
        return f"{host}:{port}"

    def _validate_host_and_origin(self) -> bool:
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        allowed = self._allowed_host().lower()
        if host_hdr != allowed:
            return False

        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin and origin != f"http://{allowed}":
            return False
        return True

    def _validate_token(self) -> bool:
        supplied = (self.headers.get("X-Vault-Token") or "").strip()
        if not supplied:
            return False
        return hmac.compare_digest(supplied, self.server.token)

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, message: str, status: int = HTTPStatus.BAD_REQUEST) -> None:
        self._send_json({"error": message}, status=status)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        if length > 16 * 1024 * 1024:
            raise ValueError("请求体过大")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _serve_static(self, rel_path: str) -> None:
        if not self._validate_host_and_origin():
            self._send_error_json("Forbidden host", HTTPStatus.FORBIDDEN)
            return

        if rel_path in ("", "/"):
            # Require token on initial entry URL so unauthorized local tabs cannot load the app
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            tok = (qs.get("token") or [""])[0]
            if not hmac.compare_digest(tok, self.server.token):
                self.send_response(HTTPStatus.FORBIDDEN)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write("拒绝访问：请通过「本地账号保险箱」启动器打开。".encode("utf-8"))
                return
            target = UI_DIR / "index.html"
        else:
            clean = rel_path.lstrip("/")
            target = (UI_DIR / clean).resolve()
            if not str(target).startswith(str(UI_DIR.resolve())) or not target.is_file():
                self.send_response(HTTPStatus.NOT_FOUND)
                self.end_headers()
                return

        mime, _ = mimetypes.guess_type(str(target))
        content = target.read_bytes()
        if target.name == "index.html":
            # Inject session token safely into the served page for API requests
            html_text = content.decode("utf-8").replace("__VAULT_SESSION_TOKEN__", self.server.token)
            content = html_text.encode("utf-8")
            mime = "text/html"

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(content)

    # --- HTTP Verbs ---

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        if not self._validate_host_and_origin() or not self._validate_token():
            self._send_error_json("未授权的本地访问", HTTPStatus.FORBIDDEN)
            return

        self.server.check_auto_lock()

        if path == "/api/status":
            with self.server.vault_lock:
                self._send_json({
                    "exists": self.server.vault.exists,
                    "unlocked": self.server.vault.is_unlocked,
                    "lock_reason": self.server.lock_reason,
                    "vault_path": str(self.server.vault.vault_path),
                    "settings": self.server.vault.settings if self.server.vault.is_unlocked else {},
                })
            return

        if path == "/api/state":
            with self.server.vault_lock:
                if not self.server.vault.is_unlocked:
                    self._send_error_json("保险箱已锁定", HTTPStatus.UNAUTHORIZED)
                    return
                self.server.touch_activity()
                self._send_json({
                    "unlocked": True,
                    "entries": [_entry_to_api(e) for e in self.server.vault.entries],
                    "dashboard": _build_dashboard(self.server.vault),
                    "settings": self.server.vault.settings,
                    "vault_path": str(self.server.vault.vault_path),
                })
            return

        if path == "/api/backup/export":
            with self.server.vault_lock:
                if not self.server.vault.is_unlocked:
                    self._send_error_json("保险箱已锁定", HTTPStatus.UNAUTHORIZED)
                    return
                self.server.touch_activity()
                self.server.vault.save(create_backup=False)
                data = self.server.vault.vault_path.read_bytes()
            filename = f"AccountVault_backup_{datetime.now().strftime('%Y%m%d_%H%M%S')}.enc"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return

        if path == "/api/csv/export":
            with self.server.vault_lock:
                if not self.server.vault.is_unlocked:
                    self._send_error_json("保险箱已锁定", HTTPStatus.UNAUTHORIZED)
                    return
                self.server.touch_activity()
                with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as tf:
                    tmp_path = Path(tf.name)
                try:
                    self.server.vault.export_plaintext_csv(tmp_path)
                    data = tmp_path.read_bytes()
                finally:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
            filename = f"AccountVault_plaintext_{datetime.now().strftime('%Y%m%d')}.csv"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return

        self._send_error_json("接口不存在", HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if not self._validate_host_and_origin() or not self._validate_token():
            self._send_error_json("未授权的本地访问", HTTPStatus.FORBIDDEN)
            return

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_error_json(f"请求格式无效：{exc}", HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/heartbeat":
            self.server.last_heartbeat = time.monotonic()
            if body.get("active"):
                self.server.last_activity = time.monotonic()
            locked_now = self.server.check_auto_lock()
            self._send_json({
                "ok": True,
                "unlocked": self.server.vault.is_unlocked,
                "auto_locked": locked_now,
                "lock_reason": self.server.lock_reason,
            })
            return

        if path == "/api/vault/create":
            pwd = str(body.get("password") or "")
            try:
                with self.server.vault_lock:
                    if self.server.vault.exists:
                        self._send_error_json("本地保险箱已存在，请直接输入主密码解锁。", HTTPStatus.CONFLICT)
                        return
                    self.server.vault.create_vault(pwd)
                    self.server.lock_reason = ""
                    self.server.touch_activity()
                    self._send_json({"ok": True})
            except ValueError as exc:
                self._send_error_json(str(exc), HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self._send_error_json(f"创建失败：{exc}", HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if path == "/api/vault/unlock":
            pwd = str(body.get("password") or "")
            try:
                with self.server.vault_lock:
                    self.server.vault.unlock(pwd)
                    self.server.lock_reason = ""
                    self.server.touch_activity()
                    self._send_json({"ok": True})
            except AuthenticationError:
                self._send_error_json("主密码错误，请重新输入。", HTTPStatus.UNAUTHORIZED)
            except CryptoError as exc:
                self._send_error_json(str(exc), HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self._send_error_json(f"解锁失败：{exc}", HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if path == "/api/vault/lock":
            reason = str(body.get("reason") or "已手动锁定保险箱")
            with self.server.vault_lock:
                self.server.clipboard.clear_now()
                self.server.vault.lock()
                self.server.lock_reason = reason
            self._send_json({"ok": True})
            return

        if path == "/api/password/generate":
            pwd = generate_password(
                length=int(body.get("length", 16)),
                use_upper=bool(body.get("use_upper", True)),
                use_lower=bool(body.get("use_lower", True)),
                use_digits=bool(body.get("use_digits", True)),
                use_symbols=bool(body.get("use_symbols", True)),
                exclude_ambiguous=bool(body.get("exclude_ambiguous", True)),
            )
            score, label, color = evaluate_password_strength(pwd)
            self._send_json({
                "password": pwd,
                "strength": {"score": score, "label": label, "color": color},
            })
            return

        if path == "/api/password/strength":
            pwd = str(body.get("password") or "")
            score, label, color = evaluate_password_strength(pwd)
            self._send_json({"score": score, "label": label, "color": color})
            return

        if path == "/api/favicon/fetch":
            with self.server.vault_lock:
                if not self.server.vault.is_unlocked:
                    self._send_error_json("保险箱已锁定", HTTPStatus.UNAUTHORIZED)
                    return
                self.server.touch_activity()
            target_url = str(body.get("url") or "").strip()
            entry_id = str(body.get("entry_id") or "").strip()
            icon_data = fetch_site_favicon(target_url) if target_url else None
            if icon_data and entry_id:
                with self.server.vault_lock:
                    if self.server.vault.is_unlocked:
                        existing = self.server.vault.get_entry(entry_id)
                        if existing:
                            existing.icon_data = icon_data
                            self.server.vault.save(create_backup=False)
            self._send_json({"icon_data": icon_data or ""})
            return

        # All remaining endpoints require an unlocked vault
        with self.server.vault_lock:
            if not self.server.vault.is_unlocked:
                self._send_error_json("保险箱已锁定", HTTPStatus.UNAUTHORIZED)
                return
            self.server.touch_activity()

            if path == "/api/entries":
                title = str(body.get("title") or "").strip()
                if not title:
                    self._send_error_json("请填写网站或应用名称。")
                    return
                entry = AccountEntry(
                    title=title,
                    category=str(body.get("category") or "常用").strip() or "其他",
                    username=str(body.get("username") or "").strip(),
                    password=str(body.get("password") or ""),
                    url=str(body.get("url") or "").strip(),
                    bind_info=str(body.get("bind_info") or "").strip(),
                    notes=str(body.get("notes") or "").strip(),
                    icon_data=str(body.get("icon_data") or ""),
                    favorite=bool(body.get("favorite", False)),
                )
                saved = self.server.vault.add_entry(entry)
                self._send_json({"entry": _entry_to_api(saved)}, HTTPStatus.CREATED)
                return

            if path == "/api/clipboard/copy":
                text = str(body.get("text") or "")
                is_secret = bool(body.get("is_secret", False))
                entry_id = str(body.get("entry_id") or "")
                clear_secs = int(self.server.vault.settings.get("clipboard_clear_seconds", 20))
                res = self.server.clipboard.copy(text, is_secret=is_secret, clear_seconds=clear_secs)
                if entry_id:
                    self.server.vault.mark_used(entry_id)
                self._send_json(res)
                return

            if path == "/api/open-url":
                url = str(body.get("url") or "").strip()
                entry_id = str(body.get("entry_id") or "")
                if url:
                    if "://" not in url:
                        url = "https://" + url
                    webbrowser.open(url)
                    if entry_id:
                        self.server.vault.mark_used(entry_id)
                self._send_json({"ok": True})
                return

            if path == "/api/settings":
                if "auto_lock_minutes" in body:
                    self.server.vault.settings["auto_lock_minutes"] = max(0, int(body["auto_lock_minutes"]))
                if "clipboard_clear_seconds" in body:
                    self.server.vault.settings["clipboard_clear_seconds"] = max(0, int(body["clipboard_clear_seconds"]))
                if "theme" in body and body["theme"] in ("light", "dark", "system"):
                    self.server.vault.settings["theme"] = body["theme"]
                self.server.vault.save(create_backup=False)
                self._send_json({"settings": self.server.vault.settings})
                return

            if path == "/api/vault/change-password":
                old_pwd = str(body.get("old_password") or "")
                new_pwd = str(body.get("new_password") or "")
                try:
                    self.server.vault.change_master_password(old_pwd, new_pwd)
                    self._send_json({"ok": True})
                except AuthenticationError:
                    self._send_error_json("当前主密码不正确。", HTTPStatus.UNAUTHORIZED)
                except ValueError as exc:
                    self._send_error_json(str(exc), HTTPStatus.BAD_REQUEST)
                return

            if path == "/api/backup/open-dir":
                self.server.vault.data_dir.mkdir(parents=True, exist_ok=True)
                os.startfile(str(self.server.vault.data_dir))  # type: ignore[attr-defined]
                self._send_json({"ok": True})
                return

            if path == "/api/backup/import":
                content_b64 = str(body.get("content_b64") or "")
                backup_pwd = str(body.get("password") or "")
                if not content_b64 or not backup_pwd:
                    self._send_error_json("请选择备份文件并输入其主密码。")
                    return
                with tempfile.NamedTemporaryFile(suffix=".enc", delete=False) as tf:
                    tmp_path = Path(tf.name)
                try:
                    tmp_path.write_bytes(base64.b64decode(content_b64))
                    added, updated = self.server.vault.import_encrypted_backup(tmp_path, backup_pwd)
                    self._send_json({"added": added, "updated": updated})
                except AuthenticationError:
                    self._send_error_json("备份文件的主密码不正确或文件已被篡改。", HTTPStatus.UNAUTHORIZED)
                except Exception as exc:
                    self._send_error_json(f"导入失败：{exc}", HTTPStatus.BAD_REQUEST)
                finally:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                return

            if path == "/api/csv/import":
                content_b64 = str(body.get("content_b64") or "")
                if not content_b64:
                    self._send_error_json("请选择 CSV 文件。")
                    return
                with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as tf:
                    tmp_path = Path(tf.name)
                try:
                    tmp_path.write_bytes(base64.b64decode(content_b64))
                    count = self.server.vault.import_csv(tmp_path)
                    self._send_json({"added": count})
                except Exception as exc:
                    self._send_error_json(f"CSV 解析失败：{exc}", HTTPStatus.BAD_REQUEST)
                finally:
                    try:
                        tmp_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                return

        self._send_error_json("接口不存在", HTTPStatus.NOT_FOUND)

    def do_PUT(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if not self._validate_host_and_origin() or not self._validate_token():
            self._send_error_json("未授权的本地访问", HTTPStatus.FORBIDDEN)
            return

        if not path.startswith("/api/entries/"):
            self._send_error_json("接口不存在", HTTPStatus.NOT_FOUND)
            return

        parts = path.strip("/").split("/")
        entry_id = parts[2] if len(parts) >= 3 else ""
        sub_action = parts[3] if len(parts) >= 4 else ""

        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_error_json(f"请求格式无效：{exc}", HTTPStatus.BAD_REQUEST)
            return

        with self.server.vault_lock:
            if not self.server.vault.is_unlocked:
                self._send_error_json("保险箱已锁定", HTTPStatus.UNAUTHORIZED)
                return
            self.server.touch_activity()

            if sub_action == "favorite":
                try:
                    fav = self.server.vault.toggle_favorite(entry_id)
                    self._send_json({"favorite": fav})
                except KeyError as exc:
                    self._send_error_json(str(exc), HTTPStatus.NOT_FOUND)
                return

            if sub_action == "category":
                new_cat = str(body.get("category") or "").strip()
                if not new_cat:
                    self._send_error_json("分类名称不能为空")
                    return
                existing = self.server.vault.get_entry(entry_id)
                if not existing:
                    self._send_error_json("未找到该账号记录", HTTPStatus.NOT_FOUND)
                    return
                existing.category = new_cat
                saved = self.server.vault.update_entry(existing)
                self._send_json({"entry": _entry_to_api(saved)})
                return

            existing = self.server.vault.get_entry(entry_id)
            if not existing:
                self._send_error_json("未找到该账号记录", HTTPStatus.NOT_FOUND)
                return

            title = str(body.get("title") or "").strip()
            if not title:
                self._send_error_json("请填写网站或应用名称。")
                return

            updated = AccountEntry(
                id=existing.id,
                title=title,
                category=str(body.get("category") or "常用").strip() or "其他",
                username=str(body.get("username") or "").strip(),
                password=str(body.get("password") or ""),
                url=str(body.get("url") or "").strip(),
                bind_info=str(body.get("bind_info") or "").strip(),
                notes=str(body.get("notes") or "").strip(),
                icon_data=str(body.get("icon_data") if "icon_data" in body else existing.icon_data),
                favorite=bool(body.get("favorite", existing.favorite)),
                created_at=existing.created_at,
                updated_at=existing.updated_at,
                last_used_at=existing.last_used_at,
            )
            saved = self.server.vault.update_entry(updated)
            self._send_json({"entry": _entry_to_api(saved)})

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if not self._validate_host_and_origin() or not self._validate_token():
            self._send_error_json("未授权的本地访问", HTTPStatus.FORBIDDEN)
            return

        if not path.startswith("/api/entries/"):
            self._send_error_json("接口不存在", HTTPStatus.NOT_FOUND)
            return

        entry_id = path.strip("/").split("/")[2]
        with self.server.vault_lock:
            if not self.server.vault.is_unlocked:
                self._send_error_json("保险箱已锁定", HTTPStatus.UNAUTHORIZED)
                return
            self.server.touch_activity()
            try:
                self.server.vault.delete_entry(entry_id)
                self._send_json({"ok": True})
            except KeyError as exc:
                self._send_error_json(str(exc), HTTPStatus.NOT_FOUND)


# =============================================================================
# Standalone Desktop Window Launcher (Microsoft Edge / Chrome App Mode)
# =============================================================================

def find_chromium_app_browser() -> Optional[Path]:
    """Find installed Microsoft Edge or Google Chrome executable on Windows."""
    candidates = [
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Microsoft" / "Edge" / "Application" / "msedge.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "Microsoft" / "Edge" / "Application" / "msedge.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        / "Google" / "Chrome" / "Application" / "chrome.exe",
        Path(os.environ.get("LOCALAPPDATA", ""))
        / "Google" / "Chrome" / "Application" / "chrome.exe",
    ]
    for p in candidates:
        if p.is_file():
            return p
    for name in ("msedge", "chrome"):
        found = shutil.which(name)
        if found:
            return Path(found)
    return None


def _configure_isolated_browser_profile(profile_dir: Path) -> None:
    """Disable Edge/Chrome built-in password manager & autofill prompts in our isolated profile."""
    default_dir = profile_dir / "Default"
    default_dir.mkdir(parents=True, exist_ok=True)
    prefs_path = default_dir / "Preferences"
    prefs: Dict[str, Any] = {}
    if prefs_path.is_file():
        try:
            prefs = json.loads(prefs_path.read_text(encoding="utf-8"))
        except Exception:
            prefs = {}

    prefs["credentials_enable_service"] = False
    prefs["credentials_enable_autosignin"] = False

    profile_cfg = prefs.setdefault("profile", {})
    if isinstance(profile_cfg, dict):
        profile_cfg["password_manager_enabled"] = False
        profile_cfg["password_manager_leak_detection"] = False

    autofill_cfg = prefs.setdefault("autofill", {})
    if isinstance(autofill_cfg, dict):
        autofill_cfg["profile_enabled"] = False
        autofill_cfg["credit_card_enabled"] = False

    password_mgr_cfg = prefs.setdefault("password_manager", {})
    if isinstance(password_mgr_cfg, dict):
        password_mgr_cfg["offer_to_save_passwords"] = False

    prefs_path.write_text(json.dumps(prefs, ensure_ascii=False), encoding="utf-8")


def launch_desktop_app(data_dir: Optional[Path] = None) -> None:
    """Start the local vault server and open the standalone desktop UI window."""
    vault = VaultManager(data_dir=data_dir)
    token = secrets.token_urlsafe(32)
    server = AccountVaultHTTPServer(vault=vault, token=token, host="127.0.0.1", port=0)
    port = server.server_address[1]
    entry_url = f"http://127.0.0.1:{port}/?token={urllib.parse.quote(token)}"

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    browser = find_chromium_app_browser()
    profile_dir = vault.data_dir / ".ui_profile"
    profile_dir.mkdir(parents=True, exist_ok=True)
    _configure_isolated_browser_profile(profile_dir)

    proc: Optional[subprocess.Popen] = None
    try:
        if browser is not None:
            cmd = [
                str(browser),
                f"--app={entry_url}",
                f"--user-data-dir={profile_dir}",
                "--window-size=1280,820",
                "--disable-extensions",
                "--disable-sync",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-save-password-bubble",
                "--disable-features=msEdgeSidebarV2,EdgeCollections,HubSidebar,PasswordManagerRedesign",
            ]
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.Popen(cmd, creationflags=creationflags)

            # Wait until browser window exits (or heartbeat stops if Edge handed off to existing profile proc)
            startup_deadline = time.monotonic() + 20.0
            while True:
                time.sleep(1.0)
                server.check_auto_lock()
                seen_heartbeat = server.last_heartbeat > 0.0
                if proc.poll() is not None:
                    if not seen_heartbeat and time.monotonic() < startup_deadline:
                        continue
                    if not seen_heartbeat or (time.monotonic() - server.last_heartbeat) > 5.0:
                        break
                elif seen_heartbeat and (time.monotonic() - server.last_heartbeat) > 8.0:
                    break
        else:
            # Fallback to default browser if neither Edge nor Chrome is found
            webbrowser.open(entry_url)
            startup_deadline = time.monotonic() + 25.0
            while True:
                time.sleep(1.0)
                server.check_auto_lock()
                if time.monotonic() > startup_deadline and (time.monotonic() - server.last_heartbeat) > 6.0:
                    break
    except KeyboardInterrupt:
        pass
    finally:
        server.clipboard.clear_now()
        with server.vault_lock:
            server.vault.lock()
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    launch_desktop_app()

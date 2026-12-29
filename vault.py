"""Encrypted local account vault storage and domain logic.

All account data is kept strictly on the local machine in an AES-256-GCM
encrypted JSON envelope (`data/vault.enc`). Plaintext is never written to disk
unless the user explicitly invokes CSV export.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
import csv
import json
import os
from pathlib import Path
import shutil
import uuid
from typing import Any, Dict, List, Optional, Tuple

from crypto import (
    AuthenticationError,
    CryptoError,
    SCRYPT_N,
    SCRYPT_P,
    SCRYPT_R,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    b64d,
    b64e,
    derive_key,
    generate_nonce,
    generate_salt,
)


VAULT_FORMAT = "AccountVault-Local"
VAULT_VERSION = 1

DEFAULT_CATEGORIES = [
    "常用",
    "工作",
    "金融支付",
    "社交邮箱",
    "购物生活",
    "影音娱乐",
    "开发技术",
    "政务证件",
    "其他",
]

DEFAULT_SETTINGS: Dict[str, Any] = {
    "auto_lock_minutes": 10,
    "clipboard_clear_seconds": 20,
}


def now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@dataclass
class AccountEntry:
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    title: str = ""
    category: str = "常用"
    username: str = ""
    password: str = ""
    url: str = ""
    bind_info: str = ""  # 绑定手机号 / 邮箱 / 微信等第三方登录方式
    notes: str = ""      # 备注 / 密保问题 / 恢复码等
    icon_data: str = ""  # 缓存的网站 favicon (data:image/...;base64,...)
    favorite: bool = False
    created_at: str = field(default_factory=now_iso)
    updated_at: str = field(default_factory=now_iso)
    last_used_at: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AccountEntry":
        return cls(
            id=str(data.get("id") or uuid.uuid4().hex),
            title=str(data.get("title", "")),
            category=str(data.get("category") or "其他"),
            username=str(data.get("username", "")),
            password=str(data.get("password", "")),
            url=str(data.get("url", "")),
            bind_info=str(data.get("bind_info", "")),
            notes=str(data.get("notes", "")),
            icon_data=str(data.get("icon_data", "")),
            favorite=bool(data.get("favorite", False)),
            created_at=str(data.get("created_at") or now_iso()),
            updated_at=str(data.get("updated_at") or now_iso()),
            last_used_at=str(data.get("last_used_at", "")),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _build_aad(fmt: str, version: int, kdf: Dict[str, Any], salt_b64: str) -> bytes:
    header = {
        "format": fmt,
        "version": version,
        "kdf": kdf,
        "salt": salt_b64,
    }
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_payload(payload: Dict[str, Any], key: bytes, salt: bytes, kdf: Dict[str, Any]) -> Dict[str, Any]:
    salt_b64 = b64e(salt)
    nonce = generate_nonce()
    aad = _build_aad(VAULT_FORMAT, VAULT_VERSION, kdf, salt_b64)
    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext, tag = aes_gcm_encrypt(key, nonce, plaintext, aad=aad)
    return {
        "format": VAULT_FORMAT,
        "version": VAULT_VERSION,
        "kdf": kdf,
        "salt": salt_b64,
        "nonce": b64e(nonce),
        "tag": b64e(tag),
        "ciphertext": b64e(ciphertext),
    }


def decrypt_envelope(envelope: Dict[str, Any], master_password: str) -> Tuple[Dict[str, Any], bytes, bytes, Dict[str, Any]]:
    if envelope.get("format") != VAULT_FORMAT:
        raise CryptoError("文件格式不受支持，不是有效的账号保险箱文件")
    version = envelope.get("version")
    if version != VAULT_VERSION:
        raise CryptoError(f"不支持的保险箱版本：{version}")

    kdf = envelope.get("kdf") or {}
    if kdf.get("name") != "scrypt":
        raise CryptoError(f"不支持的密钥派生算法：{kdf.get('name')}")

    salt_b64 = envelope["salt"]
    salt = b64d(salt_b64)
    nonce = b64d(envelope["nonce"])
    tag = b64d(envelope["tag"])
    ciphertext = b64d(envelope["ciphertext"])

    key = derive_key(
        master_password,
        salt=salt,
        n=int(kdf["n"]),
        r=int(kdf["r"]),
        p=int(kdf["p"]),
    )
    aad = _build_aad(VAULT_FORMAT, version, kdf, salt_b64)
    plaintext = aes_gcm_decrypt(key, nonce, ciphertext, tag, aad=aad)
    payload = json.loads(plaintext.decode("utf-8"))
    return payload, key, salt, kdf


def _atomic_write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    content = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
    with open(tmp_path, "wb") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)


class VaultManager:
    """Manages an encrypted local vault file and in-memory unlocked state."""

    MAX_ROLLING_BACKUPS = 12

    def __init__(self, data_dir: Optional[Path] = None) -> None:
        base = Path(data_dir) if data_dir else Path(__file__).resolve().parent / "data"
        self.data_dir = base
        self.vault_path = self.data_dir / "vault.enc"
        self.backup_dir = self.data_dir / "backups"

        self._key: Optional[bytes] = None
        self._salt: Optional[bytes] = None
        self._kdf: Optional[Dict[str, Any]] = None
        self.entries: List[AccountEntry] = []
        self.settings: Dict[str, Any] = dict(DEFAULT_SETTINGS)

    @property
    def exists(self) -> bool:
        return self.vault_path.is_file()

    @property
    def is_unlocked(self) -> bool:
        return self._key is not None

    def create_vault(self, master_password: str) -> None:
        if len(master_password) < 4:
            raise ValueError("主密码长度至少为 4 位")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        salt = generate_salt()
        kdf = {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}
        key = derive_key(master_password, salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)

        self._key = key
        self._salt = salt
        self._kdf = kdf
        self.entries = []
        self.settings = dict(DEFAULT_SETTINGS)
        self.save(create_backup=False)

    def unlock(self, master_password: str) -> None:
        if not self.exists:
            raise FileNotFoundError("尚未创建本地保险箱")
        try:
            envelope = json.loads(self.vault_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise CryptoError(f"无法读取保险箱文件：{exc}") from exc

        payload, key, salt, kdf = decrypt_envelope(envelope, master_password)

        raw_entries = payload.get("entries", [])
        self.entries = [AccountEntry.from_dict(item) for item in raw_entries]
        loaded_settings = dict(DEFAULT_SETTINGS)
        loaded_settings.update(payload.get("settings") or {})
        self.settings = loaded_settings

        self._key = key
        self._salt = salt
        self._kdf = kdf

    def lock(self) -> None:
        self._key = None
        self._salt = None
        self._kdf = None
        self.entries = []

    def _require_unlocked(self) -> None:
        if not self.is_unlocked or self._key is None or self._salt is None or self._kdf is None:
            raise RuntimeError("保险箱已锁定")

    def _create_rolling_backup(self) -> None:
        if not self.vault_path.is_file():
            return
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        dst = self.backup_dir / f"vault_{stamp}.enc"
        shutil.copy2(self.vault_path, dst)

        backups = sorted(self.backup_dir.glob("vault_*.enc"), key=lambda p: p.stat().st_mtime)
        while len(backups) > self.MAX_ROLLING_BACKUPS:
            oldest = backups.pop(0)
            try:
                oldest.unlink()
            except OSError:
                pass

    def save(self, create_backup: bool = True) -> None:
        self._require_unlocked()
        assert self._key is not None and self._salt is not None and self._kdf is not None

        if create_backup and self.vault_path.is_file():
            self._create_rolling_backup()

        payload = {
            "entries": [e.to_dict() for e in self.entries],
            "settings": self.settings,
            "saved_at": now_iso(),
        }
        envelope = encrypt_payload(payload, self._key, self._salt, self._kdf)
        _atomic_write_json(self.vault_path, envelope)

    def change_master_password(self, old_password: str, new_password: str) -> None:
        self._require_unlocked()
        if len(new_password) < 4:
            raise ValueError("新主密码长度至少为 4 位")

        # Verify old password against current file
        envelope = json.loads(self.vault_path.read_text(encoding="utf-8"))
        decrypt_envelope(envelope, old_password)

        new_salt = generate_salt()
        new_kdf = {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P}
        new_key = derive_key(new_password, salt=new_salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)

        self._key = new_key
        self._salt = new_salt
        self._kdf = new_kdf
        self.save(create_backup=True)

    # --- CRUD Operations ---

    def add_entry(self, entry: AccountEntry) -> AccountEntry:
        self._require_unlocked()
        ts = now_iso()
        if not entry.id:
            entry.id = uuid.uuid4().hex
        entry.created_at = ts
        entry.updated_at = ts
        self.entries.append(entry)
        self.save()
        return entry

    def update_entry(self, updated: AccountEntry) -> AccountEntry:
        self._require_unlocked()
        for idx, existing in enumerate(self.entries):
            if existing.id == updated.id:
                updated.created_at = existing.created_at
                updated.updated_at = now_iso()
                self.entries[idx] = updated
                self.save()
                return updated
        raise KeyError("未找到要更新的账号记录")

    def delete_entry(self, entry_id: str) -> None:
        self._require_unlocked()
        before = len(self.entries)
        self.entries = [e for e in self.entries if e.id != entry_id]
        if len(self.entries) == before:
            raise KeyError("未找到要删除的账号记录")
        self.save()

    def get_entry(self, entry_id: str) -> Optional[AccountEntry]:
        for e in self.entries:
            if e.id == entry_id:
                return e
        return None

    def toggle_favorite(self, entry_id: str) -> bool:
        self._require_unlocked()
        entry = self.get_entry(entry_id)
        if not entry:
            raise KeyError("未找到账号记录")
        entry.favorite = not entry.favorite
        entry.updated_at = now_iso()
        self.save(create_backup=False)
        return entry.favorite

    def mark_used(self, entry_id: str) -> None:
        self._require_unlocked()
        entry = self.get_entry(entry_id)
        if not entry:
            return
        entry.last_used_at = now_iso()
        self.save(create_backup=False)

    # --- Querying & Filtering ---

    def get_categories(self) -> List[str]:
        cats = list(DEFAULT_CATEGORIES)
        for e in self.entries:
            if e.category and e.category not in cats:
                cats.append(e.category)
        return cats

    def search_entries(
        self,
        query: str = "",
        category: Optional[str] = None,
        favorites_only: bool = False,
        sort_by: str = "favorite_updated",
    ) -> List[AccountEntry]:
        q = query.strip().lower()
        results: List[AccountEntry] = []

        for e in self.entries:
            if favorites_only and not e.favorite:
                continue
            if category and category not in ("全部", "收藏") and e.category != category:
                continue
            if q:
                haystack = " ".join([
                    e.title,
                    e.username,
                    e.category,
                    e.url,
                    e.bind_info,
                    e.notes,
                ]).lower()
                if q not in haystack:
                    continue
            results.append(e)

        if sort_by == "title":
            results.sort(key=lambda e: (not e.favorite, e.title.lower()))
        elif sort_by == "least_used":
            # Never used or oldest last_used_at first (helpful to review dormant accounts)
            results.sort(key=lambda e: (e.last_used_at != "", e.last_used_at or e.updated_at))
        elif sort_by == "recent_used":
            results.sort(key=lambda e: (e.last_used_at == "", e.last_used_at), reverse=False)
            results.sort(key=lambda e: e.last_used_at or "", reverse=True)
        else:
            results.sort(key=lambda e: (e.favorite, e.updated_at), reverse=True)
        return results

    # --- Backup, Import & Export ---

    def export_encrypted_backup(self, target_path: Path) -> None:
        self._require_unlocked()
        self.save(create_backup=False)
        shutil.copy2(self.vault_path, target_path)

    def import_encrypted_backup(self, source_path: Path, backup_password: str) -> Tuple[int, int]:
        """Import and merge entries from an encrypted backup file.

        Returns (added_count, updated_count).
        """
        self._require_unlocked()
        envelope = json.loads(Path(source_path).read_text(encoding="utf-8"))
        payload, _, _, _ = decrypt_envelope(envelope, backup_password)
        incoming = [AccountEntry.from_dict(item) for item in payload.get("entries", [])]

        existing_by_id = {e.id: idx for idx, e in enumerate(self.entries)}
        added = 0
        updated = 0
        for item in incoming:
            if item.id in existing_by_id:
                idx = existing_by_id[item.id]
                if item.updated_at > self.entries[idx].updated_at:
                    self.entries[idx] = item
                    updated += 1
            else:
                self.entries.append(item)
                existing_by_id[item.id] = len(self.entries) - 1
                added += 1

        if added or updated:
            self.save(create_backup=True)
        return added, updated

    def export_plaintext_csv(self, target_path: Path) -> int:
        """Export all accounts to a UTF-8 BOM CSV file (explicitly requested by user)."""
        self._require_unlocked()
        fieldnames = ["名称", "分类", "账号/用户名", "密码", "网址", "绑定信息", "备注", "收藏"]
        with open(target_path, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for e in self.entries:
                writer.writerow({
                    "名称": e.title,
                    "分类": e.category,
                    "账号/用户名": e.username,
                    "密码": e.password,
                    "网址": e.url,
                    "绑定信息": e.bind_info,
                    "备注": e.notes,
                    "收藏": "是" if e.favorite else "否",
                })
        return len(self.entries)

    def import_csv(self, source_path: Path) -> int:
        """Import accounts from CSV (supports both our Chinese headers and Chrome/Edge CSV headers)."""
        self._require_unlocked()
        added = 0
        with open(source_path, "r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                if not row:
                    continue
                title = (row.get("名称") or row.get("name") or row.get("title") or "").strip()
                url = (row.get("网址") or row.get("url") or "").strip()
                username = (row.get("账号/用户名") or row.get("username") or row.get("账号") or "").strip()
                password = (row.get("密码") or row.get("password") or "").strip()
                category = (row.get("分类") or row.get("category") or "其他").strip() or "其他"
                bind_info = (row.get("绑定信息") or row.get("bind_info") or "").strip()
                notes = (row.get("备注") or row.get("note") or row.get("notes") or "").strip()
                fav_raw = (row.get("收藏") or row.get("favorite") or "").strip().lower()
                favorite = fav_raw in ("是", "true", "1", "yes")

                if not title and not username and not url:
                    continue
                if not title:
                    title = url or username

                ts = now_iso()
                self.entries.append(
                    AccountEntry(
                        title=title,
                        category=category,
                        username=username,
                        password=password,
                        url=url,
                        bind_info=bind_info,
                        notes=notes,
                        favorite=favorite,
                        created_at=ts,
                        updated_at=ts,
                    )
                )
                added += 1

        if added:
            self.save(create_backup=True)
        return added

"""Local cryptography utilities using Python stdlib + Windows CNG (bcrypt.dll).

Provides:
- scrypt key derivation (hashlib.scrypt)
- Hardware-accelerated AES-256-GCM authenticated encryption via Windows bcrypt.dll
- Cryptographically secure password generation and strength estimation
"""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import hashlib
import os
import secrets
import string
from typing import Tuple


# Windows CNG (bcrypt.dll) constants
BCRYPT_AES_ALGORITHM = "AES"
BCRYPT_CHAINING_MODE = "ChainingMode"
BCRYPT_CHAIN_MODE_GCM = "ChainingModeGCM"
BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION = 1

STATUS_SUCCESS = 0x00000000
STATUS_AUTH_TAG_MISMATCH = 0xC000A002

# Default scrypt parameters (memory-hard, ~60-120ms on modern desktop)
SCRYPT_N = 1 << 15  # 32768
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 64 * 1024 * 1024  # 64 MiB
KEY_LEN = 32  # AES-256
SALT_LEN = 16
NONCE_LEN = 12  # Standard 96-bit GCM nonce
TAG_LEN = 16    # 128-bit GCM authentication tag


class CryptoError(Exception):
    """Raised when encryption fails or authentication tag verification fails."""


class AuthenticationError(CryptoError):
    """Raised when decryption fails due to wrong password or tampered data."""


class _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.ULONG),
        ("dwInfoVersion", wintypes.ULONG),
        ("pbNonce", ctypes.c_void_p),
        ("cbNonce", wintypes.ULONG),
        ("pbAuthData", ctypes.c_void_p),
        ("cbAuthData", wintypes.ULONG),
        ("pbTag", ctypes.c_void_p),
        ("cbTag", wintypes.ULONG),
        ("pbMacContext", ctypes.c_void_p),
        ("cbMacContext", wintypes.ULONG),
        ("cbAAD", wintypes.ULONG),
        ("cbData", ctypes.c_ulonglong),
        ("dwFlags", wintypes.ULONG),
    ]


_bcrypt = ctypes.WinDLL("bcrypt.dll")

_bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
    ctypes.POINTER(ctypes.c_void_p),
    wintypes.LPCWSTR,
    wintypes.LPCWSTR,
    wintypes.ULONG,
]
_bcrypt.BCryptOpenAlgorithmProvider.restype = ctypes.c_uint32

_bcrypt.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, wintypes.ULONG]
_bcrypt.BCryptCloseAlgorithmProvider.restype = ctypes.c_uint32

_bcrypt.BCryptSetProperty.argtypes = [
    ctypes.c_void_p,
    wintypes.LPCWSTR,
    ctypes.c_void_p,
    wintypes.ULONG,
    wintypes.ULONG,
]
_bcrypt.BCryptSetProperty.restype = ctypes.c_uint32

_bcrypt.BCryptGenerateSymmetricKey.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.c_void_p,
    wintypes.ULONG,
    wintypes.ULONG,
]
_bcrypt.BCryptGenerateSymmetricKey.restype = ctypes.c_uint32

_bcrypt.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
_bcrypt.BCryptDestroyKey.restype = ctypes.c_uint32

_bcrypt.BCryptEncrypt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG),
    wintypes.ULONG,
]
_bcrypt.BCryptEncrypt.restype = ctypes.c_uint32

_bcrypt.BCryptDecrypt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.c_void_p,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.c_void_p,
    wintypes.ULONG,
    ctypes.POINTER(wintypes.ULONG),
    wintypes.ULONG,
]
_bcrypt.BCryptDecrypt.restype = ctypes.c_uint32


def _check_status(status: int, action: str) -> None:
    if status == STATUS_AUTH_TAG_MISMATCH:
        raise AuthenticationError("主密码错误或数据已被篡改")
    if status != STATUS_SUCCESS:
        raise CryptoError(f"Windows CNG {action} failed with NTSTATUS 0x{status:08X}")


def _open_aes_gcm_key(key: bytes) -> Tuple[ctypes.c_void_p, ctypes.c_void_p]:
    if len(key) != KEY_LEN:
        raise ValueError(f"AES-256 key must be {KEY_LEN} bytes")

    h_alg = ctypes.c_void_p()
    h_key = ctypes.c_void_p()

    status = _bcrypt.BCryptOpenAlgorithmProvider(
        ctypes.byref(h_alg), BCRYPT_AES_ALGORITHM, None, 0
    )
    _check_status(status, "BCryptOpenAlgorithmProvider")

    try:
        mode_bytes = (BCRYPT_CHAIN_MODE_GCM + "\x00").encode("utf-16-le")
        mode_buf = ctypes.create_string_buffer(mode_bytes, len(mode_bytes))
        status = _bcrypt.BCryptSetProperty(
            h_alg,
            BCRYPT_CHAINING_MODE,
            mode_buf,
            len(mode_bytes),
            0,
        )
        _check_status(status, "BCryptSetProperty(GCM)")

        key_buf = ctypes.create_string_buffer(key, len(key))
        status = _bcrypt.BCryptGenerateSymmetricKey(
            h_alg,
            ctypes.byref(h_key),
            None,
            0,
            key_buf,
            len(key),
            0,
        )
        _check_status(status, "BCryptGenerateSymmetricKey")
        return h_alg, h_key
    except Exception:
        if h_key.value:
            _bcrypt.BCryptDestroyKey(h_key)
        if h_alg.value:
            _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)
        raise


def aes_gcm_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> Tuple[bytes, bytes]:
    """Encrypt plaintext with AES-256-GCM and return (ciphertext, tag)."""
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"GCM nonce must be {NONCE_LEN} bytes")

    h_alg, h_key = _open_aes_gcm_key(key)
    try:
        nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
        tag_buf = ctypes.create_string_buffer(TAG_LEN)

        if aad:
            aad_buf = ctypes.create_string_buffer(aad, len(aad))
            aad_ptr = ctypes.cast(aad_buf, ctypes.c_void_p)
            aad_len = len(aad)
        else:
            aad_buf = None
            aad_ptr = None
            aad_len = 0

        auth_info = _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO()
        auth_info.cbSize = ctypes.sizeof(_BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)
        auth_info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION
        auth_info.pbNonce = ctypes.cast(nonce_buf, ctypes.c_void_p)
        auth_info.cbNonce = len(nonce)
        auth_info.pbAuthData = aad_ptr
        auth_info.cbAuthData = aad_len
        auth_info.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
        auth_info.cbTag = TAG_LEN

        if plaintext:
            pt_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
            ct_buf = ctypes.create_string_buffer(len(plaintext))
            pt_ptr = ctypes.cast(pt_buf, ctypes.c_void_p)
            ct_ptr = ctypes.cast(ct_buf, ctypes.c_void_p)
            pt_len = len(plaintext)
        else:
            pt_buf = ctypes.create_string_buffer(1)
            ct_buf = ctypes.create_string_buffer(1)
            pt_ptr = ctypes.cast(pt_buf, ctypes.c_void_p)
            ct_ptr = ctypes.cast(ct_buf, ctypes.c_void_p)
            pt_len = 0

        cb_result = wintypes.ULONG(0)
        status = _bcrypt.BCryptEncrypt(
            h_key,
            pt_ptr,
            pt_len,
            ctypes.byref(auth_info),
            None,
            0,
            ct_ptr,
            pt_len,
            ctypes.byref(cb_result),
            0,
        )
        _check_status(status, "BCryptEncrypt")

        ciphertext = ct_buf.raw[: cb_result.value] if pt_len > 0 else b""
        tag = tag_buf.raw[:TAG_LEN]
        return ciphertext, tag
    finally:
        _bcrypt.BCryptDestroyKey(h_key)
        _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)


def aes_gcm_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes = b"",
) -> bytes:
    """Decrypt AES-256-GCM ciphertext and verify authentication tag."""
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"GCM nonce must be {NONCE_LEN} bytes")
    if len(tag) != TAG_LEN:
        raise AuthenticationError("认证标签长度无效")

    h_alg, h_key = _open_aes_gcm_key(key)
    try:
        nonce_buf = ctypes.create_string_buffer(nonce, len(nonce))
        tag_buf = ctypes.create_string_buffer(tag, len(tag))

        if aad:
            aad_buf = ctypes.create_string_buffer(aad, len(aad))
            aad_ptr = ctypes.cast(aad_buf, ctypes.c_void_p)
            aad_len = len(aad)
        else:
            aad_buf = None
            aad_ptr = None
            aad_len = 0

        auth_info = _BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO()
        auth_info.cbSize = ctypes.sizeof(_BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO)
        auth_info.dwInfoVersion = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION
        auth_info.pbNonce = ctypes.cast(nonce_buf, ctypes.c_void_p)
        auth_info.cbNonce = len(nonce)
        auth_info.pbAuthData = aad_ptr
        auth_info.cbAuthData = aad_len
        auth_info.pbTag = ctypes.cast(tag_buf, ctypes.c_void_p)
        auth_info.cbTag = len(tag)

        if ciphertext:
            ct_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
            pt_buf = ctypes.create_string_buffer(len(ciphertext))
            ct_ptr = ctypes.cast(ct_buf, ctypes.c_void_p)
            pt_ptr = ctypes.cast(pt_buf, ctypes.c_void_p)
            ct_len = len(ciphertext)
        else:
            ct_buf = ctypes.create_string_buffer(1)
            pt_buf = ctypes.create_string_buffer(1)
            ct_ptr = ctypes.cast(ct_buf, ctypes.c_void_p)
            pt_ptr = ctypes.cast(pt_buf, ctypes.c_void_p)
            ct_len = 0

        cb_result = wintypes.ULONG(0)
        status = _bcrypt.BCryptDecrypt(
            h_key,
            ct_ptr,
            ct_len,
            ctypes.byref(auth_info),
            None,
            0,
            pt_ptr,
            ct_len,
            ctypes.byref(cb_result),
            0,
        )
        _check_status(status, "BCryptDecrypt")

        return pt_buf.raw[: cb_result.value] if ct_len > 0 else b""
    finally:
        _bcrypt.BCryptDestroyKey(h_key)
        _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)


def derive_key(
    password: str,
    salt: bytes,
    n: int = SCRYPT_N,
    r: int = SCRYPT_R,
    p: int = SCRYPT_P,
) -> bytes:
    """Derive a 256-bit key from a master password using scrypt."""
    if not password:
        raise ValueError("主密码不能为空")
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        maxmem=max(SCRYPT_MAXMEM, 256 * n * r),
        dklen=KEY_LEN,
    )


def generate_salt() -> bytes:
    return os.urandom(SALT_LEN)


def generate_nonce() -> bytes:
    return os.urandom(NONCE_LEN)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


AMBIGUOUS_CHARS = set("O0oIl1|`'\"\\")
DEFAULT_SYMBOLS = "!@#$%^&*()-_=+[]{}?"


def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = True,
) -> str:
    """Generate a cryptographically secure random password."""
    length = max(4, min(128, int(length)))
    pools = []

    def _filter(chars: str) -> str:
        if not exclude_ambiguous:
            return chars
        return "".join(c for c in chars if c not in AMBIGUOUS_CHARS)

    if use_upper:
        pools.append(_filter(string.ascii_uppercase))
    if use_lower:
        pools.append(_filter(string.ascii_lowercase))
    if use_digits:
        pools.append(_filter(string.digits))
    if use_symbols:
        pools.append(_filter(DEFAULT_SYMBOLS))

    pools = [p for p in pools if p]
    if not pools:
        pools = [_filter(string.ascii_lowercase + string.digits)]

    # Ensure at least one character from each selected pool when length allows
    chars = []
    if length >= len(pools):
        for pool in pools:
            chars.append(secrets.choice(pool))

    all_chars = "".join(pools)
    while len(chars) < length:
        chars.append(secrets.choice(all_chars))

    # Cryptographically secure Fisher-Yates shuffle
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)


def evaluate_password_strength(password: str) -> Tuple[int, str, str]:
    """Return (score_0_to_100, label, hex_color) for a password."""
    if not password:
        return 0, "未输入", "#94A3B8"

    score = 0
    length = len(password)
    if length >= 6:
        score += 15
    if length >= 10:
        score += 20
    if length >= 14:
        score += 15
    if length >= 18:
        score += 10

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    variety = sum([has_lower, has_upper, has_digit, has_symbol])
    score += variety * 10

    # Penalize low unique character count or simple repetition
    unique_ratio = len(set(password)) / max(1, length)
    if unique_ratio < 0.5:
        score = max(10, score - 20)

    score = min(100, score)

    if score < 35:
        return score, "较弱", "#DC2626"
    if score < 60:
        return score, "一般", "#D97706"
    if score < 85:
        return score, "较强", "#2563EB"
    return score, "极强", "#16A34A"

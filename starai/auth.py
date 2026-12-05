"""Login: password di-hash dengan scrypt, verifikasi 2 langkah TOTP (Google Authenticator, RFC 6238),
sesi berupa token acak di cookie HttpOnly (DB hanya menyimpan hash-nya)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import threading
import time
from datetime import datetime, timedelta

from . import db

COOKIE = "starai_session"
SESSION_HOURS = 12
COOKIE_SECURE = os.environ.get("STARAI_COOKIE_SECURE", "0") == "1"
MAX_FAILS, BLOCK_SECONDS = 5, 15 * 60
# Wajib 2FA (TOTP) untuk semua pengguna. Hanya matikan (STARAI_2FA=0) untuk uji lokal.
REQUIRE_2FA = os.environ.get("STARAI_2FA", "1") != "0"
ISSUER = "StarAI"
PENDING_SECONDS, PENDING_TRIES = 5 * 60, 5
_pending: dict[str, dict] = {}

_fails: dict[str, list[float]] = {}
_fails_lock = threading.Lock()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${h.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, salt_hex, hash_hex = stored.split("$")
    except ValueError:
        return False
    if algo != "scrypt":
        return False
    h = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(h.hex(), hash_hex)


def validate_new_password(username: str, password: str) -> str | None:
    if not (3 <= len(username) <= 64) or not username.replace("_", "").replace("-", "").replace(".", "").isalnum():
        return "Username 3-64 karakter: huruf, angka, titik, - atau _."
    if len(password) < 10:
        return "Password minimal 10 karakter."
    return None


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def blocked(ip: str) -> bool:
    with _fails_lock:
        recent = [t for t in _fails.get(ip, []) if time.time() - t < BLOCK_SECONDS]
        _fails[ip] = recent
        return len(recent) >= MAX_FAILS


def _fail(ip: str) -> None:
    with _fails_lock:
        _fails.setdefault(ip, []).append(time.time())


# ---------------- TOTP (RFC 6238, SHA-1, 6 digit, 30 detik: kompatibel Google Authenticator) ----------------
def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_code(secret: str, step: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    digest = hmac.new(key, step.to_bytes(8, "big"), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    value = int.from_bytes(digest[off:off + 4], "big") & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def totp_verify(secret: str, code: str, last_step: int = 0, window: int = 1) -> int | None:
    """Return langkah waktu yang cocok (untuk mencegah kode dipakai ulang), atau None."""
    code = "".join(c for c in (code or "") if c.isdigit())
    if len(code) != 6 or not secret:
        return None
    now_step = int(time.time() // 30)
    for step in range(now_step - window, now_step + window + 1):
        if step > last_step and hmac.compare_digest(totp_code(secret, step), code):
            return step
    return None


def otpauth_uri(username: str, secret: str) -> str:
    from urllib.parse import quote  # noqa: PLC0415
    return f"otpauth://totp/{quote(ISSUER)}:{quote(username)}?secret={secret}&issuer={quote(ISSUER)}&algorithm=SHA1&digits=6&period=30"


def qr_svg(data: str) -> str:
    try:
        import qrcode  # noqa: PLC0415
        import qrcode.image.svg  # noqa: PLC0415
    except ImportError:
        return ""
    img = qrcode.make(data, image_factory=qrcode.image.svg.SvgPathImage, box_size=10, border=2)
    return img.to_string(encoding="unicode")


# ---------------- login 2 langkah ----------------
def check_password(username: str, password: str, ip: str) -> dict | None:
    user = db.get_user(username)
    # Tetap hitung scrypt walau user tidak ada, supaya waktu respons tidak membocorkan username
    ok = verify_password(password, user["pw_hash"] if user else hash_password("dummy-password"))
    if not (user and ok):
        _fail(ip)
        return None
    return user


def begin_login(user: dict) -> dict:
    """Setelah password benar: minta kode TOTP, atau minta pendaftaran Google Authenticator bila belum."""
    now = time.time()
    for k in [k for k, v in _pending.items() if v["exp"] < now]:
        _pending.pop(k, None)
    token = secrets.token_urlsafe(32)
    entry = {"user_id": user["id"], "exp": now + PENDING_SECONDS, "tries": 0, "secret": None}
    if user.get("totp_secret"):
        _pending[token] = entry
        return {"mfa": "verify", "pending": token}
    entry["secret"] = new_totp_secret()
    _pending[token] = entry
    uri = otpauth_uri(user["username"], entry["secret"])
    return {"mfa": "setup", "pending": token, "secret": entry["secret"], "otpauth": uri, "qr": qr_svg(uri)}


def finish_login(pending: str, code: str, ip: str) -> str | None:
    """Verifikasi kode TOTP dari langkah kedua. Return token sesi bila benar."""
    entry = _pending.get(pending or "")
    if not entry or entry["exp"] < time.time():
        _pending.pop(pending or "", None)
        raise PermissionError("Sesi login kedaluwarsa. Masukkan username dan password lagi.")
    user = db.get_user_by_id(entry["user_id"])
    if not user:
        raise PermissionError("Pengguna tidak ditemukan.")
    secret = entry["secret"] or user.get("totp_secret") or ""
    step = totp_verify(secret, code, 0 if entry["secret"] else int(user.get("totp_last") or 0))
    if step is None:
        entry["tries"] += 1
        _fail(ip)
        if entry["tries"] >= PENDING_TRIES:
            _pending.pop(pending, None)
            raise PermissionError("Terlalu banyak kode salah. Masukkan username dan password lagi.")
        return None
    _pending.pop(pending, None)
    if entry["secret"]:
        db.set_totp(user["id"], entry["secret"], step)
    else:
        db.set_totp_last(user["id"], step)
    with _fails_lock:
        _fails.pop(ip, None)
    return start_session(user["id"])


def start_session(user_id: int) -> str:
    token = secrets.token_urlsafe(32)
    expires = (datetime.now() + timedelta(hours=SESSION_HOURS)).isoformat(timespec="seconds")
    db.create_session(_token_hash(token), user_id, expires)
    return token


def login(username: str, password: str, ip: str) -> str | None:
    """Login tanpa 2FA (hanya bila STARAI_2FA=0). Return token sesi jika berhasil."""
    user = check_password(username, password, ip)
    if not user:
        return None
    with _fails_lock:
        _fails.pop(ip, None)
    return start_session(user["id"])


def token_hash(token: str) -> str:
    return _token_hash(token)


def current_user(token: str | None) -> dict | None:
    return db.session_user(_token_hash(token)) if token else None


def logout(token: str | None) -> None:
    if token:
        db.delete_session(_token_hash(token))

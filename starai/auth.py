"""Login: password di-hash dengan scrypt, sesi berupa token acak di cookie HttpOnly (DB hanya menyimpan hash-nya)."""
from __future__ import annotations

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


def login(username: str, password: str, ip: str) -> str | None:
    """Return token sesi jika berhasil."""
    user = db.get_user(username)
    # Tetap hitung scrypt walau user tidak ada, supaya waktu respons tidak membocorkan username
    ok = verify_password(password, user["pw_hash"] if user else hash_password("dummy-password"))
    if not (user and ok):
        with _fails_lock:
            _fails.setdefault(ip, []).append(time.time())
        return None
    with _fails_lock:
        _fails.pop(ip, None)
    token = secrets.token_urlsafe(32)
    expires = (datetime.now() + timedelta(hours=SESSION_HOURS)).isoformat(timespec="seconds")
    db.create_session(_token_hash(token), user["id"], expires)
    return token


def current_user(token: str | None) -> dict | None:
    return db.session_user(_token_hash(token)) if token else None


def logout(token: str | None) -> None:
    if token:
        db.delete_session(_token_hash(token))

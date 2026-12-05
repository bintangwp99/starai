import os
import sys
import tempfile
from pathlib import Path

# Harus di-set sebelum modul starai di-import
os.environ["STARAI_AI"] = "0"
if not os.environ.get("STARAI_DB_URL"):
    os.environ["STARAI_DB_PATH"] = str(Path(tempfile.mkdtemp()) / "test.db")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


import pytest  # noqa: E402


def do_login(c, username: str, password: str):
    """Login 2 langkah: password, lalu kode TOTP (mendaftarkan Google Authenticator bila belum)."""
    import time

    from starai import auth, db

    r = c.post("/api/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    data = r.json()
    if data.get("ok"):
        return r
    secret = data["secret"] if data["mfa"] == "setup" else db.get_user(username)["totp_secret"]
    step = int(time.time() // 30)
    last = int(db.get_user(username).get("totp_last") or 0)
    if data["mfa"] == "verify" and step <= last:
        step = last + 1  # kode pada langkah waktu yang sama tidak boleh dipakai ulang
    r = c.post("/api/login/2fa", json={"pending": data["pending"], "code": auth.totp_code(secret, step)})
    assert r.status_code == 200, r.text
    return r


@pytest.fixture
def login():
    return do_login

import json
import time
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from starai import auth, db, runner
from starai.main import app
from starai.models import Finding
from starai.scanners import sast
from starai.scanners.base import mask_secret

PASSWORD = "rahasia-uji-123"


@pytest.fixture
def vuln_repo(tmp_path: Path) -> Path:
    (tmp_path / "app").mkdir()
    (tmp_path / "tests").mkdir()
    fake_key = "AKIA" + "Q" * 16  # dirangkai saat runtime agar tidak terdeteksi sebagai secret di repo ini
    (tmp_path / "app" / "orders.py").write_text(
        f'AWS_KEY = "{fake_key}"\n'
        "def get(cur, oid):\n"
        "    cur.execute(\"SELECT * FROM orders WHERE id = '%s'\" % oid)\n"
        "import os\nos.system(cmd)\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "test_x.py").write_text('password = "contoh-password-uji"\n', encoding="utf-8")
    return tmp_path


@pytest.fixture
def client(login):
    username = f"u{uuid.uuid4().hex[:10]}"
    db.upsert_user(username, auth.hash_password(PASSWORD), is_admin=False)
    c = TestClient(app)
    login(c, username, PASSWORD)
    return c


def test_password_hash_roundtrip():
    h = auth.hash_password("abc-def-ghi-1")
    assert auth.verify_password("abc-def-ghi-1", h)
    assert not auth.verify_password("salah", h)


def test_mask_secret_hides_value():
    masked = mask_secret("AKIA" + "Z" * 16)
    assert "Z" not in masked and masked.startswith("AKIA")


def test_risk_score_bounds():
    assert runner.risk_score([]) == 0
    many = [Finding("SAST", "t", "r", "x", "critical", "l") for _ in range(50)]
    assert 95 <= runner.risk_score(many) <= 100


def test_builtin_sast_finds_and_masks(vuln_repo):
    found = sast.builtin_scan(vuln_repo, lambda m: None)
    rules = {f.rule_id for f in found}
    assert {"aws-access-key", "sqli-concat", "cmd-injection"} <= rules
    aws = next(f for f in found if f.rule_id == "aws-access-key")
    assert "Q" * 8 not in aws.evidence


def test_requires_login():
    c = TestClient(app)
    assert c.get("/api/scans").status_code == 401
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert c.get("/healthz").status_code == 200


def test_wrong_password_rejected():
    c = TestClient(app)
    r = c.post("/api/login", json={"username": "tidak-ada", "password": "salah-sekali"})
    assert r.status_code in (401, 429)


def test_setup_blocked_when_not_local():
    c = TestClient(app)  # client host "testclient", bukan 127.0.0.1
    r = c.post("/api/setup", json={"username": "admin", "password": "password-panjang-1"})
    assert r.status_code in (403, 409)


def test_scan_requires_consent(client, vuln_repo):
    r = client.post("/api/scans", json={"project": "p", "repo_path": str(vuln_repo), "modules": ["SAST"], "consent": False})
    assert r.status_code == 400


def test_full_sast_scan_and_report(client, vuln_repo):
    project = f"uji-{uuid.uuid4().hex[:6]}"
    r = client.post("/api/scans", json={
        "project": project, "repo_path": str(vuln_repo), "modules": ["SAST"], "mode": "whitebox",
        "consent": True, "consent_by": "Penguji CI",
    })
    assert r.status_code == 200, r.text
    scan_id = r.json()["id"]
    for _ in range(60):
        scan = client.get(f"/api/scans/{scan_id}").json()
        if scan["status"] != "running":
            break
        time.sleep(0.5)
    assert scan["status"] == "done", scan.get("log")
    assert scan["summary"]["verified_total"] >= 3
    assert scan["summary"]["false_positive"] >= 1  # kredensial di folder tests/
    assert scan["created_by"].startswith("u")
    findings = client.get(f"/api/scans/{scan_id}/findings").json()
    assert any(f["rule_id"] == "aws-access-key" and f["status"] == "verified" for f in findings)
    pdf = client.get(f"/api/scans/{scan_id}/report.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")


def test_logout_invalidates_session(client):
    assert client.get("/api/me").status_code == 200
    client.post("/api/logout")
    assert client.get("/api/me").status_code == 401


def test_tools_catalog_and_selection(client):
    t = client.get("/api/tools").json()
    assert set(t["catalog"]) == {"SAST", "DAST", "VA", "Pentest"}
    assert any(e["key"] == "builtin" and e["installed"] for e in t["catalog"]["DAST"])
    r = client.post("/api/scans", json={"project": "alat", "modules": ["DAST"], "target_url": "http://127.0.0.1:9/",
                                        "consent": True, "consent_by": "Penguji", "tools": {"DAST": ["builtin", "palsu"]}})
    assert r.status_code == 200
    scan = client.get(f"/api/scans/{r.json()['id']}").json()
    assert scan["options"]["tools"] == {"DAST": ["builtin"]}


def test_totp_rfc6238_vector():
    # RFC 6238 lampiran B (SHA-1), kunci ASCII "12345678901234567890", T=59 -> 94287082 (8 digit) -> 6 digit 287082
    import base64
    secret = base64.b32encode(b"12345678901234567890").decode()
    assert auth.totp_code(secret, 59 // 30) == "287082"


def test_login_requires_totp_setup_then_code(login):
    import time
    username = f"g{uuid.uuid4().hex[:8]}"
    db.upsert_user(username, auth.hash_password(PASSWORD), is_admin=False)
    c = TestClient(app)
    r = c.post("/api/login", json={"username": username, "password": PASSWORD}).json()
    assert r["mfa"] == "setup" and r["otpauth"].startswith("otpauth://totp/StarAI:") and "<svg" in r["qr"]
    assert c.get("/api/me").status_code == 401                       # belum ada sesi sebelum kode benar
    bad = c.post("/api/login/2fa", json={"pending": r["pending"], "code": "000000"})
    assert bad.status_code == 401
    ok = c.post("/api/login/2fa", json={"pending": r["pending"], "code": auth.totp_code(r["secret"], int(time.time() // 30))})
    assert ok.status_code == 200 and c.get("/api/me").json()["totp"] is True
    # login berikutnya: langsung minta kode, kode yang sama tidak bisa dipakai ulang
    c2 = TestClient(app)
    r2 = c2.post("/api/login", json={"username": username, "password": PASSWORD}).json()
    assert r2["mfa"] == "verify" and "secret" not in r2
    replay = c2.post("/api/login/2fa", json={"pending": r2["pending"], "code": auth.totp_code(r["secret"], int(time.time() // 30))})
    assert replay.status_code == 401
    login(c2, username, PASSWORD)
    assert c2.get("/api/me").status_code == 200


def test_admin_user_management_and_password_change(login):
    import time
    admin = f"a{uuid.uuid4().hex[:8]}"
    db.upsert_user(admin, auth.hash_password(PASSWORD), is_admin=True)
    c = TestClient(app)
    login(c, admin, PASSWORD)
    new = f"n{uuid.uuid4().hex[:8]}"
    assert c.post("/api/admin/users", json={"username": new, "password": "pendek"}).status_code == 400
    assert c.post("/api/admin/users", json={"username": new, "password": "Password-Baru-123"}).status_code == 200
    assert c.post("/api/admin/users", json={"username": new, "password": "Password-Baru-123"}).status_code == 409
    users = {u["username"]: u for u in c.get("/api/admin/users").json()}
    assert users[new]["is_admin"] is False and users[admin]["totp"] is True
    # user biasa tidak bisa membuka menu admin
    cu = TestClient(app)
    login(cu, new, "Password-Baru-123")
    assert cu.get("/api/admin/users").status_code == 403
    # ganti password sendiri: butuh password lama + kode autentikator
    u = db.get_user(new)
    code = auth.totp_code(u["totp_secret"], int(time.time() // 30) + 1)
    assert cu.post("/api/me/password", json={"old_password": "salah", "new_password": "Password-Lain-456", "code": code}).status_code == 400
    assert cu.post("/api/me/password", json={"old_password": "Password-Baru-123", "new_password": "Password-Lain-456",
                                             "code": code}).status_code == 200
    assert cu.get("/api/me").status_code == 200                       # sesi sendiri tetap hidup
    # admin reset 2FA dan password -> sesi user berakhir
    uid = users[new]["id"]
    assert c.patch(f"/api/admin/users/{uid}", json={"reset_2fa": True, "password": "Password-Reset-789"}).status_code == 200
    assert cu.get("/api/me").status_code == 401
    assert db.get_user(new)["totp_secret"] is None
    assert c.delete(f"/api/admin/users/{users[admin]['id']}").status_code == 400   # tidak bisa hapus diri sendiri
    assert c.delete(f"/api/admin/users/{uid}").status_code == 200


def test_projects_crud(client, login):
    name = f"proj-{uuid.uuid4().hex[:6]}"
    assert client.post("/api/projects", json={"name": "bad/name"}).status_code == 400
    r = client.post("/api/projects", json={"name": name, "description": "Aplikasi uji", "target_url": "https://app.contoh.id",
                                           "server_host": "10.0.0.5", "repo_path": "https://github.com/o/r", "branch": "main"})
    assert r.status_code == 200
    pid = r.json()["id"]
    assert client.post("/api/projects", json={"name": name}).status_code == 409
    p = next(x for x in client.get("/api/projects").json() if x["project"] == name)
    assert p["id"] == pid and p["target_url"] == "https://app.contoh.id" and p["scans"] == 0
    renamed = name + "-v2"
    assert client.put(f"/api/projects/{pid}", json={"name": renamed, "target_url": "ftp://x"}).status_code == 400
    assert client.put(f"/api/projects/{pid}", json={"name": renamed, "target_url": "https://baru.contoh.id"}).status_code == 200
    assert any(x["project"] == renamed and x["target_url"] == "https://baru.contoh.id" for x in client.get("/api/projects").json())
    # hapus hanya admin
    assert client.delete(f"/api/projects/{pid}").status_code == 403
    admin = f"a{uuid.uuid4().hex[:8]}"
    db.upsert_user(admin, auth.hash_password(PASSWORD), is_admin=True)
    ca = TestClient(app)
    login(ca, admin, PASSWORD)
    assert ca.delete(f"/api/projects/{pid}").status_code == 200
    assert not any(x["project"] == renamed for x in client.get("/api/projects").json())


def test_scan_registers_unknown_project(client):
    name = f"auto-{uuid.uuid4().hex[:6]}"
    r = client.post("/api/scans", json={"project": name, "modules": ["DAST"], "target_url": "http://127.0.0.1:9/",
                                        "consent": True, "consent_by": "Penguji"})
    assert r.status_code == 200 and db.get_project(name)["target_url"] == "http://127.0.0.1:9/"


def test_scan_accepts_second_account_for_idor(client):
    r = client.post("/api/scans", json={"project": f"idor-{uuid.uuid4().hex[:6]}", "modules": ["Pentest"],
                                        "target_url": "http://127.0.0.1:9/", "consent": True, "consent_by": "QA",
                                        "web_auth": {"kind": "form", "login_url": "http://127.0.0.1:9/login", "username": "a", "password": "secretA"},
                                        "web_auth2": {"kind": "form", "login_url": "http://127.0.0.1:9/login", "username": "b", "password": "secretB"}})
    assert r.status_code == 200
    scan = client.get(f"/api/scans/{r.json()['id']}").json()
    assert "Akun kedua untuk uji IDOR" in scan["options"]["auth_info"]
    assert "secretA" not in json.dumps(scan) and "secretB" not in json.dumps(scan)   # kredensial tidak tersimpan

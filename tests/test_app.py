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
def client():
    username = f"u{uuid.uuid4().hex[:10]}"
    db.upsert_user(username, auth.hash_password(PASSWORD))
    c = TestClient(app)
    r = c.post("/api/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200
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

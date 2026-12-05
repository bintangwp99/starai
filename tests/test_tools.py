"""Uji parser alat tambahan (output palsu), katalog pilihan alat, clone repo privat, nama file laporan, dan base URL AI."""
import json
from pathlib import Path

from starai import llm, report
from starai.scanners import catalog, extra, sast


def fake_tool(monkeypatch, outputs: dict, files: dict | None = None, calls: list | None = None):
    """Ganti run_tool: kembalikan output per nama alat, dan tulis berkas output (-o/--jsonfile/-output) bila diminta."""
    def run(args, timeout=900, cwd=None, env=None):
        if calls is not None:
            calls.append((args, env))
        name = args[0]
        for flag in ("-o", "--jsonfile", "-output", "-oJ", "-quickout"):
            if flag in args and files and name in files:
                Path(args[args.index(flag) + 1]).write_text(files[name], encoding="utf-8")
        return outputs.get(name, (0, "", ""))
    monkeypatch.setattr(extra, "run_tool", run)
    monkeypatch.setattr(sast, "run_tool", run)


def test_bandit_parser(monkeypatch, tmp_path):
    out = {"results": [
        {"filename": str(tmp_path / "app.py"), "line_number": 7, "test_id": "B602", "test_name": "subprocess_popen_with_shell_equals_true",
         "issue_text": "subprocess call with shell=True identified.", "issue_severity": "HIGH", "issue_confidence": "HIGH",
         "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"}, "more_info": "https://bandit.readthedocs.io/x",
         "code": "subprocess.call(cmd, shell=True)"},
        {"filename": "x.py", "line_number": 1, "test_id": "B101", "test_name": "assert_used", "issue_text": "Assert used.",
         "issue_severity": "LOW", "issue_confidence": "LOW", "issue_cwe": {}, "code": ""}]}
    fake_tool(monkeypatch, {"bandit": (1, json.dumps(out), "")})
    res = extra.bandit_scan(tmp_path, lambda m: None)
    assert len(res) == 1
    f = res[0]
    assert f.severity == "high" and f.cwe == "CWE-78" and f.location == "app.py:7" and "bandit.readthedocs" in f.references


def test_osv_parser(monkeypatch, tmp_path):
    out = {"results": [{"source": {"path": str(tmp_path / "package-lock.json")}, "packages": [{
        "package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
        "vulnerabilities": [{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "summary": "Command Injection in lodash",
                             "affected": [{"package": {"name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
                             "references": [{"url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"}]}],
        "groups": [{"ids": ["GHSA-35jh-r3h4-6jhm"], "aliases": ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"], "max_severity": "7.2"}]}]}]}
    fake_tool(monkeypatch, {"osv-scanner": (1, json.dumps(out), "")})
    [f] = extra.osv_scan(tmp_path, lambda m: None)
    assert f.rule_id == "CVE-2021-23337" and f.severity == "high" and f.location == "package-lock.json"
    assert "4.17.21" in f.remediation and f.param == "lodash" and f.cvss == "7.2"


def test_nikto_parser(monkeypatch):
    rep = [{"host": "app.test", "port": "443", "vulnerabilities": [
        {"id": "999", "method": "GET", "url": "/backup.sql", "msg": "/backup.sql: Database backup file found.", "references": ""},
        {"id": "1", "method": "GET", "url": "/", "msg": "Retrieved x-powered-by header: PHP/7.4"}]}]
    calls = []
    fake_tool(monkeypatch, {}, {"nikto": json.dumps(rep)}, calls)
    res = extra.nikto_scan("https://app.test/", lambda m: None, ["Cookie: s=1"])
    assert [f.severity for f in res] == ["medium", "info"]
    assert res[0].location == "https://app.test/backup.sql"
    args = calls[0][0]
    assert "-ssl" in args and args[args.index("-Add-header") + 1] == "Cookie: s=1"


def test_wapiti_parser(monkeypatch):
    rep = {"classifications": {"SQL Injection": {"desc": "SQLi desc", "sol": "Pakai prepared statement", "ref": {"OWASP": "https://owasp.org/x"}}},
           "vulnerabilities": {"SQL Injection": [{"method": "GET", "path": "/item", "info": "SQL Injection via id", "level": 4,
                                                  "parameter": "id", "http_request": "GET /item?id=%27", "curl_command": "curl ..."}]},
           "anomalies": {}, "additionals": {}}
    fake_tool(monkeypatch, {}, {"wapiti": json.dumps(rep)})
    [f] = extra.wapiti_scan("https://app.test/", lambda m: None, "Pentest", extra.WAPITI_PENTEST)
    assert f.severity == "critical" and f.param == "id" and f.location == "https://app.test/item"
    assert f.remediation.startswith("Pakai") and "owasp.org" in f.references


def test_testssl_parser(monkeypatch):
    rep = [{"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
           {"id": "heartbleed", "severity": "OK", "finding": "not vulnerable"},
           {"id": "SWEET32", "severity": "LOW", "finding": "VULNERABLE", "cve": "CVE-2016-2183 CVE-2016-6329"}]
    fake_tool(monkeypatch, {}, {"testssl": json.dumps(rep)})
    res = extra.testssl_scan("app.test", 443, lambda m: None)
    assert [f.rule_id for f in res] == ["TLS1", "SWEET32"]
    assert "nvd.nist.gov/vuln/detail/CVE-2016-2183" in res[1].references


def test_ssh_audit_parser(monkeypatch):
    out = {"banner": {"raw": "SSH-2.0-OpenSSH_7.4"}, "cves": [{"name": "CVE-2018-15473", "cvssv2": 5.3, "description": "enumerate users"}],
           "kex": [{"algorithm": "diffie-hellman-group1-sha1", "notes": {"fail": ["using broken SHA-1"]}}],
           "mac": [{"algorithm": "hmac-sha1", "notes": {"warn": ["using weak hashing algorithm"]}}]}
    fake_tool(monkeypatch, {"ssh-audit": (3, json.dumps(out), "")})
    res = extra.ssh_audit_scan("srv.test", 22, lambda m: None)
    assert {f.rule_id for f in res} == {"CVE-2018-15473", "ssh-weak-fail", "ssh-weak-warn"}
    assert next(f for f in res if f.rule_id == "ssh-weak-fail").severity == "medium"


SQLMAP_OUT = """[INFO] testing connection to the target URL
sqlmap identified the following injection point(s) with a total of 46 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 5412=5412

    Type: UNION query
    Title: Generic UNION query (NULL) - 3 columns
    Payload: id=1 UNION ALL SELECT NULL,NULL,CONCAT(0x71)-- -
---
[INFO] the back-end DBMS is MySQL
back-end DBMS: MySQL >= 5.0.12
"""


def test_sqlmap_parser(monkeypatch):
    calls = []
    fake_tool(monkeypatch, {"sqlmap": (0, SQLMAP_OUT, "")}, calls=calls)
    [f] = extra.sqlmap_scan([{"url": "https://app.test/item?id=1"}], lambda m: None, ["Cookie: s=1"])
    assert f.severity == "critical" and f.param == "id" and "UNION query" in f.evidence and "MySQL" in f.evidence
    args = calls[0][0]
    assert args[args.index("--risk") + 1] == "1" and "--headers" in args


def test_dalfox_parser(monkeypatch):
    rep = {"findings": [
        {"type": "V", "param": "q", "data": "https://app.test/s?q=%3Csvg%3E", "cwe": "CWE-79", "message_str": "Triggered", "evidence": "DOM"},
        {"type": "V", "param": "q", "data": "https://app.test/s?q=%3Cimg%3E", "cwe": "CWE-79"},
        {"type": "I", "inject_type": "OutdatedComponent"}], "meta": {}}
    fake_tool(monkeypatch, {}, {"dalfox": json.dumps(rep)})
    res = extra.dalfox_scan(["https://app.test/s?q=1"], lambda m: None)
    assert len(res) == 1 and res[0].severity == "high" and res[0].param == "q"


def test_catalog_selection(monkeypatch):
    monkeypatch.setattr(catalog, "has_tool", lambda name: name in ("nuclei", "nikto"))
    cat = {e["key"]: e for e in catalog.catalog()["DAST"]}
    assert cat["nikto"]["installed"] and cat["nikto"]["default"] and not cat["wapiti"]["installed"]
    assert catalog.enabled("DAST", "nikto", {}) is True                      # tanpa pilihan: default
    assert catalog.enabled("DAST", "nikto", {"tools": {"DAST": ["builtin"]}}) is False
    assert catalog.enabled("DAST", "wapiti", {"tools": {"DAST": ["wapiti"]}}) is False   # tidak terpasang
    assert catalog.enabled("SAST", "builtin", {}) is True                    # semgrep/gitleaks tidak ada


def test_private_repo_clone_uses_askpass(monkeypatch, tmp_path):
    calls = []

    def run(args, timeout=900, cwd=None, env=None):
        calls.append((args, dict(env or {})))
        script = Path(env["GIT_ASKPASS"])
        assert script.exists() and "STARAI_GIT_TOKEN" in script.read_text()
        return 128, "", "fatal: Authentication failed for 'https://github.com/o/r/' token ghp_SECRET123"
    monkeypatch.setattr(sast, "run_tool", run)
    monkeypatch.setattr(sast, "github_diagnose", lambda url, token, branch="": "Token valid tetapi tidak punya akses")
    logs = []
    res = sast.run("https://github.com/o/r", logs.append, {"branch": "main"}, {"git_token": ' "ghp_SECRET123" '})
    assert res == []
    args, env = calls[0]
    assert env["STARAI_GIT_TOKEN"] == "ghp_SECRET123" and env["GIT_TERMINAL_PROMPT"] == "0"
    assert not any("ghp_SECRET123" in a for a in args)                       # token tidak ada di argumen proses
    text = "\n".join(logs)
    assert "ghp_SECRET123" not in text and "tidak punya akses" in text


def test_report_filename_and_title():
    assert report.report_filename("starjastip", ["DAST"]) == "StarAI_DAST_starjastip.pdf"
    assert report.report_filename("Toko Saya!", ["VA", "SAST"]) == "StarAI_SAST-VA_Toko_Saya.pdf"
    assert report.report_title(["Pentest"])[1] == "Laporan Penetration Testing"


def test_toc_layout_paginates():
    entries = [(0, f"Bab {i}", i) for i in range(80)]
    pages = report._toc_layout(entries)
    assert len(pages) >= 2 and sum(len(p) for p in pages) == 80


def test_invalid_base_url_is_ignored(monkeypatch):
    monkeypatch.setenv("STARAI_AI", "1")
    monkeypatch.setenv("STARAI_AI_PROVIDER", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test")
    monkeypatch.setenv("STARAI_AI_MODEL", "x/y:free")
    monkeypatch.setenv("STARAI_AI_BASE_URL", "openrouter.ai/api/v1")
    cfg = llm.chain(expand_free=False)[0]
    assert cfg["base"] == "https://openrouter.ai/api/v1"
    assert "STARAI_AI_BASE_URL" in llm.base_url_warning()
    monkeypatch.setenv("STARAI_AI_BASE_URL", "# komentar")
    assert llm.chain(expand_free=False)[0]["base"] == "https://openrouter.ai/api/v1"


def test_ffuf_parser(monkeypatch):
    rep = {"results": [
        {"url": "https://app.test/admin", "status": 200, "length": 500},
        {"url": "https://app.test/api/orders", "status": 401, "length": 20},
        {"url": "https://app.test/.env", "status": 200, "length": 80},
        {"url": "https://app.test/missing", "status": 404, "length": 10}]}
    fake_tool(monkeypatch, {}, {"ffuf": json.dumps(rep)})
    monkeypatch.setattr(extra, "WORDLIST", __import__("pathlib").Path(__file__))  # cukup ada
    found, res = extra.ffuf_discover("https://app.test", lambda m: None)
    assert "https://app.test/admin" in found and "https://app.test/api/orders" in found
    rules = {f.rule_id for f in res}
    assert "ffuf-protected" in rules and "ffuf-sensitive" in rules


def test_arjun_parser(monkeypatch):
    rep = {"https://app.test/item": {"params": ["user_id", "token"], "method": "GET"}}
    fake_tool(monkeypatch, {}, {"arjun": json.dumps(rep)})
    out = extra.arjun_params(["https://app.test/item"], lambda m: None)
    assert out["https://app.test/item"] == ["user_id", "token"]


def test_zap_parser(monkeypatch):
    rep = {"site": [{"@name": "https://app.test", "alerts": [
        {"pluginid": "40018", "name": "SQL Injection", "riskcode": "3", "desc": "<p>SQLi found</p>", "solution": "<p>Use params</p>",
         "reference": "<p>https://owasp.org/x</p>", "cweid": "89", "instances": [{"uri": "https://app.test/item?id=1", "method": "GET", "param": "id", "evidence": "error"}]},
        {"pluginid": "10096", "name": "Timestamp Disclosure", "riskcode": "0", "instances": [{"uri": "https://app.test/"}]}]}]}
    fake_tool(monkeypatch, {}, {"zap.sh": json.dumps(rep)})
    out = extra.zap_scan("https://app.test/", lambda m: None, ["Cookie: s=1"])
    assert len(out) == 1 and out[0].severity == "high" and out[0].cwe == "CWE-89" and out[0].param == "id"
    assert "Use params" in out[0].remediation


def test_commix_parser(monkeypatch):
    hit = "[+] The (GET) parameter 'addr' appears to be injectable via (results-based) classic command injection technique."
    fake_tool(monkeypatch, {"commix": (0, hit, "")})
    out = extra.commix_scan([{"url": "https://app.test/ping?addr=1"}], lambda m: None)
    assert len(out) == 1 and out[0].severity == "critical" and out[0].param == "addr"
    # tanpa temuan
    fake_tool(monkeypatch, {"commix": (0, "no injection found", "")})
    assert extra.commix_scan([{"url": "https://app.test/x"}], lambda m: None) == []


def test_catalog_pentest_has_new_tools(monkeypatch):
    monkeypatch.setattr(catalog, "has_tool", lambda name: True)
    keys = {e["key"] for e in catalog.catalog()["Pentest"]}
    assert {"sqlmap", "dalfox", "commix", "ffuf", "arjun", "zap", "nuclei", "wapiti", "builtin"} <= keys
    assert catalog.enabled("Pentest", "zap", {}) is True

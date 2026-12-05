"""SAST: Semgrep + Gitleaks + Trivy jika terpasang, ditambah aturan bawaan berbasis regex."""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from ..models import Finding, norm_severity
from .base import Log, has_tool, mask_secret, run_tool

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "vendor", ".idea", ".vscode"}
CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".java", ".go", ".rb", ".cs"}
TEXT_EXT = CODE_EXT | {".env", ".yml", ".yaml", ".json", ".ini", ".cfg", ".conf", ".properties", ".toml", ".xml", ".sh", ".txt"}
MAX_FILE = 1_000_000

# (rule_id, title, severity, cwe, regex, remediation)
CODE_RULES = [
    ("sqli-concat", "Kemungkinan SQL injection (query dirangkai dari string)", "critical", "CWE-89",
     re.compile(r"""(execute|query|raw|exec)\s*\(\s*(f["']|["'][^"']*(SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(\+|%|\.format))""", re.I),
     "Gunakan parameterized query / prepared statement, jangan merangkai input ke SQL."),
    ("sqli-template", "Kemungkinan SQL injection (template literal)", "critical", "CWE-89",
     re.compile(r"""(query|execute|raw)\s*\(\s*`[^`]*(SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{""", re.I),
     "Gunakan placeholder query ($1, ?) dan kirim nilai sebagai parameter."),
    ("code-eval", "Penggunaan eval/exec pada data dinamis", "high", "CWE-95",
     re.compile(r"""\b(eval|exec)\s*\(\s*(req|request|input|params|body|argv)""", re.I),
     "Hindari eval; parse data dengan parser yang aman (mis. json.loads)."),
    ("cmd-injection", "Kemungkinan command injection", "high", "CWE-78",
     re.compile(r"""(os\.system|subprocess\.\w+\([^)]*shell\s*=\s*True|child_process\.exec\(|shell_exec\(|\bsystem\()""", re.I),
     "Jalankan proses tanpa shell dan kirim argumen sebagai list; validasi input."),
    ("weak-hash", "Algoritma hash lemah (MD5/SHA1)", "medium", "CWE-328",
     re.compile(r"""\b(md5|sha1)\s*\(|hashlib\.(md5|sha1)|createHash\(\s*["'](md5|sha1)""", re.I),
     "Untuk password gunakan bcrypt/argon2; untuk integritas gunakan SHA-256 atau lebih kuat."),
    ("tls-verify-off", "Verifikasi sertifikat TLS dimatikan", "medium", "CWE-295",
     re.compile(r"""verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true""", re.I),
     "Aktifkan kembali verifikasi sertifikat."),
    ("debug-on", "Mode debug aktif di kode", "low", "CWE-489",
     re.compile(r"""\bDEBUG\s*=\s*True\b|app\.run\([^)]*debug\s*=\s*True""", re.I),
     "Matikan debug di produksi, baca dari variabel lingkungan."),
    ("cors-wildcard", "CORS mengizinkan semua origin", "medium", "CWE-942",
     re.compile(r"""Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*|cors\(\s*\)|origin\s*:\s*["']\*["']""", re.I),
     "Batasi origin ke domain yang dipercaya."),
    ("insecure-random", "Random tidak aman untuk token", "low", "CWE-338",
     re.compile(r"""(token|secret|password|otp)\w*\s*=\s*.*(Math\.random\(|random\.random\(|rand\()""", re.I),
     "Gunakan secrets / crypto.randomBytes untuk nilai rahasia."),
]

SECRET_RULES = [
    ("aws-access-key", "Kunci akses AWS bocor di repo", "critical", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private-key", "Private key tersimpan di repo", "critical", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("github-token", "Token GitHub bocor di repo", "high", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", "Token Slack bocor di repo", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", "Kunci API Google bocor di repo", "high", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe-key", "Kunci rahasia Stripe bocor di repo", "critical", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("anthropic-key", "Kunci API Anthropic bocor di repo", "high", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("generic-secret", "Kredensial hardcoded", "medium",
     re.compile(r"""(?i)\b(password|passwd|pwd|secret|api_?key|token)\b\s*[:=]\s*["']([^"'\s]{8,})["']""")),
]


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            p = Path(dirpath) / name
            ext = p.suffix.lower() if p.suffix else ("." + name.lower().lstrip(".") if name.startswith(".") else "")
            if ext in TEXT_EXT or name.lower().startswith(".env"):
                try:
                    if p.stat().st_size <= MAX_FILE:
                        yield p
                except OSError:
                    continue


def builtin_scan(root: Path, log: Log) -> list[Finding]:
    out: list[Finding] = []
    n = 0
    for path in _iter_files(root):
        n += 1
        rel = path.relative_to(root).as_posix()
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        is_code = path.suffix.lower() in CODE_EXT
        for i, line in enumerate(lines, 1):
            if len(line) > 2000:
                continue
            if is_code:
                for rid, title, sev, cwe, rx, fix in CODE_RULES:
                    if rx.search(line):
                        out.append(Finding("SAST", "builtin-sast", rid, title, sev, f"{rel}:{i}",
                                           evidence=line.strip()[:240], cwe=cwe, remediation=fix))
            for rid, title, sev, rx in SECRET_RULES:
                m = rx.search(line)
                if m:
                    secret = m.group(2) if rid == "generic-secret" else m.group(0)
                    if rid == "generic-secret" and re.search(r"(?i)(example|changeme|xxx|your_|<|\$\{|process\.env|os\.environ)", line):
                        continue
                    out.append(Finding("SAST", "builtin-secrets", rid, title, sev, f"{rel}:{i}",
                                       evidence=line.strip().replace(secret, mask_secret(secret))[:240],
                                       cwe="CWE-798",
                                       remediation="Cabut/rotasi kredensial, hapus dari riwayat git, simpan di secret manager."))
    log(f"SAST bawaan: {n} berkas diperiksa, {len(out)} temuan mentah")
    return out


def semgrep_scan(root: Path, log: Log) -> list[Finding]:
    code, out, err = run_tool(["semgrep", "scan", "--config", "auto", "--json", "--quiet", str(root)], timeout=1800)
    data = json.loads(out or "{}")
    res = []
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        cwe = meta.get("cwe", "")
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        refs = meta.get("references") or []
        owasp = meta.get("owasp") or ""
        if isinstance(owasp, list):
            owasp = next((o for o in owasp if "2021" in o), owasp[0] if owasp else "")
        res.append(Finding("SAST", "semgrep", r.get("check_id", ""), extra.get("message", "")[:160] or r.get("check_id", ""),
                           norm_severity(meta.get("impact") or extra.get("severity")),
                           f"{_rel(root, r.get('path', ''))}:{r.get('start', {}).get('line', '')}",
                           evidence=(extra.get("lines") or "")[:400], description=extra.get("message", ""),
                           cwe=str(cwe).split(":")[0][:60], owasp=str(owasp).replace(" - ", " ")[:120],
                           references="\n".join(x for x in refs if isinstance(x, str))[:1000],
                           remediation=(extra.get("fix") and f"Saran perbaikan otomatis: {extra['fix']}") or ""))
    log(f"Semgrep: {len(res)} temuan")
    return res


def gitleaks_scan(root: Path, log: Log) -> list[Finding]:
    fd, report = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        # --no-git: pindai isi folder (repo hasil clone dangkal maupun folder biasa)
        run_tool(["gitleaks", "detect", "--no-git", "--source", str(root), "--report-format", "json",
                  "--report-path", report, "--no-banner", "--redact"], timeout=900)
        data = json.loads(Path(report).read_text(encoding="utf-8") or "[]")
    finally:
        os.unlink(report)
    res = [Finding("SAST", "gitleaks", d.get("RuleID", ""), f"Secret bocor: {d.get('Description', d.get('RuleID', ''))}",
                   "critical" if "aws" in d.get("RuleID", "").lower() or "private" in d.get("RuleID", "").lower() else "high",
                   f"{_rel(root, d.get('File', ''))}:{d.get('StartLine', '')}", evidence=(d.get("Match") or "")[:200], cwe="CWE-798",
                   remediation="Cabut/rotasi kredensial dan bersihkan riwayat git.")
           for d in data]
    log(f"Gitleaks: {len(res)} temuan")
    return res


def trivy_fs_scan(root: Path, log: Log) -> list[Finding]:
    code, out, err = run_tool(["trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln,misconfig", str(root)], timeout=1800)
    data = json.loads(out or "{}")
    res = []
    for result in data.get("Results", []) or []:
        target = result.get("Target", "")
        for v in result.get("Vulnerabilities", []) or []:
            score = ""
            for src in ("nvd", "ghsa", "redhat"):
                c = (v.get("CVSS") or {}).get(src) or {}
                if c.get("V3Score"):
                    score = str(c["V3Score"])
                    break
            refs = [v.get("PrimaryURL") or ""] + (v.get("References") or [])[:5]
            res.append(Finding("SAST", "trivy", v.get("VulnerabilityID", ""),
                               f"Dependensi rentan: {v.get('PkgName')} {v.get('InstalledVersion')} ({v.get('VulnerabilityID')})",
                               norm_severity(v.get("Severity")), target, description=(v.get("Description") or v.get("Title") or "")[:600],
                               evidence=f"Paket {v.get('PkgName')} versi {v.get('InstalledVersion')} di {target}"
                                        + (f"; diperbaiki di {v.get('FixedVersion')}" if v.get("FixedVersion") else ""),
                               cwe=", ".join((v.get("CweIDs") or [])[:2]) or "CWE-1395", cvss=score, param=v.get("PkgName", ""),
                               references="\n".join(r for r in refs if r),
                               remediation=(f"Perbarui {v.get('PkgName')} ke versi {v.get('FixedVersion')} atau lebih baru, lalu jalankan ulang tes."
                                            if v.get("FixedVersion") else "Belum ada versi perbaikan; pertimbangkan mitigasi atau ganti paket.")))
        for m in result.get("Misconfigurations", []) or []:
            res.append(Finding("SAST", "trivy", m.get("ID", ""), f"Miskonfigurasi: {m.get('Title')}",
                               norm_severity(m.get("Severity")), target, description=(m.get("Description") or "")[:300],
                               remediation=m.get("Resolution", "")))
    log(f"Trivy fs: {len(res)} temuan")
    return res


GIT_URL = re.compile(r"^https://[A-Za-z0-9.\-]+/[\w.\-/]+$")
ASKPASS = """#!/bin/sh
case "$1" in
  Username*) printf '%s\\n' "$STARAI_GIT_USER" ;;
  *) printf '%s\\n' "$STARAI_GIT_TOKEN" ;;
esac
"""


def _rel(root: Path, path: str) -> str:
    p = Path(path)
    try:
        return p.relative_to(root).as_posix() if p.is_absolute() else p.as_posix()
    except ValueError:
        return p.as_posix()


def _clean_token(token: str) -> str:
    token = (token or "").strip().strip('"').strip("'").strip()
    for prefix in ("token ", "Bearer ", "bearer "):
        if token.startswith(prefix):
            token = token[len(prefix):].strip()
    return token


def github_diagnose(repo_url: str, token: str, branch: str = "") -> str:
    """Pesan penyebab yang jelas bila clone repo GitHub gagal (token salah, tanpa akses, cabang tidak ada)."""
    m = re.match(r"^https://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$", repo_url)
    if not m:
        return ""
    import httpx  # noqa: PLC0415
    owner, repo = m.groups()
    hdr = {"Accept": "application/vnd.github+json", "User-Agent": "starai-scanner"}
    if token:
        hdr["Authorization"] = f"Bearer {token}"
    try:
        with httpx.Client(timeout=15, headers=hdr) as c:
            r = c.get(f"https://api.github.com/repos/{owner}/{repo}")
            if r.status_code == 401:
                return "GitHub menolak token (401): token salah, kedaluwarsa, atau terpotong saat disalin. Buat token baru."
            if r.status_code in (403, 404):
                if not token:
                    return "Repo tidak ditemukan atau privat. Isi token Git di form SAST."
                u = c.get("https://api.github.com/user")
                who = u.json().get("login", "?") if u.status_code == 200 else "?"
                return (f"Token valid (akun {who}) tetapi tidak punya akses ke {owner}/{repo}. Fine-grained token: pilih Resource owner "
                        f"'{owner}', Repository access 'Only select repositories' -> {repo}, izin Contents: Read-only. "
                        "Classic token: centang scope 'repo'. Bila repo milik organisasi, token juga harus disetujui (SSO/approval) oleh organisasi.")
            if r.status_code == 200 and branch:
                b = c.get(f"https://api.github.com/repos/{owner}/{repo}/branches/{branch}")
                if b.status_code == 404:
                    return f"Cabang '{branch}' tidak ada di {owner}/{repo} (default: {r.json().get('default_branch')})."
            if r.status_code == 200:
                return "Repo dapat diakses lewat API; periksa juga izin token untuk git clone (Contents: Read)."
    except Exception as e:  # noqa: BLE001
        return f"Tidak bisa menghubungi api.github.com ({e})"
    return ""


def clone_repo(repo_url: str, dest: str, token: str, branch: str, log: Log) -> bool:
    """Clone dangkal. Token dikirim lewat GIT_ASKPASS (tidak di URL, tidak di argumen proses, tidak di log)."""
    env = {"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "GIT_CONFIG_NOSYSTEM": "1"}
    with tempfile.TemporaryDirectory(prefix="starai-askpass-") as ap:
        args = ["git", "-c", "credential.helper=", "-c", "core.askPass="]
        if token:
            script = Path(ap) / "askpass.sh"
            script.write_text(ASKPASS, encoding="utf-8")
            script.chmod(0o700)
            env.update({"GIT_ASKPASS": str(script), "STARAI_GIT_TOKEN": token,
                        "STARAI_GIT_USER": "x-access-token" if "github" in repo_url else "oauth2"})
            args = ["git", "-c", "credential.helper=", "-c", f"core.askPass={script}"]
        clone = args + ["clone", "--depth", "1", "--quiet", "--single-branch"] + (["--branch", branch] if branch else []) + ["--", repo_url, dest]
        code, _, err = run_tool(clone, timeout=600, env=env)
    if code == 0:
        return True
    err = err.replace(token, "****") if token else err
    log(f"Clone gagal: {err.strip()[:300]}")
    hint = github_diagnose(repo_url, token, branch) if "github.com" in repo_url else ""
    log("SAST dilewati: " + (hint or "periksa URL repo, cabang, dan token Git (repo privat)."))
    return False


def run(repo_path: str, log: Log, options: dict | None = None, secrets: dict | None = None) -> list[Finding]:
    secrets, options = secrets or {}, options or {}
    repo_path = repo_path.strip()
    if repo_path.startswith("https://") and not GIT_URL.match(repo_path.rstrip("/")):
        log("SAST dilewati: URL repo tidak valid (contoh: https://github.com/user/repo)")
        return []
    if GIT_URL.match(repo_path.rstrip("/")):
        repo_path = repo_path.rstrip("/")
        token = _clean_token(secrets.get("git_token", ""))
        branch = (options.get("branch") or "").strip()
        with tempfile.TemporaryDirectory(prefix="starai-") as tmp:
            log(f"Meng-clone {repo_path}{' (repo privat, pakai token)' if token else ''}{f' cabang {branch}' if branch else ''}")
            if not clone_repo(repo_path, tmp, token, branch, log):
                return []
            return _scan_dir(Path(tmp), log, options)
    root = Path(repo_path).expanduser()
    if not root.is_dir():
        log(f"SAST dilewati: folder repo tidak ditemukan ({repo_path})")
        return []
    return _scan_dir(root, log, options)


def _scan_dir(root: Path, log: Log, options: dict | None = None) -> list[Finding]:
    from . import extra  # noqa: PLC0415
    from .catalog import enabled  # noqa: PLC0415
    n_files = sum(1 for _ in _iter_files(root))
    log(f"Repo siap: {n_files} berkas teks/kode akan dianalisis")
    findings: list[Finding] = []
    external = [("semgrep", semgrep_scan), ("gitleaks", gitleaks_scan), ("trivy", trivy_fs_scan),
                ("osv-scanner", extra.osv_scan), ("bandit", extra.bandit_scan)]
    used = []
    for name, fn in external:
        if not enabled("SAST", name, options):
            log(f"{name}: {'tidak dipilih' if has_tool(name) else 'tidak terpasang'}, dilewati")
            continue
        if name == "bandit" and not any(root.rglob("*.py")):
            log("bandit dilewati: tidak ada berkas Python")
            continue
        try:
            log(f"Menjalankan {name}…")
            findings += fn(root, log)
            used.append(name)
        except Exception as e:  # noqa: BLE001 - satu tool gagal tidak boleh menghentikan scan
            log(f"{name} gagal: {e}")
    if enabled("SAST", "builtin", options) or not ({"semgrep", "gitleaks"} & set(used)):
        findings += builtin_scan(root, log)
    log(f"SAST selesai: alat dipakai {', '.join(used + ['bawaan']) if used else 'bawaan'}")
    return findings

from __future__ import annotations

from dataclasses import dataclass, field, asdict

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}
MODULES = ["SAST", "DAST", "VA", "Pentest"]
MODULE_LABEL = {"SAST": "SAST", "DAST": "DAST", "VA": "VA aplikasi & server", "Pentest": "Pentest"}
FIX_DAYS = {"critical": "7 hari", "high": "30 hari", "medium": "90 hari", "low": "Siklus rilis berikut", "info": "Opsional"}


@dataclass
class Finding:
    module: str            # SAST | DAST | VA | Pentest
    tool: str              # semgrep, builtin-sast, nmap, ...
    rule_id: str
    title: str
    severity: str          # critical | high | medium | low | info
    location: str          # URL, berkas:baris, atau host:port
    evidence: str = ""
    description: str = ""
    remediation: str = ""
    cwe: str = ""
    status: str = "raw"    # raw | verified | false_positive
    ai_note: str = ""
    id: int | None = None
    impact: str = ""
    references: str = ""   # satu URL per baris
    owasp: str = ""
    cvss: str = ""
    param: str = ""        # parameter / field yang terdampak
    steps: str = ""        # langkah reproduksi

    def to_dict(self) -> dict:
        return asdict(self)


def norm_severity(value: str | None) -> str:
    v = (value or "").strip().lower()
    mapping = {
        "error": "high", "warning": "medium", "note": "low", "unknown": "info",
        "informational": "info", "moderate": "medium", "important": "high",
    }
    v = mapping.get(v, v)
    return v if v in SEVERITIES else "info"


@dataclass
class ScanRequest:
    project: str
    target_url: str = ""
    repo_path: str = ""
    server_host: str = ""
    modules: list[str] = field(default_factory=list)
    mode: str = "hybrid"   # blackbox | greybox | whitebox | hybrid
    consent_by: str = ""
    # Opsi non-rahasia (disimpan): kedalaman, level pentest, deskripsi kredensial, dsb.
    options: dict = field(default_factory=dict)
    # Kredensial (TIDAK disimpan): web auth, SSH, token git. Hanya di memori selama scan.
    secrets: dict = field(default_factory=dict, repr=False)

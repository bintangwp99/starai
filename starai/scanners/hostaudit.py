"""Audit server terautentikasi lewat SSH (baca-saja): OS EOL, update keamanan tertunda, konfigurasi SSH,
firewall, layanan yang mendengarkan di semua interface, akun UID 0, reboot tertunda, auto-update.

Hanya menjalankan perintah baca. Tidak ada yang diinstal atau diubah di server.
"""
from __future__ import annotations

import io
import re

from ..models import Finding
from .base import Log

# Rilis yang sudah tidak mendapat patch keamanan standar per Desember 2026
EOL_OS = {
    ("ubuntu", "14.04"), ("ubuntu", "16.04"), ("ubuntu", "18.04"), ("ubuntu", "20.04"), ("ubuntu", "21.04"), ("ubuntu", "21.10"),
    ("ubuntu", "22.10"), ("ubuntu", "23.04"), ("ubuntu", "23.10"), ("ubuntu", "24.10"), ("ubuntu", "25.04"),
    ("debian", "8"), ("debian", "9"), ("debian", "10"), ("debian", "11"),
    ("centos", "6"), ("centos", "7"), ("centos", "8"), ("rhel", "7"), ("almalinux", "8.0"), ("rocky", "8.0"),
    ("fedora", "38"), ("fedora", "39"), ("fedora", "40"), ("fedora", "41"),
}
DB_PORTS = {3306: "MySQL/MariaDB", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
            11211: "Memcached", 5984: "CouchDB", 2375: "Docker API"}

COMMANDS = {
    "os": "cat /etc/os-release 2>/dev/null",
    "kernel": "uname -r",
    "apt": "command -v apt >/dev/null && apt list --upgradable 2>/dev/null | tail -n +2",
    "dnf": "command -v dnf >/dev/null && dnf -q updateinfo list --security 2>/dev/null | head -200",
    "apt_age": "stat -c %Y /var/lib/apt/periodic/update-success-stamp /var/cache/apt/pkgcache.bin 2>/dev/null | sort -n | tail -1; date +%s",
    "reboot": "test -f /var/run/reboot-required && cat /var/run/reboot-required.pkgs 2>/dev/null | head -20; test -f /var/run/reboot-required && echo REBOOT",
    "sshd": "sudo -n sshd -T 2>/dev/null || cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -Ev '^\\s*(#|$)'",
    "listen": "ss -tulnH 2>/dev/null || netstat -tuln 2>/dev/null",
    "fw": "(sudo -n ufw status 2>/dev/null | head -1); for s in ufw firewalld nftables netfilter-persistent; do printf '%s=' $s; systemctl is-active $s 2>/dev/null; done",
    "f2b": "systemctl is-active fail2ban 2>/dev/null",
    "autoupd": "systemctl is-enabled unattended-upgrades 2>/dev/null; systemctl is-enabled dnf-automatic.timer 2>/dev/null; true",
    "uid0": "awk -F: '$3==0{print $1}' /etc/passwd",
    "sudo": "sudo -n true 2>/dev/null && echo NOPASSWD",
    "docker_sock": "ls -l /var/run/docker.sock 2>/dev/null; id",
}


def _parse_os(text: str) -> tuple[str, str, str]:
    kv = dict(re.findall(r'^(\w+)="?([^"\n]*)"?', text, re.M))
    return kv.get("ID", "").lower(), kv.get("VERSION_ID", ""), kv.get("PRETTY_NAME", "")


def _connect(host: str, ssh: dict, log: Log):
    import paramiko  # noqa: PLC0415

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    pkey = None
    if ssh.get("private_key"):
        key_text = ssh["private_key"].strip() + "\n"
        for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
            try:
                pkey = cls.from_private_key(io.StringIO(key_text), password=ssh.get("passphrase") or None)
                break
            except Exception:  # noqa: BLE001
                continue
        if pkey is None:
            raise ValueError("private key tidak dapat dibaca (format/passphrase salah)")
    client.connect(host, port=int(ssh.get("port") or 22), username=ssh["username"], password=ssh.get("password") or None,
                   pkey=pkey, timeout=15, banner_timeout=15, auth_timeout=15, look_for_keys=False, allow_agent=False)
    hk = client.get_transport().get_remote_server_key()
    log(f"Audit SSH: terhubung ke {host} sebagai {ssh['username']} (host key {hk.get_name()} {hk.fingerprint})")
    return client


def audit(host: str, ssh: dict, log: Log) -> list[Finding]:
    client = _connect(host, ssh, log)
    res: dict[str, str] = {}
    try:
        for key, cmd in COMMANDS.items():
            _, stdout, _ = client.exec_command(cmd, timeout=60)
            res[key] = stdout.read(400_000).decode("utf-8", "replace").strip()
    finally:
        client.close()

    out: list[Finding] = []
    loc = f"{host} (audit SSH)"

    def add(rule, title, sev, **kw):
        out.append(Finding("VA", "ssh-audit", rule, title, sev, loc, **kw))

    os_id, ver, pretty = _parse_os(res["os"])
    log(f"Audit SSH: OS {pretty or os_id} kernel {res['kernel']}")
    major = ver.split(".")[0] if os_id in ("debian", "centos", "rhel", "fedora") else ver
    if (os_id, major) in EOL_OS or (os_id, ver) in EOL_OS:
        add("os-eol", f"Sistem operasi sudah EOL: {pretty}", "high", cwe="CWE-1104", evidence=res["os"][:300],
            remediation="Upgrade ke rilis yang masih didukung (mis. Ubuntu 24.04 LTS / Debian 12) atau aktifkan dukungan diperpanjang (Ubuntu Pro ESM).")

    # update keamanan tertunda
    pkgs = [ln for ln in res["apt"].splitlines() if "/" in ln]
    sec = [ln for ln in pkgs if "-security" in ln]
    if res["dnf"]:
        sec = [ln for ln in res["dnf"].splitlines() if re.search(r"(Critical|Important|Moderate|Low)/Sec", ln)]
    if sec:
        crit = [ln for ln in sec if re.search(r"(Critical|Important)/Sec|openssl|openssh|linux-image|sudo|glibc|libc6|systemd", ln)]
        add("pending-security-updates", f"{len(sec)} paket menunggu update keamanan", "high" if crit else "medium", cwe="CWE-1104",
            evidence="\n".join(ln.split("[")[0].strip() for ln in sec[:25]),
            description="Daftar diambil dari cache paket server; jalankan `apt update` agar daftar paling baru.",
            remediation="Jalankan `sudo apt update && sudo apt upgrade` (atau `dnf upgrade --security`), lalu reboot bila kernel/glibc diperbarui; "
                        "aktifkan unattended-upgrades.")
    elif pkgs:
        add("pending-updates", f"{len(pkgs)} paket dapat diperbarui (non-keamanan)", "low", cwe="CWE-1104",
            evidence="\n".join(ln.split("[")[0].strip() for ln in pkgs[:15]), remediation="Jadwalkan pembaruan paket rutin.")
    nums = [int(x) for x in res["apt_age"].split() if x.isdigit()]
    if len(nums) >= 2 and nums[-1] - nums[0] > 14 * 86400 and os_id in ("ubuntu", "debian"):
        add("apt-stale", f"Daftar paket tidak diperbarui {(nums[-1] - nums[0]) // 86400} hari", "low", cwe="CWE-1104",
            remediation="Jalankan `apt update` rutin (unattended-upgrades melakukannya otomatis) agar update keamanan terdeteksi.")
    if "REBOOT" in res["reboot"]:
        add("reboot-required", "Server perlu reboot untuk menerapkan update (kernel/library)", "medium", cwe="CWE-1104",
            evidence=res["reboot"].replace("REBOOT", "").strip()[:300], remediation="Jadwalkan reboot agar patch kernel/library aktif.")

    # SSH
    sshd = res["sshd"].lower()

    def opt(name):
        m = re.findall(rf"^\s*{name}\s+(\S+)", sshd, re.M)
        return m[0] if m else None
    if opt("permitrootlogin") in ("yes",):
        add("ssh-root-login", "SSH mengizinkan login root dengan password", "high", cwe="CWE-250", evidence="PermitRootLogin yes",
            remediation="Set `PermitRootLogin no` (atau prohibit-password) lalu `systemctl reload ssh`; pakai akun biasa + sudo.")
    pw = opt("passwordauthentication")
    if pw != "no":
        add("ssh-password-auth", "SSH menerima login dengan password", "medium" if "active" not in res["f2b"] else "low", cwe="CWE-521",
            evidence=f"PasswordAuthentication {pw or 'yes (default)'}; fail2ban {res['f2b'] or 'tidak aktif'}",
            remediation="Gunakan kunci SSH, set `PasswordAuthentication no`, dan aktifkan fail2ban/rate limit.")
    if opt("x11forwarding") == "yes":
        add("ssh-x11", "SSH X11Forwarding aktif", "low", cwe="CWE-16", evidence="X11Forwarding yes", remediation="Set `X11Forwarding no`.")
    mx = opt("maxauthtries")
    if mx and mx.isdigit() and int(mx) > 6:
        add("ssh-maxauthtries", f"SSH MaxAuthTries tinggi ({mx})", "low", cwe="CWE-307", remediation="Set `MaxAuthTries 3`-`4`.")

    # layanan yang mendengarkan di semua interface
    for line in res["listen"].splitlines():
        m = re.search(r"(0\.0\.0\.0|\*|\[::\]|:::)[:.](\d+)\s", line + " ")
        if m and int(m.group(2)) in DB_PORTS:
            port = int(m.group(2))
            add(f"listen-all-{port}", f"{DB_PORTS[port]} mendengarkan di semua interface (0.0.0.0:{port})", "medium", cwe="CWE-284",
                evidence=line.strip()[:200],
                remediation=f"Bind {DB_PORTS[port]} ke 127.0.0.1 (atau jaringan privat) dan blokir port {port} di firewall.")

    # firewall
    fw = res["fw"]
    if "Status: active" not in fw and not re.search(r"(ufw|firewalld|nftables|netfilter-persistent)=active", fw):
        add("no-firewall", "Firewall host tidak terdeteksi aktif", "medium", cwe="CWE-284", evidence=fw[:200],
            description="Status ufw tidak bisa dibaca tanpa sudo; hasil berdasarkan status service systemd.",
            remediation="Aktifkan firewall default-deny (mis. `ufw default deny incoming && ufw allow 22,80,443/tcp && ufw enable`).")
    if "active" not in res["f2b"]:
        add("no-fail2ban", "fail2ban tidak aktif", "low", cwe="CWE-307",
            remediation="Pasang dan aktifkan fail2ban (jail sshd) untuk memblokir brute force.")
    if not re.search(r"enabled", res["autoupd"]):
        add("no-auto-updates", "Pembaruan keamanan otomatis tidak aktif", "low", cwe="CWE-1104",
            remediation="Ubuntu/Debian: `apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades`; RHEL: dnf-automatic.")
    extra_root = [u for u in res["uid0"].split() if u != "root"]
    if extra_root:
        add("uid0-accounts", f"Akun selain root dengan UID 0: {', '.join(extra_root)}", "high", cwe="CWE-250",
            remediation="Hapus atau ubah UID akun tersebut; hanya root yang boleh UID 0.")
    if "NOPASSWD" in res["sudo"]:
        add("sudo-nopasswd", f"Akun {ssh['username']} dapat sudo tanpa password", "low", cwe="CWE-250",
            remediation="Wajibkan password untuk sudo kecuali akun otomasi yang dibatasi perintahnya.")
    if re.search(r"groups=.*\bdocker\b", res["docker_sock"]):
        add("docker-group", f"Akun {ssh['username']} anggota grup docker (setara root)", "low", cwe="CWE-250",
            remediation="Batasi anggota grup docker; anggota grup ini dapat memperoleh akses root di host.")
    log(f"Audit SSH: {len(out)} temuan konfigurasi/patch server")
    return out

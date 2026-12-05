"""Basis pengetahuan untuk memperkaya temuan: kategori OWASP, dampak, referensi, estimasi CVSS.

Dipakai setelah scan agar setiap temuan di laporan punya konteks lengkap walaupun AI tidak aktif.
"""
from __future__ import annotations

import re

from .models import Finding

OWASP = {
    "A01": "A01:2021 Broken Access Control",
    "A02": "A02:2021 Cryptographic Failures",
    "A03": "A03:2021 Injection",
    "A04": "A04:2021 Insecure Design",
    "A05": "A05:2021 Security Misconfiguration",
    "A06": "A06:2021 Vulnerable and Outdated Components",
    "A07": "A07:2021 Identification and Authentication Failures",
    "A08": "A08:2021 Software and Data Integrity Failures",
    "A09": "A09:2021 Security Logging and Monitoring Failures",
    "A10": "A10:2021 Server-Side Request Forgery",
}

OWASP_REF = {
    "A01": "https://owasp.org/Top10/A01_2021-Broken_Access_Control/",
    "A02": "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    "A03": "https://owasp.org/Top10/A03_2021-Injection/",
    "A04": "https://owasp.org/Top10/A04_2021-Insecure_Design/",
    "A05": "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/",
    "A06": "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",
    "A07": "https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/",
    "A08": "https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/",
    "A09": "https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/",
    "A10": "https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/",
}

# CWE -> (kategori OWASP, dampak, [referensi tambahan])
CWE = {
    "CWE-89": ("A03", "Penyerang dapat membaca, mengubah, atau menghapus data di database, melewati login, "
                      "dan pada kasus tertentu menjalankan perintah di server database.",
               ["https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"]),
    "CWE-79": ("A03", "Penyerang dapat menjalankan JavaScript di browser korban: mencuri sesi/token, melakukan aksi atas nama "
                      "korban, atau menampilkan halaman palsu (phishing).",
               ["https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"]),
    "CWE-78": ("A03", "Penyerang dapat menjalankan perintah sistem operasi di server dengan hak akses aplikasi, "
                      "berujung pada pengambilalihan server.",
               ["https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html"]),
    "CWE-95": ("A03", "Eksekusi kode arbitrer di server melalui data yang dievaluasi sebagai kode.",
               ["https://cwe.mitre.org/data/definitions/95.html"]),
    "CWE-1336": ("A03", "Template injection di sisi server dapat berujung pada eksekusi kode jarak jauh (RCE).",
                 ["https://portswigger.net/web-security/server-side-template-injection"]),
    "CWE-22": ("A01", "Penyerang dapat membaca berkas di luar direktori yang diizinkan (mis. /etc/passwd, berkas konfigurasi "
                      "berisi kredensial).",
               ["https://owasp.org/www-community/attacks/Path_Traversal"]),
    "CWE-601": ("A01", "Pengguna dapat diarahkan ke situs berbahaya melalui tautan domain tepercaya, "
                       "dipakai untuk phishing atau mencuri token OAuth.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"]),
    "CWE-113": ("A03", "Penyerang dapat menyisipkan header HTTP (mis. Set-Cookie) atau memecah respons (response splitting).",
                ["https://owasp.org/www-community/attacks/HTTP_Response_Splitting"]),
    "CWE-284": ("A01", "Layanan yang seharusnya internal dapat dijangkau dari internet sehingga memperluas permukaan serangan "
                       "(brute force, eksploit layanan, kebocoran data).",
                ["https://csrc.nist.gov/publications/detail/sp/800-41/rev-1/final"]),
    "CWE-285": ("A01", "Data atau fungsi yang seharusnya hanya untuk pengguna terautentikasi dapat diakses tanpa login.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html"]),
    "CWE-352": ("A01", "Penyerang dapat memaksa browser pengguna yang sedang login mengirim aksi (ubah data, transfer, "
                       "ganti password) tanpa sepengetahuannya.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"]),
    "CWE-942": ("A05", "Situs lain dapat membaca respons API atas nama pengguna yang login sehingga data pribadi bocor.",
                ["https://portswigger.net/web-security/cors"]),
    "CWE-693": ("A05", "Tanpa header keamanan, browser tidak menerapkan proteksi tambahan terhadap XSS, clickjacking, "
                       "MIME sniffing, dan downgrade HTTPS.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"]),
    "CWE-1021": ("A05", "Halaman dapat dibingkai situs lain sehingga pengguna tertipu mengeklik tombol tersembunyi (clickjacking).",
                 ["https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"]),
    "CWE-614": ("A05", "Cookie sesi dapat dicuri lewat koneksi HTTP biasa atau skrip (XSS), atau dikirim pada permintaan lintas situs.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"]),
    "CWE-319": ("A02", "Data (termasuk kredensial dan cookie) dikirim tanpa enkripsi dan dapat disadap atau diubah di jaringan.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"]),
    "CWE-326": ("A02", "Enkripsi lemah memungkinkan penyadapan atau downgrade koneksi oleh penyerang di jaringan.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
                 "https://ssl-config.mozilla.org/"]),
    "CWE-295": ("A02", "Sertifikat tidak valid membuat pengguna rentan terhadap serangan man-in-the-middle dan memunculkan peringatan browser.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"]),
    "CWE-298": ("A02", "Sertifikat kedaluwarsa memutus akses pengguna (peringatan browser) dan melatih pengguna mengabaikan peringatan keamanan.",
                ["https://letsencrypt.org/docs/"]),
    "CWE-327": ("A02", "Algoritma kriptografi usang dapat dipecahkan atau dimanfaatkan untuk downgrade.",
                ["https://www.ssh.com/academy/ssh/sshd_config"]),
    "CWE-328": ("A02", "Hash lemah (MD5/SHA1) mudah dipecahkan sehingga password atau integritas data tidak terlindungi.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"]),
    "CWE-338": ("A02", "Nilai acak yang dapat ditebak membuat token/OTP dapat diprediksi penyerang.",
                ["https://cwe.mitre.org/data/definitions/338.html"]),
    "CWE-798": ("A07", "Siapa pun yang dapat membaca kode/repositori memperoleh kredensial dan dapat mengakses sistem terkait "
                       "(database, cloud, API pihak ketiga).",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"]),
    "CWE-307": ("A07", "Tanpa pembatasan percobaan, penyerang dapat menebak password secara otomatis (brute force / credential stuffing).",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"]),
    "CWE-287": ("A07", "Kelemahan autentikasi memungkinkan penyerang masuk sebagai pengguna lain.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html"]),
    "CWE-613": ("A07", "Token tanpa masa berlaku tetap dapat dipakai selamanya bila bocor.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"]),
    "CWE-347": ("A02", "Tanda tangan token tidak diverifikasi dengan benar sehingga token dapat dipalsukan.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"]),
    "CWE-200": ("A01", "Informasi teknis (versi, struktur internal) membantu penyerang memilih eksploit yang tepat.",
                ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server"]),
    "CWE-209": ("A05", "Pesan error rinci (stack trace, query) membocorkan struktur internal aplikasi.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html"]),
    "CWE-538": ("A05", "Berkas sensitif (konfigurasi, backup, kode sumber, kredensial) dapat diunduh siapa pun.",
                ["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"]),
    "CWE-548": ("A05", "Daftar isi direktori terbuka memperlihatkan berkas yang tidak dimaksudkan untuk publik.",
                ["https://cwe.mitre.org/data/definitions/548.html"]),
    "CWE-540": ("A05", "Source map memperlihatkan kode sumber frontend asli termasuk komentar dan endpoint internal.",
                ["https://cwe.mitre.org/data/definitions/540.html"]),
    "CWE-489": ("A05", "Mode debug membocorkan informasi internal dan kadang membuka konsol eksekusi kode.",
                ["https://cwe.mitre.org/data/definitions/489.html"]),
    "CWE-16": ("A05", "Konfigurasi yang tidak aman memperbesar peluang eksploitasi.",
               ["https://cheatsheetseries.owasp.org/cheatsheets/Infrastructure_as_Code_Security_Cheat_Sheet.html"]),
    "CWE-1104": ("A06", "Komponen usang membawa kerentanan publik (CVE) yang eksploitnya sering tersedia bebas.",
                 ["https://owasp.org/www-project-dependency-check/", "https://nvd.nist.gov/vuln/search"]),
    "CWE-1395": ("A06", "Dependensi dengan CVE yang diketahui dapat dieksploitasi bila kode rentan terjangkau.",
                 ["https://nvd.nist.gov/vuln/search"]),
    "CWE-250": ("A05", "Proses atau akun dengan hak berlebih memperparah dampak bila terjadi kompromi.",
                ["https://cwe.mitre.org/data/definitions/250.html"]),
    "CWE-521": ("A07", "Login dengan password memungkinkan brute force; kunci SSH jauh lebih kuat.",
                ["https://www.cisecurity.org/benchmark/ubuntu_linux"]),
    "CWE-778": ("A09", "Tanpa pencatatan dan pemantauan, serangan tidak terdeteksi dan tidak dapat diinvestigasi.",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html"]),
    "CWE-1188": ("A05", "Pengaturan bawaan yang tidak aman dibiarkan aktif di lingkungan produksi.",
                 ["https://cwe.mitre.org/data/definitions/1188.html"]),
    "CWE-918": ("A10", "Server dapat dipaksa mengakses sumber internal (metadata cloud, layanan internal).",
                ["https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"]),
}

# Estimasi CVSS v3.1 bila alat tidak memberi skor (dipakai sebagai acuan prioritas, bukan skor resmi)
CVSS_DEFAULT = {"critical": "9.1", "high": "7.5", "medium": "5.3", "low": "3.1", "info": "0.0"}


def cvss_severity(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "info"


def _cwe_ref(cwe: str) -> str:
    m = re.match(r"CWE-(\d+)", cwe or "")
    return f"https://cwe.mitre.org/data/definitions/{m.group(1)}.html" if m else ""


def enrich(f: Finding) -> Finding:
    """Lengkapi kategori OWASP, dampak, referensi, dan estimasi CVSS bila belum diisi oleh alat."""
    cwe = (f.cwe or "").split(",")[0].split(":")[0].strip().upper()
    if cwe and not cwe.startswith("CWE-") and cwe.isdigit():
        cwe = f"CWE-{cwe}"
    entry = CWE.get(cwe)
    refs = [r for r in (f.references or "").splitlines() if r.strip()]
    if entry:
        cat, impact, extra = entry
        if not f.owasp:
            f.owasp = OWASP[cat]
        if not f.impact:
            f.impact = impact
        refs += extra + [OWASP_REF[cat]]
    for cve in re.findall(r"CVE-\d{4}-\d{4,}", f"{f.rule_id} {f.title}")[:3]:
        refs.append(f"https://nvd.nist.gov/vuln/detail/{cve}")
    if cwe:
        refs.append(_cwe_ref(cwe))
    seen, uniq = set(), []
    for r in refs:
        if r and r not in seen:
            seen.add(r)
            uniq.append(r)
    f.references = "\n".join(uniq[:8])
    if not f.cvss:
        f.cvss = CVSS_DEFAULT.get(f.severity, "")
    if not f.description and f.impact:
        f.description = f.title
    return f

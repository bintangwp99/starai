# ★ StarAI – Platform Keamanan Aplikasi

MVP platform uji keamanan: SAST, DAST, VA server, pentest terpandu, triase temuan oleh AI (Anthropic, OpenRouter, Gemini, Qwen, Grok, atau Ollama), dashboard skor risiko, dan laporan PDF.

> Hanya untuk aset milik sendiri atau yang izin tertulisnya sudah Anda pegang. Setiap scan wajib mencantumkan konfirmasi izin dan nama penanggung jawab, lalu keduanya dicatat di laporan.

## Menjalankan

```powershell
cd ~\starai
.\run.bat            # membuat .venv, memasang dependensi, membuka http://127.0.0.1:8000
```

Triase AI lokal: set variabel lingkungan sesuai tabel *Pilih provider AI* di bawah, misalnya:

```powershell
$env:STARAI_AI_PROVIDER = "openrouter"
$env:STARAI_AI_MODEL = "vendor/nama-model"
$env:OPENROUTER_API_KEY = "sk-or-..."
```

Tanpa AI, aplikasi tetap jalan dengan triase heuristik (hapus duplikat, abaikan kode tes/contoh).

## Modul (menu terpisah)

Setiap modul punya menu sendiri dengan form, kredensial, log langsung, dan riwayatnya. Dashboard dan laporan menggabungkan **hasil terbaru setiap modul** per proyek.

| Menu | Yang diuji | Mesin |
|---|---|---|
| **SAST** | Pola kode berbahaya, secret bocor, dependensi ber-CVE, miskonfigurasi IaC/Dockerfile. Repo publik, repo privat (token Git, cabang opsional), atau folder di server. | Semgrep, Gitleaks, Trivy fs, OSV-Scanner, Bandit, aturan bawaan |
| **DAST** | Crawler (link, form, sitemap/robots, endpoint API di bundle JavaScript untuk SPA), lalu di setiap halaman: header keamanan, CSP/HSTS, cookie, CORS (uji pantulan Origin), ±40 berkas sensitif (.env, .git, backup SQL, actuator, phpinfo), listing direktori, kebocoran stack trace, mixed content, source map, metode HTTP, CSRF, redirect HTTP→HTTPS, security.txt | Crawler StarAI, Nuclei (tanpa template CVE), Nikto, Wapiti (pasif) |
| **VA** (aplikasi + server) | **Server**: port dan versi layanan, CVE dari versi (NSE vulners), protokol/cipher TLS, sertifikat, algoritma SSH, FTP anonim, SMB signing, Redis/MongoDB/Memcached tanpa auth. **Audit SSH opsional** (baca-saja): OS EOL, update keamanan tertunda, reboot tertunda, sshd (root login, password auth), layanan DB di 0.0.0.0, firewall, fail2ban, auto-update, akun UID 0. **Aplikasi**: sertifikat & TLS 1.0/1.1, versi web server/PHP, library JS usang (jQuery, Bootstrap, AngularJS, lodash, moment, dll.) | Nmap + NSE, testssl.sh, ssh-audit, Nuclei `cve,eol,kev`, paramiko, pemeriksaan bawaan |
| **Pentest** | Setiap parameter URL/form dan endpoint API: SQLi (error, boolean, time-based), XSS reflected, SSTI, path traversal/LFI, command injection, open redirect, CRLF; **IDOR/BOLA (diutamakan)**; kontrol akses, API tanpa autentikasi/bocor PII, GraphQL introspection, JWT, brute-force login | Mesin pentest StarAI (+ IDOR), sqlmap, Dalfox, commix, ffuf, Arjun, OWASP ZAP, Wapiti, Nuclei `-dast` |

Level pentest: **aman** (parameter URL saja) atau **standar** (+form POST, time-based SQLi, command injection, uji brute force 8x dengan username acak, Nuclei fuzzing). Semua payload non-destruktif.

### Kredensial (scan terautentikasi)

DAST dan Pentest memakai **satu form kredensial otomatis** (tanpa memilih jenis): isi username + password, dan StarAI mencoba sendiri HTTP Basic, login API JSON (token dari respons dipakai sebagai Bearer), dan form HTML (token CSRF diisi otomatis). URL login boleh dikosongkan; StarAI menebak dari pola umum (`/login`, `/api/auth/login`, `/signin`, dll.). Kolom *cookie/token sesi* opsional: string `nama=nilai` dipakai sebagai Cookie, JWT/token dipakai sebagai Bearer. Endpoint API yang ditemukan di bundle JavaScript ikut dijelajahi (penting untuk SPA), dan DAST kini juga memakai ffuf. VA mendukung SSH (password atau private key). SAST mendukung token Git untuk repo privat.

**Kedalaman scan bergantung pada keberhasilan login.** Bila login gagal, crawler hanya menjangkau halaman publik sehingga scan terasa sangat singkat — log akan memberi peringatan. Scan terasa dangkal hampir selalu berarti login tidak berhasil, bukan scanner-nya lemah.

**Aplikasi target ber-MFA/OTP:** login otomatis (dan form/JSON) **tidak bisa melewati faktor kedua**. Untuk target seperti ini, login manual di browser, salin **cookie sesi** atau **Bearer token** dari DevTools, lalu tempel ke kolom "Cookie / token sesi" di StarAI — sesi yang sudah jadi melewati MFA. Alternatif: pakai akun uji tanpa MFA. (Catatan: MFA ini di aplikasi yang *discan*, berbeda dari 2FA di StarAI sendiri.)

Kredensial **hanya ada di memori selama scan**. Database hanya menyimpan deskripsinya (mis. "Login form sebagai 'tester'"), dan nilai rahasia disensor dari bukti dan log. Gunakan akun uji, bukan akun admin produksi.

### Alat pemindai

Semua alat yang terpasang di image dijalankan otomatis oleh modulnya (status tiap alat ada di menu **Sistem & AI**). Wapiti dilewati pada kedalaman *Cepat* karena lama.

| Alat | Modul | Catatan |
|---|---|---|
| Semgrep, Gitleaks, Trivy | SAST | aturan kode, secret, CVE dependensi + IaC |
| OSV-Scanner | SAST | CVE dependensi dari OSV.dev, lengkap dengan versi perbaikan |
| Bandit | SAST | khusus kode Python (otomatis dilewati bila tidak ada berkas .py) |
| Nuclei | DAST / VA / Pentest | template misconfig, CVE/EOL/KEV, fuzzing |
| Nikto | DAST | pengecekan web server, tanpa uji DoS, maks 15 menit |
| Wapiti | DAST (pasif) / Pentest (aktif) | modul backup/htaccess/CSRF, atau sql/xss/exec/file/redirect/crlf. Modul yang menghubungi server pihak ketiga (ssrf, xxe, log4shell) tidak dipakai |
| Nmap + NSE | VA | port, versi, vulners, TLS, SSH |
| testssl.sh | VA | audit TLS lengkap (Heartbleed, ROBOT, POODLE, cipher lemah) |
| ssh-audit | VA | algoritma SSH lemah dan CVE OpenSSH |
| sqlmap | Pentest | konfirmasi SQLi, `--risk 1`, tanpa dump data |
| Dalfox | Pentest | XSS reflected/DOM terverifikasi |
| commix | Pentest | konfirmasi command injection OS (`--batch`, non-destruktif) |
| ffuf | Pentest | temukan endpoint/berkas tersembunyi (admin, backup, API) -> memperluas uji IDOR |
| Arjun | Pentest | temukan parameter HTTP tersembunyi (`user_id`, `account`) -> memperluas uji IDOR |
| OWASP ZAP | Pentest | active scan menyeluruh, alternatif open-source Burp Suite (level standar) |
| katana | DAST, Pentest | crawler yang mem-parse JavaScript: endpoint SPA (fetch/axios) dan URL tersembunyi |

Nama berkas laporan mengikuti modul: `StarAI_DAST_namaproyek.pdf`, `StarAI_Pentest_namaproyek.pdf`, dan untuk laporan gabungan `StarAI_SAST-DAST-VA-Pentest_namaproyek.pdf`.

## IDOR / BOLA (prioritas) dan akun kedua

IDOR (*Insecure Direct Object Reference* / *Broken Object Level Authorization*, OWASP API1:2023) adalah saat satu pengguna bisa membaca objek milik pengguna lain hanya dengan mengganti id. StarAI mendeteksinya dengan tiga teknik non-destruktif (hanya GET):

1. **Antar-akun (BOLA)** - sinyal terkuat: isi **akun kedua** pada form Pentest. StarAI meminta objek milik akun utama memakai sesi akun kedua; bila terbaca -> IDOR (severity High).
2. **Tanpa login**: objek yang sama diminta tanpa sesi. Bila terbuka -> bocor tanpa otorisasi.
3. **Enumerasi id** (level standar): id diganti ke tetangga (id-1, id+1). Bila objek valid lain muncul -> referensi dapat ditebak (severity Medium, perlu verifikasi manual).

Objek dikumpulkan dari id di URL/path (`/api/orders/1024`, `?id=55`, `?user_id=...`), termasuk endpoint/parameter hasil **ffuf** dan **Arjun**. Untuk hasil terbaik, isi kredensial akun utama **dan** akun kedua yang berbeda.

> **Burp Suite** tidak bisa dijalankan otomatis tanpa GUI/lisensi, jadi tidak disertakan. Penggantinya adalah **OWASP ZAP** (active scan headless) untuk cakupan serupa, plus mesin IDOR di atas untuk kelas kerentanan yang biasanya dikejar manual dengan Burp (Autorize/Repeater).

## Aplikasi dengan backend Supabase (SPA)

Banyak SPA (React/Vue + Supabase) menyimpan semua data di `<ref>.supabase.co`, bukan di domain aplikasi, sehingga crawler biasa hanya melihat tampilan kosong. StarAI otomatis:

1. Menemukan URL project dan anon/publishable key dari kode JavaScript aplikasi (termasuk *chunk* yang dimuat dinamis), atau dari klaim `iss` token yang Anda tempel.
2. Login lewat Supabase Auth (email + password) bila token belum diberikan.
3. Menguji setiap tabel/view (dari skema OpenAPI dan `.from('...')` di JS) dengan tiga sesi: **tanpa login (anon key)**, **akun utama**, dan **akun kedua**:
   - tabel terbaca tanpa login (RLS mati / policy anon terlalu longgar),
   - IDOR antar-akun: baris milik akun utama terbaca akun kedua. Kolom pemilik dikenali dari nama (`user_id`, `staf_id`, `kasir_id`, `created_by`, ...), ditebak agen AI dari nama kolom (isi data tidak dikirim), dan dicocokkan dengan UUID login **atau** id profil (mis. `staf.id` yang `auth_id`-nya = akun itu),
   - satu akun melihat campuran baris miliknya dan milik pengguna lain (indikasi IDOR bila akun itu bukan admin),
   - SQL injection di fungsi RPC (SQL dinamis): error-based, boolean, dan time-based (level Standar). Fungsi dipanggil lewat GET, yang di PostgREST berjalan dalam transaksi read-only,
   - kolom rahasia ikut terkirim ke klien (`password_hash`, `token`, dll.),
   - pendaftaran publik terbuka + autoconfirm, bucket storage yang bisa dilist tanpa login, GraphQL introspection, fungsi RPC terekspos,
   - kebocoran `service_role` / `sb_secret_` key di bundle frontend.

Level **Aman** hanya membaca. Level **Standar** menambah uji tulis *no-op*: `PATCH` satu baris dengan nilai kolom yang **sama** (data tidak berubah; trigger seperti `updated_at` tetap bisa berjalan) untuk membuktikan akun lain/anon bisa mengubah data. Tidak ada INSERT/DELETE.

Catatan SQLi pada SPA + Supabase: domain aplikasi hanya menyajikan file statis dan PostgREST memakai query berparameter, jadi SQLi klasik praktis tidak ada. Satu-satunya tempat realistis adalah fungsi RPC ber-SQL dinamis. Nol temuan SQLi pada aplikasi seperti ini bisa berarti memang aman; ringkasan cakupan di akhir log Pentest menunjukkan apa saja yang sudah diuji.

> Untuk IDOR, pakai akun **non-admin** (mis. dua akun kasir berbeda). Admin memang boleh membaca semua data, jadi hasilnya tidak bermakna. StarAI memberi peringatan bila token akun kedua ternyata milik pengguna yang sama.

## Agen AI (usaha lanjutan otomatis)

Bila login gagal atau cakupan hasil crawl sedikit, **agen AI** mengambil alih secara bertahap: membaca kode JavaScript aplikasi, mencari endpoint login sebenarnya beserta format body dan header wajibnya, mencoba login, lalu menambahkan endpoint API yang ditemukan ke cakupan uji. Batasan ditegakkan di kode, bukan diserahkan ke AI:

- hanya host target dan backend yang dirujuk aplikasi (mis. project Supabase-nya); host lain ditolak,
- hanya GET, kecuali percobaan login yang dibatasi 4 kali per scan agar akun tidak terkunci,
- username, password, dan token **tidak pernah dikirim ke AI**: AI memakai placeholder yang diisi lokal, dan nilai rahasia disensor dari observasi,
- maksimal 8 langkah dan 40 request.

Agen butuh AI aktif (menu **Sistem & AI**). Bila AI mati, log menyebutkan alasannya dan scan tetap berjalan dengan cara otomatis biasa.

## Proyek, pengguna, dan 2FA

- **Proyek**: menu *Proyek* untuk mendaftarkan aplikasi (nama, deskripsi, PIC, URL aplikasi, host server, repo + cabang). Form setiap modul memilih proyek dari daftar dan targetnya terisi otomatis. Proyek dari scan lama didaftarkan otomatis. Menghapus proyek (khusus admin) ikut menghapus riwayat scan-nya.
- **Akun saya**: ganti password (butuh password lama + kode Google Authenticator). Sesi di perangkat lain otomatis diakhiri.
- **Pengguna** (khusus admin): tambah pengguna (penguji atau admin), reset password, reset 2FA, ubah peran, hapus. Minimal selalu ada satu admin.
- **Google Authenticator (TOTP) wajib** untuk semua akun. Login pertama menampilkan QR untuk dipindai. Setelah itu setiap login meminta kode 6 digit. Kode yang sama tidak bisa dipakai dua kali, dan 5 kode salah mengulang login dari awal. Bisa memakai Google Authenticator, Microsoft Authenticator, atau Authy.
- HP hilang: admin menekan *reset 2FA*, atau dari server: `sudo docker compose exec app python -m starai.admin reset-2fa <username>`.
- Database lama: pengguna pertama otomatis menjadi admin. Admin tambahan: `python -m starai.admin jadikan-admin <username>`.

## Alur

1. Buka menu modul, isi target (dan kredensial bila perlu), centang izin, lalu jalankan. Log tampil langsung.
2. Temuan mentah ditriase AI (true/false positive, severity, dampak, perbaikan). Jika AI gagal, alasannya tampil di dashboard dan heuristik dipakai sebagai cadangan.
3. Setiap temuan dilengkapi kategori OWASP Top 10 2021, CWE, estimasi CVSS v3.1, dampak, bukti, langkah reproduksi (perintah curl), rekomendasi, dan referensi (OWASP Cheat Sheet, CWE, NVD).
4. Temuan bisa ditandai false positive atau valid secara manual; skor dihitung ulang otomatis.
5. **Laporan PDF**: sampul, daftar isi, ringkasan eksekutif + grafik severity, ruang lingkup & batasan, metodologi per modul, definisi severity, tabel ringkasan, rincian per temuan (ID SAS-/DAS-/VA-/PEN-), roadmap remediasi, dan lampiran false positive. Tersedia per sesi (Riwayat) atau gabungan per proyek (Laporan).

## Struktur

```
starai/
  main.py          API FastAPI + file statis
  runner.py        orkestrasi scan (thread latar), skor risiko, agregasi per proyek
  triage.py        triase dan ringkasan via LLM (+ cadangan heuristik)
  llm.py           provider AI, rantai model cadangan, diagnosis (Tes koneksi AI)
  kb.py            basis pengetahuan: OWASP, dampak, referensi, estimasi CVSS per CWE
  report.py        PDF (fpdf2)
  db.py            SQLite lokal / MySQL-MariaDB produksi
  scanners/        web.py (login + crawler), sast.py, dast.py, va.py, hostaudit.py, pentest.py
  static/          index.html, app.js, style.css
```

## API

- `POST /api/scans`: mulai scan (`project, modules[], target_url, repo_path, server_host, mode, depth, pentest_level, branch, web_auth{}, ssh{}, git_token, consent, consent_by`)
- `GET /api/scans?module=`, `GET /api/scans/{id}`, `DELETE /api/scans/{id}`, `GET /api/scans/{id}/findings`, `GET /api/scans/{id}/report.pdf`
- `PATCH /api/findings/{id}`: `{status: verified|false_positive, note}`
- `GET /api/projects`, `GET /api/overview?project=`, `GET /api/report.pdf?project=`
- `GET /api/tools`, `POST /api/ai/test`

## Batasan

- Peran hanya dua: admin dan penguji (belum ada pembatasan per proyek).
- Logika bisnis kompleks (IDOR antar-akun, alur pembayaran) tetap butuh pentest manual.
- Scan berjalan di thread di dalam container app. Untuk beban besar, gunakan antrean (Celery/RQ) dan worker terpisah.

### SAST gagal clone repo privat?

Log SAST sekarang menyebut penyebabnya (dicek lewat API GitHub). Yang paling sering:
- **Fine-grained token**: Resource owner harus pemilik repo, Repository access "Only select repositories" berisi repo tersebut, dan izin **Contents: Read-only**.
- **Classic token**: centang scope `repo`.
- Repo milik organisasi: token harus disetujui organisasi (SSO / approval fine-grained token).
- Cabang yang diisi tidak ada. Kosongkan field cabang untuk memakai cabang default.

### AI tidak jalan?

Buka menu **Sistem & AI** lalu klik **Tes koneksi AI**. Penyebab yang paling sering:
- `.env` diubah tetapi container tidak dibuat ulang. Jalankan `sudo docker compose up -d`, karena `restart` tidak membaca ulang `.env`.
- Model gratis OpenRouter ditolak dengan pesan "data policy". Izinkan endpoint gratis di https://openrouter.ai/settings/privacy.
- Log berisi `Request URL is missing an 'http://' or 'https://' protocol`: baris `STARAI_AI_BASE_URL` di `.env` berisi nilai yang bukan URL. Kosongkan baris itu (OpenRouter tidak memerlukannya). Versi baru mengabaikan nilai yang tidak valid dan menampilkan peringatan di menu Sistem & AI.
- Kuota harian akun gratis habis (±50 request/hari tanpa kredit). StarAI otomatis pindah model; tambah kredit atau isi provider cadangan (mis. `auto-free,gemini:...`).

## Deploy ke VPS (Docker + nginx + HTTPS)

**Sebelumnya:** buat A record DNS subdomain (misalnya `starai.domainanda.com`) yang mengarah ke IP VPS. Jika memakai Cloudflare, set ke *DNS only* (awan abu-abu) selama pemasangan pertama.

Login ke VPS (Termius), lalu jalankan:

```bash
curl -fsSL https://raw.githubusercontent.com/bintangwp99/starai/main/pasang-vps.sh -o pasang-starai.sh
sudo bash pasang-starai.sh
```

Skrip akan menanyakan subdomain, email Let's Encrypt, dan akun admin StarAI. Setelah itu:

| Bagian | Jalan di | Detail |
|---|---|---|
| `app` (StarAI) | container | image dari `Dockerfile` (Python, nmap, semgrep), port `127.0.0.1:8800` |
| `db` (MariaDB 11) | container | volume `db-data`, tidak dibuka ke luar |
| `phpmyadmin` | container | `https://subdomain/pma-xxxxx/` (alamat acak) dengan 2 lapis login: password nginx lalu login MySQL |
| `ollama` | container (opsional) | aktif jika `COMPOSE_PROFILES=ollama` |
| nginx + Let's Encrypt | host | HTTPS, header keamanan, rate limit login |

Semua password tersimpan di VPS: `sudo cat /root/starai-kredensial.txt`. Firewall hanya ditambah port 80 dan 443, dan wa-bot tidak disentuh.

## Pilih provider AI (.env)

Edit `/opt/starai/.env` di VPS (format lengkap di [.env.example](.env.example)), lalu terapkan dengan `cd /opt/starai && sudo docker compose up -d`.

| `STARAI_AI_PROVIDER` | Key yang diisi | `STARAI_AI_MODEL` |
|---|---|---|
| `openrouter` | `OPENROUTER_API_KEY` | wajib, format `vendor/nama-model` (lihat openrouter.ai/models) |
| `anthropic` | `ANTHROPIC_API_KEY` | opsional, default `claude-opus-5-5` |
| `gemini` | `GEMINI_API_KEY` | wajib |
| `qwen` | `DASHSCOPE_API_KEY` | wajib (region China: isi `STARAI_AI_BASE_URL`) |
| `grok` | `XAI_API_KEY` | wajib |
| `ollama` | `OLLAMA_BASE_URL` (tanpa key) | wajib, nama model hasil `ollama pull` |
| `none` | - | triase heuristik saja |

### Akun gratisan: rantai model cadangan

`STARAI_AI_MODEL` bisa berisi **banyak model dipisah koma**. Jika model pertama kena limit (429), kuota harian habis, error, model hilang, atau jawabannya bukan JSON valid, StarAI otomatis mencoba model berikutnya. Model yang kena limit diistirahatkan sementara (sesuai `Retry-After`, 1 jam untuk limit harian), sehingga permintaan berikutnya langsung memakai model yang masih tersedia.

Cara paling mudah dengan OpenRouter gratis:

```
STARAI_AI_PROVIDER=openrouter
STARAI_AI_MODEL=auto-free
OPENROUTER_API_KEY=sk-or-...
```

`auto-free` mengambil daftar model gratis OpenRouter secara langsung (cache 6 jam), lalu mengurutkannya. Model besar yang kuat untuk analisis kode dan keamanan ditaruh di depan (Nemotron Ultra, Nemotron Super, Gemma 4 31B, ERNIE 5.5), dan `openrouter/free` dipakai sebagai cadangan terakhir. Model musik, model *stealth* (umumnya mencatat prompt), dan model yang terlalu kecil disaring keluar.

Tambahkan provider lain sebagai cadangan jika semua model OpenRouter gratis sedang limit, misalnya free tier Gemini:

```
STARAI_AI_MODEL=auto-free,gemini:NAMA_MODEL_GEMINI
GEMINI_API_KEY=...
```

Catatan akun gratis:
- Model gratis punya batas per menit dan per hari. Jika semua model dalam rantai habis, scan tetap selesai dengan triase heuristik, dan log scan mencatat model mana yang gagal beserta alasannya.
- Penyedia model gratis bisa menyimpan prompt. Secret sudah disamarkan sebelum dikirim, tetapi lokasi file dan potongan kode tetap ikut terkirim. Untuk aset yang sensitif, pakai model berbayar atau Ollama lokal.
- Laporan mencantumkan model yang benar-benar dipakai.

Provider yang aktif terlihat di sidebar (arahkan kursor untuk melihat modelnya). Jika provider gagal atau jawabannya bukan JSON valid, scan tetap selesai memakai triase heuristik dan alasannya tercatat di log scan.

Ollama di container: isi `COMPOSE_PROFILES=ollama` dan `OLLAMA_BASE_URL=http://ollama:11434/v1`, jalankan `docker compose up -d`, lalu `docker compose exec ollama ollama pull NAMA_MODEL`. Model lokal butuh RAM besar, jadi perhatikan kapasitas VPS yang juga menjalankan bot WA.

## CI/CD (GitHub Actions)

File [.github/workflows/ci-cd.yml](.github/workflows/ci-cd.yml):

1. **Tes**: setiap push dan pull request menjalankan pytest di SQLite **dan** MariaDB, pemeriksaan sintaks JS, dan shellcheck.
2. **Uji container**: image di-build dan dijalankan bersama MariaDB dan phpMyAdmin, lalu dicek health-nya.
3. **CD**: jika semua lolos di `main`, Actions masuk ke VPS lewat SSH sebagai `starai-deploy`, lalu menjalankan `git pull`, `docker compose build` dan `up -d`, dan health check. Jika gagal, otomatis kembali ke versi sebelumnya.

Pengaturan sekali saja: di akhir `pasang-starai.sh` ditampilkan nilai untuk GitHub. Masukkan di **Settings → Secrets and variables → Actions**:

- Secrets: `VPS_HOST`, `VPS_PORT`, `VPS_KNOWN_HOSTS`, `VPS_SSH_KEY`
- Variable: `STARAI_URL` (misalnya `https://starai.domainanda.com`)

SSH key deploy dibatasi di VPS dengan *forced command*: kunci ini hanya bisa menjalankan skrip deploy, tanpa shell dan tanpa port forwarding. Jika private key-nya hilang, jalankan `sudo bash pasang-starai.sh --kunci-baru`.

Selama secret belum diisi, job deploy dilewati dengan peringatan dan tes tetap berjalan.

## Akun

- Lokal (`run.bat`): saat pertama dibuka, halaman login menawarkan pembuatan akun admin. Fitur ini hanya bisa dipakai dari 127.0.0.1.
- Server: `cd /opt/starai && sudo docker compose exec app python -m starai.admin buat-user NAMA` (untuk user baru atau ganti password).

Catatan: banyak penyedia VPS melarang pemindaian ke host pihak ketiga. Pindai hanya aset Anda sendiri.

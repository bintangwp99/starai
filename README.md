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

## Modul

| Modul | Tool eksternal (dipakai jika ada di PATH) | Cadangan bawaan |
|---|---|---|
| SAST | Semgrep, Gitleaks, Trivy fs | Aturan regex: SQLi, command injection, eval, hash lemah, TLS off, CORS, 8 pola secret |
| DAST | Nuclei | Header keamanan, HTTPS, flag cookie, CORS, banner versi, berkas sensitif (.git, .env, actuator, dll.) |
| VA server | Nmap `-sV` | TCP connect scan pada 35 port umum, banner grab, cek versi OpenSSH/Apache/nginx |
| Pentest | – | Probe non-destruktif pada parameter URL: SQLi error-based, reflected XSS (canary), open redirect |

Status tool tampil di sidebar. Untuk hasil yang lebih lengkap, pasang tool eksternal, misalnya `pip install semgrep`, lalu unduh binary gitleaks/trivy/nuclei/nmap dan tambahkan ke PATH.

## Alur

1. **Scan baru**: isi target (URL, folder repo, host), pilih modul dan mode, centang izin, lalu jalankan. Log tampil langsung.
2. Semua temuan mentah dikirim ke provider AI yang dipilih untuk triase: true/false positive, kalibrasi severity, saran perbaikan. Secret disamarkan sebelum disimpan atau dikirim.
3. **Skor risiko** 0–100 dihitung dari temuan terverifikasi (bobot Critical 20, High 8, Medium 3, Low 1, dengan saturasi), lalu dibandingkan dengan pindai sebelumnya.
4. **Dashboard**: skor, temuan per modul, jumlah per severity, 3 prioritas minggu ini, tabel temuan yang bisa difilter.
5. **Laporan**: pratinjau dan unduh PDF berisi ringkasan eksekutif, ruang lingkup dan metodologi, rincian temuan, serta roadmap remediasi.

## Struktur

```
starai/
  main.py          API FastAPI + file statis
  runner.py        orkestrasi scan (thread latar), skor risiko
  triage.py        triase dan ringkasan via LLM (+ cadangan heuristik)
  llm.py           pilihan provider AI (Anthropic SDK + endpoint kompatibel OpenAI)
  report.py        PDF (fpdf2)
  db.py            SQLite (data/starai.db)
  scanners/        sast.py, dast.py, va.py, pentest.py
  static/          index.html, app.js, style.css
```

## API

- `POST /api/scans`: mulai scan (`project, target_url, repo_path, server_host, modules[], mode, consent, consent_by`)
- `GET /api/scans`, `GET /api/scans/{id}`: status dan log
- `GET /api/scans/{id}/findings`
- `GET /api/scans/{id}/report.pdf`
- `GET /api/tools`: tool yang terdeteksi

## Batasan MVP

- Login sudah ada, tapi belum ada pembagian peran (semua user setara).
- DAST belum melakukan crawling mendalam atau scan terautentikasi (greybox dengan akun uji). OWASP ZAP bisa ditambahkan sebagai adapter berikutnya.
- Scan berjalan di thread di dalam container app. Untuk beban besar, gunakan antrean (Celery/RQ) dan worker terpisah.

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

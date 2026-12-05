# ★ StarAI – Platform Keamanan Aplikasi

MVP platform uji keamanan: SAST, DAST, VA server, pentest terpandu, triase temuan oleh AI (Claude), dashboard skor risiko, dan laporan PDF.

> Hanya untuk aset milik sendiri atau yang izin tertulisnya sudah Anda pegang. Setiap scan wajib mencantumkan konfirmasi izin dan nama penanggung jawab, lalu keduanya dicatat di laporan.

## Menjalankan

```powershell
cd ~\starai
.\run.bat            # membuat .venv, memasang dependensi, membuka http://127.0.0.1:8000
```

Triase AI butuh kredensial Anthropic. Pilih salah satu:

```powershell
ant auth login                      # login lewat browser (disarankan)
$env:ANTHROPIC_API_KEY = "sk-ant-..."   # atau pakai API key
```

Tanpa kredensial, aplikasi tetap jalan dengan triase heuristik (hapus duplikat, abaikan kode tes/contoh). Model default `claude-opus-5-5` bisa diganti lewat `STARAI_MODEL`. Jika model menolak permintaan, server-side fallback (`fallbacks: "default"`) mengulang permintaan dengan model lain secara otomatis.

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
2. Semua temuan mentah dikirim ke Claude untuk triase: true/false positive, kalibrasi severity, saran perbaikan. Secret disamarkan sebelum disimpan atau dikirim.
3. **Skor risiko** 0–100 dihitung dari temuan terverifikasi (bobot Critical 20, High 8, Medium 3, Low 1, dengan saturasi), lalu dibandingkan dengan pindai sebelumnya.
4. **Dashboard**: skor, temuan per modul, jumlah per severity, 3 prioritas minggu ini, tabel temuan yang bisa difilter.
5. **Laporan**: pratinjau dan unduh PDF berisi ringkasan eksekutif, ruang lingkup dan metodologi, rincian temuan, serta roadmap remediasi.

## Struktur

```
starai/
  main.py          API FastAPI + file statis
  runner.py        orkestrasi scan (thread latar), skor risiko
  triage.py        triase dan ringkasan via Claude (+ cadangan heuristik)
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
- Scan berjalan di thread dalam proses. Untuk produksi, gunakan antrean (Celery/RQ) dan worker terisolasi.

## Deploy ke VPS (nginx + HTTPS + MariaDB + phpMyAdmin)

**Sebelumnya:** buat A record DNS subdomain (misalnya `starai.domainanda.com`) yang mengarah ke IP VPS. Jika memakai Cloudflare, set ke *DNS only* (awan abu-abu) selama pemasangan pertama.

Login ke VPS (Termius), lalu jalankan:

```bash
curl -fsSL https://raw.githubusercontent.com/bintangwp99/starai/main/pasang-vps.sh -o pasang-starai.sh
sudo bash pasang-starai.sh
```

Skrip akan menanyakan subdomain, email Let's Encrypt, API key Anthropic (opsional), dan akun admin StarAI. Setelah itu:

| Komponen | Detail |
|---|---|
| nginx | `https://subdomain` dengan reverse proxy ke `127.0.0.1:8800`, HTTPS Let's Encrypt (perpanjangan otomatis), header keamanan, dan rate limit login |
| MariaDB | database `starai`, user `starai` (password acak), hanya bisa diakses dari localhost |
| phpMyAdmin | `https://subdomain/pma-xxxxx/` (alamat acak) dengan 2 lapis login: password nginx lalu login MySQL |
| Aplikasi | layanan systemd `starai`, user khusus, batas RAM 1 GB |
| Keamanan | ufw ditambah port 80/443, fail2ban untuk password nginx, wa-bot tidak disentuh |

Semua password tersimpan di VPS: `sudo cat /root/starai-kredensial.txt`.

## CI/CD (GitHub Actions)

File [.github/workflows/ci-cd.yml](.github/workflows/ci-cd.yml):

1. **CI**: setiap push dan pull request menjalankan pytest di SQLite **dan** MariaDB, pemeriksaan sintaks JS, dan shellcheck.
2. **CD**: jika tes lolos di `main`, Actions masuk ke VPS lewat SSH sebagai `starai-deploy`, lalu menjalankan `git pull`, `pip install`, restart, dan health check. Jika gagal, otomatis kembali ke versi sebelumnya.

Pengaturan sekali saja: di akhir `pasang-starai.sh` ditampilkan nilai untuk GitHub. Masukkan di **Settings → Secrets and variables → Actions**:

- Secrets: `VPS_HOST`, `VPS_PORT`, `VPS_KNOWN_HOSTS`, `VPS_SSH_KEY`
- Variable: `STARAI_URL` (misalnya `https://starai.domainanda.com`)

SSH key deploy dibatasi di VPS dengan *forced command*: kunci ini hanya bisa menjalankan skrip deploy, tanpa shell dan tanpa port forwarding. Jika private key-nya hilang, jalankan `sudo bash pasang-starai.sh --kunci-baru`.

Selama secret belum diisi, job deploy dilewati dengan peringatan dan tes tetap berjalan.

## Akun

- Lokal (`run.bat`): saat pertama dibuka, halaman login menawarkan pembuatan akun admin. Fitur ini hanya bisa dipakai dari 127.0.0.1.
- Server: `sudo -u starai bash -c 'cd /opt/starai && set -a && . ./.env && .venv/bin/python -m starai.admin buat-user NAMA'` (untuk user baru atau ganti password).

Catatan: banyak penyedia VPS melarang pemindaian ke host pihak ketiga. Pindai hanya aset Anda sendiri.

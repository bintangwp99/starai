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

- Belum ada login atau multi-user. Jalankan hanya di `127.0.0.1` atau di belakang autentikasi.
- DAST belum melakukan crawling mendalam atau scan terautentikasi (greybox dengan akun uji). OWASP ZAP bisa ditambahkan sebagai adapter berikutnya.
- Scan berjalan di thread dalam proses. Untuk produksi, gunakan antrean (Celery/RQ) dan worker terisolasi.

## Pasang di VPS (Ubuntu, sama dengan VPS STARJASTIP)

Login ke VPS (Termius), lalu jalankan:

```bash
curl -fsSL https://raw.githubusercontent.com/bintangwp99/starai/main/pasang-vps.sh -o pasang-starai.sh
sudo bash pasang-starai.sh
```

Skrip ini memasang StarAI sebagai layanan systemd `starai` di `/opt/starai` (user khusus `starai`, plus nmap dan semgrep). Layanan lain seperti `wa-bot` dan firewall tidak diubah. Aplikasi hanya mendengarkan di `127.0.0.1:8800` karena belum punya fitur login, jadi tidak terbuka ke internet. Buka lewat SSH tunnel:

- **Termius**: Port Forwarding → Local rule, port lokal `8800`, tujuan `127.0.0.1:8800`, host = VPS. Setelah tunnel aktif, buka http://localhost:8800.
- **Terminal**: `ssh -L 8800:127.0.0.1:8800 user@IP-VPS`

Untuk update setelah ada `git push`, jalankan ulang `sudo bash pasang-starai.sh`.

Di VPS, isi kolom repositori SAST dengan URL GitHub publik, misalnya `https://github.com/bintangwp99/starjastip`. Repo akan di-clone sementara lalu dihapus setelah scan.

Catatan: banyak penyedia VPS melarang pemindaian ke host pihak ketiga. Pindai hanya aset Anda sendiri.

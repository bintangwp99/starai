#!/usr/bin/env bash
# =========================================================
# Pasang StarAI di VPS Ubuntu (22.04 / 24.04): sekali jalan, aman dijalankan ulang (juga untuk update).
#
#   curl -fsSL https://raw.githubusercontent.com/bintangwp99/starai/main/pasang-vps.sh -o pasang-starai.sh
#   sudo bash pasang-starai.sh
#
# Yang dipasang: Python venv, nmap, kode di /opt/starai, user khusus "starai",
# layanan systemd "starai" yang menyala otomatis saat reboot.
# Aplikasi HANYA mendengarkan di 127.0.0.1:8800 (belum ada login), jadi tidak terbuka ke internet.
# Akses dari laptop/HP lewat SSH tunnel (Termius: Port Forwarding 8800 -> 127.0.0.1:8800).
# Tidak mengubah firewall maupun layanan lain (wa-bot tetap jalan seperti biasa).
# =========================================================
set -euo pipefail

REPO="https://github.com/bintangwp99/starai.git"
FOLDER="/opt/starai"
PENGGUNA="starai"
PORT=8800

if [ "$(id -u)" -ne 0 ]; then
  echo "❌ Jalankan dengan sudo:  sudo bash pasang-starai.sh"
  exit 1
fi

echo "==> 1/5 Paket sistem"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y git python3 python3-venv python3-pip nmap ca-certificates

echo "==> 2/5 Kode StarAI"
id -u "$PENGGUNA" >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin "$PENGGUNA"
if [ -d "$FOLDER/.git" ]; then
  git config --global --get-all safe.directory | grep -qx "$FOLDER" || git config --global --add safe.directory "$FOLDER"
  git -C "$FOLDER" pull --ff-only
else
  git clone --depth 1 "$REPO" "$FOLDER"
fi
chown -R "$PENGGUNA":"$PENGGUNA" "$FOLDER"

echo "==> 3/5 Dependensi Python"
sudo -u "$PENGGUNA" python3 -m venv "$FOLDER/.venv"
sudo -u "$PENGGUNA" "$FOLDER/.venv/bin/pip" install -q --upgrade pip
sudo -u "$PENGGUNA" "$FOLDER/.venv/bin/pip" install -q -r "$FOLDER/requirements.txt"
# Semgrep membuat SAST jauh lebih lengkap; dilewati jika gagal (mis. RAM kecil)
sudo -u "$PENGGUNA" "$FOLDER/.venv/bin/pip" install -q semgrep || echo "⚠️  Semgrep gagal dipasang, SAST memakai aturan bawaan."

echo "==> 4/5 Konfigurasi (.env)"
if [ ! -f "$FOLDER/.env" ]; then
  echo
  echo "Tempel ANTHROPIC API KEY untuk triase AI (console.anthropic.com → API Keys)."
  echo "Ketikan tidak terlihat. Tekan Enter saja untuk melewati (triase memakai heuristik)."
  read -r -s -p "API key: " KUNCI < /dev/tty || KUNCI=""
  echo
  {
    [ -n "$KUNCI" ] && echo "ANTHROPIC_API_KEY=$KUNCI"
    echo "STARAI_MODEL=claude-opus-5-5"
  } > "$FOLDER/.env"
  unset KUNCI
fi
chown "$PENGGUNA":"$PENGGUNA" "$FOLDER/.env"
chmod 600 "$FOLDER/.env"

echo "==> 5/5 Layanan otomatis (systemd)"
cat > /etc/systemd/system/starai.service <<EOF
[Unit]
Description=StarAI - Platform Keamanan Aplikasi
After=network-online.target
Wants=network-online.target

[Service]
User=$PENGGUNA
WorkingDirectory=$FOLDER
EnvironmentFile=$FOLDER/.env
Environment=PATH=$FOLDER/.venv/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=$FOLDER/.venv/bin/uvicorn starai.main:app --host 127.0.0.1 --port $PORT
Restart=always
RestartSec=5
MemoryMax=1G
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable starai >/dev/null
systemctl restart starai
sleep 3
if curl -fs "http://127.0.0.1:$PORT/api/tools" >/dev/null; then
  echo
  echo "✅ StarAI menyala di 127.0.0.1:$PORT (hanya dari dalam VPS)."
else
  echo "⚠️  Layanan belum merespons. Cek log: sudo journalctl -u starai -n 50"
fi
echo
echo "   Buka dari laptop/HP lewat SSH tunnel:"
echo "     • Termius: Port Forwarding → Local, port lokal $PORT → tujuan 127.0.0.1:$PORT, host = VPS ini"
echo "     • Terminal: ssh -L $PORT:127.0.0.1:$PORT user@IP-VPS   lalu buka http://localhost:$PORT"
echo "   Log:        sudo journalctl -u starai -f"
echo "   Restart:    sudo systemctl restart starai"
echo "   Update:     sudo bash pasang-starai.sh   (jalankan ulang script ini)"
echo "   Ganti key:  sudo nano $FOLDER/.env  lalu  sudo systemctl restart starai"

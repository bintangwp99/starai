#!/usr/bin/env bash
# Dipanggil GitHub Actions lewat SSH (user starai-deploy, forced command + sudo).
# Disalin ke /usr/local/sbin/starai-deploy (milik root) oleh pasang-vps.sh.
set -euo pipefail

FOLDER="/opt/starai"
PENGGUNA="starai"
PORT=8800

echo "==> Ambil kode terbaru"
sudo -u "$PENGGUNA" git -C "$FOLDER" fetch --depth 1 origin main
SEBELUM="$(sudo -u "$PENGGUNA" git -C "$FOLDER" rev-parse HEAD)"
sudo -u "$PENGGUNA" git -C "$FOLDER" reset --hard origin/main
SESUDAH="$(sudo -u "$PENGGUNA" git -C "$FOLDER" rev-parse HEAD)"
echo "    $SEBELUM -> $SESUDAH"

echo "==> Dependensi"
sudo -u "$PENGGUNA" "$FOLDER/.venv/bin/pip" install -q -r "$FOLDER/requirements.txt"

echo "==> Restart layanan"
systemctl restart starai

for i in $(seq 1 20); do
  if curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null; then
    echo "✅ Deploy $SESUDAH berhasil"
    exit 0
  fi
  sleep 1
done

echo "❌ Layanan tidak sehat setelah deploy, kembali ke $SEBELUM"
sudo -u "$PENGGUNA" git -C "$FOLDER" reset --hard "$SEBELUM"
sudo -u "$PENGGUNA" "$FOLDER/.venv/bin/pip" install -q -r "$FOLDER/requirements.txt"
systemctl restart starai
journalctl -u starai -n 30 --no-pager || true
exit 1

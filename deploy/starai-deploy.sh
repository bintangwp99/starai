#!/usr/bin/env bash
# Dipanggil GitHub Actions lewat SSH (user starai-deploy, forced command + sudo).
# Disalin ke /usr/local/sbin/starai-deploy (milik root) oleh pasang-vps.sh.
set -euo pipefail

FOLDER="/opt/starai"
PORT=8800
cd "$FOLDER"

sehat() {
  for _ in $(seq 1 60); do
    curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null && return 0
    sleep 2
  done
  return 1
}

echo "==> Ambil kode terbaru"
git fetch --depth 1 origin main
SEBELUM="$(git rev-parse HEAD)"
git reset --hard origin/main
SESUDAH="$(git rev-parse HEAD)"
echo "    $SEBELUM -> $SESUDAH"

echo "==> Build & jalankan container"
docker compose build app
docker compose up -d --remove-orphans

if sehat; then
  docker image prune -f >/dev/null || true
  echo "✅ Deploy $SESUDAH berhasil"
  exit 0
fi

echo "❌ Aplikasi tidak sehat setelah deploy, kembali ke $SEBELUM"
docker compose logs --tail 40 app || true
git reset --hard "$SEBELUM"
docker compose build app
docker compose up -d --remove-orphans
sehat && echo "Rollback ke $SEBELUM berhasil" || echo "Rollback juga gagal, cek: docker compose logs app"
exit 1

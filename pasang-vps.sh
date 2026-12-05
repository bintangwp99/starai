#!/usr/bin/env bash
# =========================================================
# Pasang StarAI di VPS Ubuntu (22.04 / 24.04) memakai Docker:
#   container: app (StarAI) + db (MariaDB) + phpmyadmin (+ ollama opsional)
#   host     : nginx + HTTPS Let's Encrypt sebagai pintu masuk, user deploy untuk GitHub Actions
# Aman dijalankan ulang (juga untuk update manual).
#
#   curl -fsSL https://raw.githubusercontent.com/bintangwp99/starai/main/pasang-vps.sh -o pasang-starai.sh
#   sudo bash pasang-starai.sh                # pasang / update
#   sudo bash pasang-starai.sh --kunci-baru   # buat ulang SSH key deploy untuk GitHub Actions
#
# Sebelum menjalankan: arahkan DNS subdomain (A record) ke IP VPS ini.
# Layanan lain (mis. wa-bot) tidak disentuh. Firewall hanya DITAMBAH port 80 & 443.
# API key AI diisi manual di /opt/starai/.env setelah pemasangan.
# =========================================================
set -euo pipefail

REPO="https://github.com/bintangwp99/starai.git"
FOLDER="/opt/starai"
DEPLOY_USER="starai-deploy"
PORT=8800
KONF="/etc/starai/pasang.conf"
KREDENSIAL="/root/starai-kredensial.txt"
KUNCI_BARU=0
if [ "${1:-}" = "--kunci-baru" ]; then KUNCI_BARU=1; fi

if [ "$(id -u)" -ne 0 ]; then
  echo "❌ Jalankan dengan sudo:  sudo bash pasang-starai.sh"
  exit 1
fi
tanya() { local v; read -r -p "$1" v < /dev/tty; echo "$v"; }
acak() { openssl rand -hex "${1:-16}"; }

# ---------- 0. Konfigurasi tersimpan ----------
mkdir -p /etc/starai && chmod 700 /etc/starai
DOMAIN=""; EMAIL=""; PMA_PATH=""
# shellcheck disable=SC1090
if [ -f "$KONF" ]; then . "$KONF"; fi
if [ -z "$DOMAIN" ]; then
  DOMAIN="$(tanya 'Subdomain untuk StarAI (mis. starai.domainanda.com): ')"
  EMAIL="$(tanya "Email untuk sertifikat Let's Encrypt: ")"
fi
[[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || { echo "❌ Domain tidak valid: $DOMAIN"; exit 1; }
PMA_PATH="${PMA_PATH:-pma-$(acak 5)}"
printf 'DOMAIN=%s\nEMAIL=%s\nPMA_PATH=%s\n' "$DOMAIN" "$EMAIL" "$PMA_PATH" > "$KONF"
chmod 600 "$KONF"

echo "==> 1/8 Paket sistem & Docker"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y git curl ca-certificates openssl nginx certbot
if ! command -v docker >/dev/null || ! docker compose version >/dev/null 2>&1; then
  apt-get install -y docker.io docker-compose-v2 || { curl -fsSL https://get.docker.com | sh; }
fi
systemctl enable --now docker >/dev/null
docker compose version
timedatectl set-timezone Asia/Jakarta || true

# Bersihkan pemasangan versi lama (non-container) jika ada
if systemctl list-unit-files starai.service >/dev/null 2>&1 && [ -f /etc/systemd/system/starai.service ]; then
  echo "Menghentikan layanan StarAI versi lama (non-container)"
  systemctl disable --now starai || true
  rm -f /etc/systemd/system/starai.service
  systemctl daemon-reload
fi

echo "==> 2/8 Kode StarAI"
if [ -d "$FOLDER/.git" ]; then
  chown -R root:root "$FOLDER"
  git -C "$FOLDER" fetch --depth 1 origin main
  git -C "$FOLDER" reset --hard origin/main
else
  git clone --depth 1 "$REPO" "$FOLDER"
fi
cd "$FOLDER"

echo "==> 3/8 File .env"
[ -f .env ] || cp .env.example .env
env_get() { grep -E "^$1=" .env | head -1 | cut -d= -f2- || true; }
env_set() { if grep -qE "^$1=" .env; then sed -i "s#^$1=.*#$1=$2#" .env; else echo "$1=$2" >> .env; fi; }
[ -n "$(env_get DB_PASSWORD)" ] || env_set DB_PASSWORD "$(acak 20)"
[ -n "$(env_get DB_ROOT_PASSWORD)" ] || env_set DB_ROOT_PASSWORD "$(acak 24)"
env_set PMA_ABSOLUTE_URI "https://$DOMAIN/$PMA_PATH/"
env_set STARAI_COOKIE_SECURE 1
chmod 600 .env
touch "$KREDENSIAL" && chmod 600 "$KREDENSIAL"
grep -q "phpMyAdmin login MySQL" "$KREDENSIAL" || \
  echo "phpMyAdmin login MySQL  : user starai / password $(env_get DB_PASSWORD)   (root: $(env_get DB_ROOT_PASSWORD))" >> "$KREDENSIAL"

echo "==> 4/8 Build & jalankan container (pertama kali bisa beberapa menit)"
docker compose up -d --build --remove-orphans
for _ in $(seq 1 60); do
  curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null && break
  sleep 2
done
curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null || { docker compose logs --tail 50 app; echo "❌ Aplikasi tidak menyala"; exit 1; }

echo "==> 5/8 Akun admin StarAI"
if [ "$(docker compose exec -T app python -m starai.admin jumlah-user | tr -d '\r')" = "0" ]; then
  ADMIN="$(tanya 'Username admin StarAI: ')"
  echo "Password admin (minimal 10 karakter, tidak tampil di layar):"
  until docker compose exec app python -m starai.admin buat-user "$ADMIN" < /dev/tty; do echo "Coba lagi."; done
fi

echo "==> 6/8 nginx + HTTPS ($DOMAIN)"
echo 'limit_req_zone $binary_remote_addr zone=starai_login:10m rate=10r/m;' > /etc/nginx/conf.d/starai-ratelimit.conf
cat > /etc/nginx/snippets/starai-proxy.conf <<'EOF'
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_read_timeout 120s;
EOF
if [ ! -s /etc/nginx/starai-pma.htpasswd ]; then
  PMA_PW="$(acak 12)"
  printf 'admin:%s\n' "$(openssl passwd -apr1 "$PMA_PW")" > /etc/nginx/starai-pma.htpasswd
  echo "phpMyAdmin pintu nginx  : https://$DOMAIN/$PMA_PATH/  user admin / password $PMA_PW" >> "$KREDENSIAL"
  unset PMA_PW
fi
chown root:www-data /etc/nginx/starai-pma.htpasswd && chmod 640 /etc/nginx/starai-pma.htpasswd
mkdir -p /var/www/certbot
SITE=/etc/nginx/sites-available/starai
UFW_AKTIF=0
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then UFW_AKTIF=1; fi
if [ ! -f "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" ]; then
  IP_VPS="$(curl -4 -fs https://api.ipify.org || true)"
  IP_DNS="$(getent ahostsv4 "$DOMAIN" | awk 'NR==1{print $1}' || true)"
  if [ -n "$IP_VPS" ] && [ "$IP_VPS" != "$IP_DNS" ]; then
    echo "⚠️  $DOMAIN mengarah ke '${IP_DNS:-tidak ada}', IP VPS ini $IP_VPS. Jika memakai proxy Cloudflare ini wajar."
  fi
  cat > "$SITE" <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name $DOMAIN;
    location /.well-known/acme-challenge/ { root /var/www/certbot; }
    location / { return 404; }
}
EOF
  ln -sf "$SITE" /etc/nginx/sites-enabled/starai
  nginx -t && systemctl reload nginx
  if [ "$UFW_AKTIF" = "1" ]; then ufw allow 80/tcp >/dev/null; fi
  certbot certonly --webroot -w /var/www/certbot -d "$DOMAIN" --email "$EMAIL" --agree-tos -n \
    --deploy-hook "systemctl reload nginx"
fi
sed -e "s#__DOMAIN__#$DOMAIN#g" -e "s#__PMA_PATH__#$PMA_PATH#g" "$FOLDER/deploy/nginx-starai.conf" > "$SITE"
ln -sf "$SITE" /etc/nginx/sites-enabled/starai
nginx -t
systemctl enable nginx >/dev/null
systemctl reload nginx || systemctl restart nginx

echo "==> 7/8 Firewall & fail2ban"
if [ "$UFW_AKTIF" = "1" ]; then
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  echo "ufw: port 80 & 443 dibuka (SSH tetap). Port container hanya di 127.0.0.1."
fi
if command -v fail2ban-client >/dev/null; then
  cat > /etc/fail2ban/jail.d/starai-nginx.local <<'EOF'
[nginx-http-auth]
enabled  = true
port     = http,https
logpath  = /var/log/nginx/error.log
maxretry = 5
bantime  = 1h
EOF
  systemctl restart fail2ban || true
fi

echo "==> 8/8 User deploy untuk GitHub Actions"
install -m 755 -o root -g root "$FOLDER/deploy/starai-deploy.sh" /usr/local/sbin/starai-deploy
id -u "$DEPLOY_USER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$DEPLOY_USER"
passwd -l "$DEPLOY_USER" >/dev/null
echo "$DEPLOY_USER ALL=(root) NOPASSWD: /usr/local/sbin/starai-deploy" > /etc/sudoers.d/starai-deploy
chmod 440 /etc/sudoers.d/starai-deploy
visudo -cf /etc/sudoers.d/starai-deploy >/dev/null
AK="/home/$DEPLOY_USER/.ssh/authorized_keys"
install -d -m 700 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "/home/$DEPLOY_USER/.ssh"
TAMPIL_KUNCI=0
TMPK=""
if [ "$KUNCI_BARU" = "1" ] || ! grep -q "starai-deploy-key" "$AK" 2>/dev/null; then
  TMPK="$(mktemp -d)"
  ssh-keygen -t ed25519 -N "" -C "starai-deploy-key" -f "$TMPK/k" -q
  echo "command=\"sudo /usr/local/sbin/starai-deploy\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty $(cat "$TMPK/k.pub")" > "$AK"
  chown "$DEPLOY_USER":"$DEPLOY_USER" "$AK" && chmod 600 "$AK"
  TAMPIL_KUNCI=1
fi
SSH_PORT="$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}')"; SSH_PORT="${SSH_PORT:-22}"
IP_VPS="$(curl -4 -fs https://api.ipify.org || hostname -I | awk '{print $1}')"
HOSTKEY="$(awk '{print $1" "$2}' /etc/ssh/ssh_host_ed25519_key.pub)"
if [ "$SSH_PORT" = "22" ]; then KNOWN="$IP_VPS $HOSTKEY"; else KNOWN="[$IP_VPS]:$SSH_PORT $HOSTKEY"; fi
if sshd -T 2>/dev/null | grep -qiE '^allowusers|^allowgroups'; then
  echo "⚠️  sshd memakai AllowUsers/AllowGroups: tambahkan '$DEPLOY_USER' agar GitHub Actions bisa masuk."
fi

echo
echo "✅ StarAI menyala: https://$DOMAIN"
echo "   phpMyAdmin : https://$DOMAIN/$PMA_PATH/"
echo "   Kredensial : sudo cat $KREDENSIAL"
echo "   Isi AI     : sudo nano $FOLDER/.env   lalu   cd $FOLDER && sudo docker compose up -d"
echo "   Log        : cd $FOLDER && sudo docker compose logs -f app"
if [ "$TAMPIL_KUNCI" = "1" ]; then
  echo
  echo "================ ISI DI GITHUB (sekali saja) ================"
  echo "Repo → Settings → Secrets and variables → Actions → New repository secret:"
  echo
  echo "VPS_HOST        = $IP_VPS"
  echo "VPS_PORT        = $SSH_PORT"
  echo "VPS_KNOWN_HOSTS = $KNOWN"
  echo "VPS_SSH_KEY     = (salin SEMUA baris di bawah, termasuk BEGIN/END)"
  cat "$TMPK/k"
  echo
  echo "Tab Variables → New repository variable:"
  echo "STARAI_URL      = https://$DOMAIN"
  echo "============================================================="
  echo "Private key di atas TIDAK disimpan di VPS. Hilang? jalankan: sudo bash pasang-starai.sh --kunci-baru"
  shred -u "$TMPK/k" 2>/dev/null || rm -f "$TMPK/k"
  rm -rf "$TMPK"
fi

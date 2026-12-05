#!/usr/bin/env bash
# =========================================================
# Pasang StarAI di VPS Ubuntu (22.04 / 24.04): nginx + HTTPS, MariaDB + phpMyAdmin, systemd, user deploy CI/CD.
# Aman dijalankan ulang (juga untuk update manual).
#
#   curl -fsSL https://raw.githubusercontent.com/bintangwp99/starai/main/pasang-vps.sh -o pasang-starai.sh
#   sudo bash pasang-starai.sh                # pasang / update
#   sudo bash pasang-starai.sh --kunci-baru   # buat ulang SSH key deploy untuk GitHub Actions
#
# Sebelum menjalankan: arahkan DNS subdomain (A record) ke IP VPS ini.
# Layanan lain (mis. wa-bot) tidak disentuh. Firewall hanya DITAMBAH port 80 & 443.
# =========================================================
set -euo pipefail

REPO="https://github.com/bintangwp99/starai.git"
FOLDER="/opt/starai"
PENGGUNA="starai"
DEPLOY_USER="starai-deploy"
PORT=8800
KONF="/etc/starai/pasang.conf"
KREDENSIAL="/root/starai-kredensial.txt"
KUNCI_BARU=0
[ "${1:-}" = "--kunci-baru" ] && KUNCI_BARU=1

if [ "$(id -u)" -ne 0 ]; then
  echo "❌ Jalankan dengan sudo:  sudo bash pasang-starai.sh"
  exit 1
fi
tanya() { local v; read -r -p "$1" v < /dev/tty; echo "$v"; }
acak() { openssl rand -hex "${1:-16}"; }

# ---------- 0. Konfigurasi tersimpan ----------
mkdir -p /etc/starai && chmod 700 /etc/starai
[ -f "$KONF" ] && . "$KONF"
if [ -z "${DOMAIN:-}" ]; then
  DOMAIN="$(tanya 'Subdomain untuk StarAI (mis. starai.domainanda.com): ')"
  EMAIL="$(tanya 'Email untuk sertifikat Let'"'"'s Encrypt: ')"
fi
[[ "$DOMAIN" =~ ^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || { echo "❌ Domain tidak valid: $DOMAIN"; exit 1; }
PMA_PATH="${PMA_PATH:-pma-$(acak 5)}"
cat > "$KONF" <<EOF
DOMAIN=$DOMAIN
EMAIL=$EMAIL
PMA_PATH=$PMA_PATH
EOF
chmod 600 "$KONF"

echo "==> 1/9 Paket sistem"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y git curl ca-certificates openssl python3 python3-venv python3-pip nmap \
  nginx mariadb-server certbot php-fpm php-mysql php-mbstring php-zip php-gd php-curl php-xml
timedatectl set-timezone Asia/Jakarta || true

echo "==> 2/9 phpMyAdmin"
if ! dpkg -s phpmyadmin >/dev/null 2>&1; then
  echo "phpmyadmin phpmyadmin/dbconfig-install boolean false" | debconf-set-selections
  echo "phpmyadmin phpmyadmin/reconfigure-webserver multiselect" | debconf-set-selections
  apt-get install -y --no-install-recommends phpmyadmin
fi
# Pastikan Apache (jika ikut terpasang) tidak merebut port 80
systemctl disable --now apache2 >/dev/null 2>&1 || true
PHP_SOCK="$(ls /run/php/php*-fpm.sock 2>/dev/null | sort -V | tail -1)"
[ -n "$PHP_SOCK" ] || { echo "❌ Socket php-fpm tidak ditemukan"; exit 1; }

echo "==> 3/9 Kode StarAI"
id -u "$PENGGUNA" >/dev/null 2>&1 || useradd --system --create-home --shell /usr/sbin/nologin "$PENGGUNA"
if [ -d "$FOLDER/.git" ]; then
  chown -R "$PENGGUNA":"$PENGGUNA" "$FOLDER"
  sudo -u "$PENGGUNA" git -C "$FOLDER" fetch --depth 1 origin main
  sudo -u "$PENGGUNA" git -C "$FOLDER" reset --hard origin/main
else
  git clone --depth 1 "$REPO" "$FOLDER"
  chown -R "$PENGGUNA":"$PENGGUNA" "$FOLDER"
fi
[ -x "$FOLDER/.venv/bin/python" ] || sudo -u "$PENGGUNA" python3 -m venv "$FOLDER/.venv"
sudo -u "$PENGGUNA" "$FOLDER/.venv/bin/pip" install -q --upgrade pip
sudo -u "$PENGGUNA" "$FOLDER/.venv/bin/pip" install -q -r "$FOLDER/requirements.txt"
sudo -u "$PENGGUNA" "$FOLDER/.venv/bin/pip" install -q semgrep || echo "⚠️  Semgrep gagal dipasang, SAST memakai aturan bawaan."

echo "==> 4/9 Database MariaDB"
systemctl enable --now mariadb >/dev/null
touch "$FOLDER/.env"
env_get() { grep -E "^$1=" "$FOLDER/.env" | head -1 | cut -d= -f2- || true; }
env_set() { if grep -qE "^$1=" "$FOLDER/.env"; then sed -i "s#^$1=.*#$1=$2#" "$FOLDER/.env"; else echo "$1=$2" >> "$FOLDER/.env"; fi; }
DB_URL="$(env_get STARAI_DB_URL)"
if [ -z "$DB_URL" ]; then
  DB_PW="$(acak 20)"
  mysql <<SQL
CREATE DATABASE IF NOT EXISTS starai CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'starai'@'localhost' IDENTIFIED BY '$DB_PW';
CREATE USER IF NOT EXISTS 'starai'@'127.0.0.1' IDENTIFIED BY '$DB_PW';
ALTER USER 'starai'@'localhost' IDENTIFIED BY '$DB_PW';
ALTER USER 'starai'@'127.0.0.1' IDENTIFIED BY '$DB_PW';
GRANT ALL PRIVILEGES ON starai.* TO 'starai'@'localhost';
GRANT ALL PRIVILEGES ON starai.* TO 'starai'@'127.0.0.1';
FLUSH PRIVILEGES;
SQL
  env_set STARAI_DB_URL "mysql://starai:$DB_PW@127.0.0.1:3306/starai"
  {
    echo "phpMyAdmin login MySQL  : user starai / password $DB_PW"
  } >> "$KREDENSIAL"
  unset DB_PW
fi
env_set STARAI_COOKIE_SECURE 1
[ -n "$(env_get STARAI_MODEL)" ] || env_set STARAI_MODEL claude-opus-5-5
if [ -z "$(env_get ANTHROPIC_API_KEY)" ] && [ ! -f /etc/starai/ai-ditanya ]; then
  echo
  echo "Tempel ANTHROPIC API KEY untuk triase AI (Enter untuk lewati; bisa diisi nanti di $FOLDER/.env)."
  read -r -s -p "API key: " KUNCI < /dev/tty || KUNCI=""
  echo
  [ -n "$KUNCI" ] && env_set ANTHROPIC_API_KEY "$KUNCI"
  unset KUNCI
  touch /etc/starai/ai-ditanya
fi
chown "$PENGGUNA":"$PENGGUNA" "$FOLDER/.env"
chmod 600 "$FOLDER/.env"
touch "$KREDENSIAL" && chmod 600 "$KREDENSIAL"

echo "==> 5/9 Layanan systemd"
cat > /etc/systemd/system/starai.service <<EOF
[Unit]
Description=StarAI - Platform Keamanan Aplikasi
After=network-online.target mariadb.service
Wants=network-online.target
Requires=mariadb.service

[Service]
User=$PENGGUNA
WorkingDirectory=$FOLDER
EnvironmentFile=$FOLDER/.env
Environment=PATH=$FOLDER/.venv/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=$FOLDER/.venv/bin/uvicorn starai.main:app --host 127.0.0.1 --port $PORT --proxy-headers --forwarded-allow-ips 127.0.0.1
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

echo "==> 6/9 Akun admin StarAI"
JUMLAH="$(cd "$FOLDER" && sudo -u "$PENGGUNA" env $(grep -v '^#' .env | xargs) .venv/bin/python -m starai.admin jumlah-user)"
if [ "$JUMLAH" = "0" ]; then
  ADMIN="$(tanya 'Username admin StarAI: ')"
  echo "Password admin (minimal 10 karakter, tidak tampil di layar):"
  until (cd "$FOLDER" && sudo -u "$PENGGUNA" env $(grep -v '^#' .env | xargs) .venv/bin/python -m starai.admin buat-user "$ADMIN" < /dev/tty); do
    echo "Coba lagi."
  done
fi

echo "==> 7/9 nginx + HTTPS ($DOMAIN)"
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
  command -v ufw >/dev/null && ufw status | grep -q "Status: active" && ufw allow 80/tcp >/dev/null
  certbot certonly --webroot -w /var/www/certbot -d "$DOMAIN" --email "$EMAIL" --agree-tos -n \
    --deploy-hook "systemctl reload nginx"
fi
sed -e "s#__DOMAIN__#$DOMAIN#g" -e "s#__PMA_PATH__#$PMA_PATH#g" -e "s#__PHP_SOCK__#$PHP_SOCK#g" \
  "$FOLDER/deploy/nginx-starai.conf" > "$SITE"
ln -sf "$SITE" /etc/nginx/sites-enabled/starai
nginx -t
systemctl enable nginx >/dev/null
systemctl reload nginx || systemctl restart nginx

echo "==> 8/9 Firewall & fail2ban"
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow 80/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  echo "ufw: port 80 & 443 dibuka (SSH tetap)."
fi
if command -v fail2ban-client >/dev/null; then
  cat > /etc/fail2ban/jail.d/starai-nginx.local <<'EOF'
[nginx-http-auth]
enabled = true
port    = http,https
logpath = /var/log/nginx/error.log
maxretry = 5
bantime  = 1h
EOF
  systemctl restart fail2ban || true
fi

echo "==> 9/9 User deploy untuk GitHub Actions"
install -m 755 -o root -g root "$FOLDER/deploy/starai-deploy.sh" /usr/local/sbin/starai-deploy
id -u "$DEPLOY_USER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$DEPLOY_USER"
passwd -l "$DEPLOY_USER" >/dev/null
echo "$DEPLOY_USER ALL=(root) NOPASSWD: /usr/local/sbin/starai-deploy" > /etc/sudoers.d/starai-deploy
chmod 440 /etc/sudoers.d/starai-deploy
visudo -cf /etc/sudoers.d/starai-deploy >/dev/null
AK="/home/$DEPLOY_USER/.ssh/authorized_keys"
install -d -m 700 -o "$DEPLOY_USER" -g "$DEPLOY_USER" "/home/$DEPLOY_USER/.ssh"
TAMPIL_KUNCI=0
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

sleep 2
echo
if curl -fs "http://127.0.0.1:$PORT/healthz" >/dev/null; then echo "✅ StarAI menyala: https://$DOMAIN"; else echo "⚠️  Cek log: sudo journalctl -u starai -n 50"; fi
echo "   phpMyAdmin : https://$DOMAIN/$PMA_PATH/"
echo "   Kredensial : sudo cat $KREDENSIAL"
echo "   Log        : sudo journalctl -u starai -f"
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

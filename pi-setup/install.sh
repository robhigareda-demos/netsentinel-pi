#!/usr/bin/env bash
# Idempotent Raspberry Pi 4 installer for NetSentinel Home SOC (AdGuard Home + FastAPI + 1920x720 Kiosk)
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root: sudo bash $0" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUNDLE_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INSTALL_DIR="/opt/netsentinel"
ENV_DIR="/etc/netsentinel"
ENV_FILE="$ENV_DIR/.env"
DATA_DIR="/var/lib/netsentinel"

echo "=== [1/7] Ensuring working DNS & network connectivity ==="
# If a previous interrupted run left systemd-resolved pointing at 127.0.0.1 without AdGuard running, restore upstream DNS first
if [ -f /etc/systemd/resolved.conf.d/netsentinel-adguard.conf ] && grep -q "DNS=127.0.0.1" /etc/systemd/resolved.conf.d/netsentinel-adguard.conf; then
  cat <<'EOF' >/etc/systemd/resolved.conf.d/netsentinel-adguard.conf
[Resolve]
DNS=1.1.1.2 9.9.9.9
DNSStubListener=no
EOF
  systemctl restart systemd-resolved || true
fi
if ! getent hosts static.adtidy.org >/dev/null 2>&1; then
  printf "nameserver 1.1.1.2\nnameserver 9.9.9.9\n" >/etc/resolv.conf || true
fi

for _ in $(seq 1 30); do
  if getent hosts static.adtidy.org >/dev/null 2>&1 || ping -c 1 -W 2 1.1.1.1 >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

echo "=== [2/7] Installing OS prerequisites ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip python3-bcrypt curl tar ca-certificates
apt-get install -y -qq unclutter ieee-data avahi-utils >/dev/null 2>&1 || true

# Ensure Chromium is installed for kiosk display
if ! command -v chromium >/dev/null 2>&1 && ! command -v chromium-browser >/dev/null 2>&1; then
  apt-get install -y -qq chromium || apt-get install -y -qq chromium-browser || true
fi

echo "=== [3/7] Downloading AdGuard Home binary (while host DNS is active) ==="
mkdir -p "$ENV_DIR" "$DATA_DIR" "$INSTALL_DIR"
chmod 700 "$ENV_DIR" "$DATA_DIR"

if [ ! -x "/opt/AdGuardHome/AdGuardHome" ]; then
  ARCH="$(uname -m)"
  case "$ARCH" in
    aarch64|arm64) AGH_ARCH="linux_arm64" ;;
    armv7l|armhf)  AGH_ARCH="linux_armv7" ;;
    x86_64)        AGH_ARCH="linux_amd64" ;;
    *)             AGH_ARCH="linux_arm64" ;;
  esac
  AGH_URL="https://static.adtidy.org/adguardhome/release/AdGuardHome_${AGH_ARCH}.tar.gz"
  echo "Downloading AdGuard Home (${AGH_ARCH}) from ${AGH_URL}..."
  TMP_AGH="$(mktemp -d)"
  curl -fsSL --retry 3 --retry-delay 2 "$AGH_URL" -o "$TMP_AGH/AdGuardHome.tar.gz"
  tar -xzf "$TMP_AGH/AdGuardHome.tar.gz" -C /opt
  rm -rf "$TMP_AGH"
fi

echo "=== [4/7] Installing NetSentinel Backend & Pre-Built 1920x720 Frontend ==="
rm -rf "$INSTALL_DIR/backend" "$INSTALL_DIR/frontend"
cp -R "$BUNDLE_ROOT/backend" "$INSTALL_DIR/backend"
mkdir -p "$INSTALL_DIR/frontend"
if [ -d "$BUNDLE_ROOT/frontend/dist" ]; then
  cp -R "$BUNDLE_ROOT/frontend/dist" "$INSTALL_DIR/frontend/dist"
fi
# Harden permissions (FAT32 bootfs copies arrive 0777/0666; never leave root-run code world-writable)
chown -R root:root "$INSTALL_DIR"
find "$INSTALL_DIR/backend" "$INSTALL_DIR/frontend" -type d -exec chmod 755 {} +
find "$INSTALL_DIR/backend" "$INSTALL_DIR/frontend" -type f -exec chmod 644 {} +

if [ ! -d "$INSTALL_DIR/.venv" ]; then
  python3 -m venv "$INSTALL_DIR/.venv"
fi
"$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade pip
"$INSTALL_DIR/.venv/bin/pip" install --quiet -r "$INSTALL_DIR/backend/requirements.txt"

echo "=== [5/7] Generating per-install credentials & configuring AdGuard Home ==="
if [ ! -f "$ENV_FILE" ]; then
  API_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  ADGUARD_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
  cat <<EOF >"$ENV_FILE"
NETSENTINEL_HOST=127.0.0.1
NETSENTINEL_PORT=8080
NETSENTINEL_API_TOKEN=${API_TOKEN}
NETSENTINEL_ADMIN_PIN=
NETSENTINEL_ADMIN_SESSION_TTL=1800
NETSENTINEL_DB_PATH=${DATA_DIR}/netsentinel.db
NETSENTINEL_FRONTEND_DIST=${INSTALL_DIR}/frontend/dist
ADGUARD_URL=http://127.0.0.1:3000
ADGUARD_USERNAME=netsentinel
ADGUARD_PASSWORD=${ADGUARD_PASS}
NETSENTINEL_CANARY_ENABLED=true
NETSENTINEL_CANARY_BIND=0.0.0.0
NETSENTINEL_CANARY_SSH_PORT=2222
NETSENTINEL_CANARY_TELNET_PORT=2323
NETSENTINEL_CANARY_HTTP_PORT=8088
NETSENTINEL_CANARY_SMB_PORT=4450
NETSENTINEL_CANARY_RDP_PORT=3389
NETSENTINEL_CANARY_MQTT_PORT=1883
NETSENTINEL_CANARY_REDIS_PORT=6379
NETSENTINEL_CANARY_AUTO_QUARANTINE=false
NETSENTINEL_CANARY_DOWNGRADE_GATEWAY=true
NETSENTINEL_CANARY_IGNORE_GATEWAY=false
NETSENTINEL_DNS_POLL_SECONDS=5
NETSENTINEL_ARP_POLL_SECONDS=15
NETSENTINEL_RETENTION_DAYS=30
NETSENTINEL_WEBHOOK_URL=
GEMINI_API_KEY=
GEMINI_MODEL_ID=gemini-3.8-flash
GEMINI_BRIEFING_MODEL_ID=gemini-4-carbon
GEMINI_MAX_DAILY_CALLS=25
GEMINI_USE_VERTEXAI=false
GOOGLE_CLOUD_PROJECT=
GOOGLE_CLOUD_LOCATION=global
ABUSEIPDB_API_KEY=
EOF
  chmod 600 "$ENV_FILE"
  echo "Generated fresh secrets in $ENV_FILE"
else
  echo "Preserving existing $ENV_FILE"
fi

ADGUARD_USER="$(grep -E '^ADGUARD_USERNAME=' "$ENV_FILE" | head -n1 | cut -d= -f2-)"
ADGUARD_PASS="$(grep -E '^ADGUARD_PASSWORD=' "$ENV_FILE" | head -n1 | cut -d= -f2-)"

if [ ! -f "/opt/AdGuardHome/AdGuardHome.yaml" ]; then
  BCRYPT_HASH="$(ADGUARD_PASS="$ADGUARD_PASS" python3 -c 'import os, bcrypt; print(bcrypt.hashpw(os.environ["ADGUARD_PASS"].encode(), bcrypt.gensalt(10)).decode())')"
  python3 - "$SCRIPT_DIR/AdGuardHome.yaml.tmpl" "/opt/AdGuardHome/AdGuardHome.yaml" "$ADGUARD_USER" "$BCRYPT_HASH" <<'PY'
import sys
from pathlib import Path
src, dst, user, hashed = sys.argv[1:5]
text = Path(src).read_text(encoding="utf-8")
text = text.replace("__ADGUARD_USER__", user).replace("__ADGUARD_BCRYPT_HASH__", hashed)
Path(dst).write_text(text, encoding="utf-8")
PY
  chmod 600 /opt/AdGuardHome/AdGuardHome.yaml
fi

echo "=== [6/7] Freeing port 53 (keeping Pi host upstream DNS) & starting services ==="
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  mkdir -p /etc/systemd/resolved.conf.d
  cat <<'EOF' >/etc/systemd/resolved.conf.d/netsentinel-adguard.conf
[Resolve]
DNS=1.1.1.2 9.9.9.9
DNSStubListener=no
EOF
  systemctl restart systemd-resolved || true
  if [ -L /etc/resolv.conf ]; then
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf || true
  fi
fi

/opt/AdGuardHome/AdGuardHome -s install >/dev/null 2>&1 || true
systemctl enable --now AdGuardHome.service || systemctl restart AdGuardHome.service

cp "$SCRIPT_DIR/netsentinel.service" /etc/systemd/system/netsentinel.service
systemctl daemon-reload
systemctl enable --now netsentinel.service
systemctl restart netsentinel.service

echo "=== [7/7] Configuring 1920x720 Touch Kiosk Autostart ==="
cp "$SCRIPT_DIR/launch-kiosk.sh" "$INSTALL_DIR/launch-kiosk.sh"
chown root:root "$INSTALL_DIR/launch-kiosk.sh"
chmod 755 "$INSTALL_DIR/launch-kiosk.sh"
mkdir -p /etc/xdg/autostart
cp "$SCRIPT_DIR/netsentinel-kiosk.desktop" /etc/xdg/autostart/netsentinel-kiosk.desktop

for HOME_DIR in /home/*; do
  [ -d "$HOME_DIR" ] || continue
  USER_NAME="$(basename "$HOME_DIR")"
  if [ -d "$HOME_DIR/.config/labwc" ] || command -v labwc >/dev/null 2>&1; then
    mkdir -p "$HOME_DIR/.config/labwc"
    if ! grep -q "launch-kiosk.sh" "$HOME_DIR/.config/labwc/autostart" 2>/dev/null; then
      echo "/opt/netsentinel/launch-kiosk.sh &" >>"$HOME_DIR/.config/labwc/autostart"
    fi
    chown -R "$USER_NAME:$USER_NAME" "$HOME_DIR/.config/labwc" || true
  fi
done

HOST_IP="$(hostname -I | awk '{print $1}')"
echo ""
echo "================================================================"
echo " NetSentinel Home SOC installed successfully!"
echo " Pi DNS Server IP : ${HOST_IP:-check screen}"
echo " Local Dashboard  : http://127.0.0.1:8080"
echo " Config / Secrets : /etc/netsentinel/.env"
echo "================================================================"

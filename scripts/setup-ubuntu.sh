#!/usr/bin/env bash
# Idempotent Ubuntu 24.04 bootstrap script for CheckYourSpam Email Analyzer
# Usage: sudo bash scripts/setup-ubuntu.sh

set -euo pipefail

APP_DIR="/opt/email-checker"
TARGET_USER="${SUDO_USER:-$USER}"

echo "==> 1. Updating Ubuntu packages & installing security tools..."
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get upgrade -y
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  ca-certificates curl gnupg ufw fail2ban unattended-upgrades openssl

echo "==> 2. Configuring UFW firewall (SSH only; Cloudflare Tunnel needs zero inbound ports)..."
ufw default deny incoming
ufw default allow outgoing
ufw allow OpenSSH
ufw --force enable

echo "==> 3. Enabling fail2ban & unattended-upgrades..."
systemctl enable --now fail2ban
dpkg-reconfigure -f noninteractive unattended-upgrades || true

echo "==> 4. Installing Docker Engine & Compose plugin (if missing)..."
if ! command -v docker >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo \
    "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu \
    $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y \
    docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi

if [[ -n "$TARGET_USER" && "$TARGET_USER" != "root" ]]; then
  usermod -aG docker "$TARGET_USER" || true
fi

echo "==> 5. Preparing ${APP_DIR}..."
mkdir -p "${APP_DIR}/data/spool" "${APP_DIR}/data/tldextract"
if [[ -n "$TARGET_USER" && "$TARGET_USER" != "root" ]]; then
  chown -R "${TARGET_USER}:${TARGET_USER}" "${APP_DIR}"
fi
chown -R 1000:1000 "${APP_DIR}/data"

echo ""
echo "Setup complete!"
echo "Next steps:"
echo "  1. Copy this repository into ${APP_DIR}"
echo "  2. Copy ${APP_DIR}/.env.example to ${APP_DIR}/.env and fill in your secrets (chmod 600 .env)"
echo "  3. Generate RENDERER_TOKEN with: openssl rand -hex 32"
echo "  4. Start the stack: cd ${APP_DIR} && docker compose up -d --build"
echo "  5. Run tests: docker compose exec api pytest -v"

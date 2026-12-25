#!/usr/bin/env bash
# One-shot setup for a fresh Ubuntu VM (Oracle Cloud Always Free ARM, or
# any VM with a public IP + a DNS A record already pointed at it).
# Idempotent where it reasonably can be — re-running it after fixing a
# problem won't redo work that already succeeded.
#
# Usage (as a normal sudo-capable user, NOT as root directly):
#   git clone <your repo url> penscan && cd penscan
#   sudo bash deploy/setup.sh
#
# What this does, in order:
#   1. Installs Docker + Docker Compose plugin, Caddy, Python 3.11, Node.
#   2. Creates a dedicated unprivileged `penscan` system user/group that
#      owns the app and runs the backend (never as root).
#   3. Copies the repo to /opt/penscan (if not already run from there).
#   4. Sets up the Python venv + pip install, and the frontend's
#      production build (npm run build, NOT the dev server).
#   5. Brings up the lab infra via docker compose, with
#      deploy/docker-compose.prod.yml's host-port restrictions applied.
#   6. Installs + enables the systemd unit for the backend.
#   7. Installs the Caddyfile and reloads Caddy (this is also the step
#      that obtains the Let's Encrypt certificate, the first time).
#
# What it deliberately does NOT do: write your .env for you. Copy
# deploy/.env.production.example to .env and fill in every placeholder
# BEFORE running this, or the backend will start with no LLM key, no
# OAuth, no email — see that file's own comments.

set -euo pipefail

APP_DIR="/opt/penscan"
APP_USER="penscan"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this with sudo: sudo bash deploy/setup.sh" >&2
  exit 1
fi

if [ ! -f "$REPO_DIR/.env" ]; then
  echo "No .env found at $REPO_DIR/.env." >&2
  echo "Copy deploy/.env.production.example to .env and fill it in first — see that file's comments." >&2
  exit 1
fi

echo "==> Installing system packages (Docker, Caddy, Python, Node)..."
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg python3.11 python3.11-venv git

# Docker's official apt repo (works the same on ARM/Ampere as x86).
if ! command -v docker >/dev/null 2>&1; then
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  ARCH="$(dpkg --print-architecture)"
  CODENAME="$(. /etc/os-release && echo "$VERSION_CODENAME")"
  echo "deb [arch=$ARCH signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $CODENAME stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin
fi

# Caddy's official apt repo.
if ! command -v caddy >/dev/null 2>&1; then
  apt-get install -y -qq debian-keyring debian-archive-keyring apt-transport-https
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
  curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' > /etc/apt/sources.list.d/caddy-stable.list
  apt-get update -qq
  apt-get install -y -qq caddy
fi

# Node (for the frontend production build only — nothing serves it with
# `npm run dev` in production, see deploy/Caddyfile's file_server).
if ! command -v node >/dev/null 2>&1; then
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y -qq nodejs
fi

echo "==> Creating the penscan system user..."
id -u "$APP_USER" >/dev/null 2>&1 || useradd --system --create-home --shell /bin/bash "$APP_USER"
usermod -aG docker "$APP_USER"

echo "==> Placing the app at $APP_DIR..."
if [ "$REPO_DIR" != "$APP_DIR" ]; then
  mkdir -p "$APP_DIR"
  rsync -a --exclude 'frontend/node_modules' --exclude 'frontend/dist' --exclude '.venv' \
    "$REPO_DIR"/ "$APP_DIR"/
fi
chown -R "$APP_USER":"$APP_USER" "$APP_DIR"

echo "==> Python venv + dependencies..."
sudo -u "$APP_USER" bash -c "
  cd $APP_DIR
  python3.11 -m venv .venv
  .venv/bin/pip install --quiet --upgrade pip
  .venv/bin/pip install --quiet -r requirements.txt
"

echo "==> Frontend production build..."
sudo -u "$APP_USER" bash -c "
  cd $APP_DIR/frontend
  npm ci --silent
  npm run build --silent
"

echo "==> Bringing up lab infrastructure (Docker Compose, production port bindings)..."
cd "$APP_DIR/docker"
docker compose -f docker-compose.yml -f ../deploy/docker-compose.prod.yml up -d \
  kali neo4j neo4j-knowledge minio etcd milvus postgres

echo "==> Creating the fixed lab targets once (so the app's own on-demand"
echo "    Run/Stop buttons — Agents/deploy.py's start_target — have a real"
echo "    container to 'docker start' later; they're stopped right back"
echo "    down immediately, on-demand-only is still the real behavior)..."
docker compose -f docker-compose.yml -f ../deploy/docker-compose.prod.yml up -d \
  dvwa juice-shop vulnerable-host
docker compose -f docker-compose.yml -f ../deploy/docker-compose.prod.yml stop \
  dvwa juice-shop vulnerable-host

echo "==> Installing the backend systemd service..."
cp "$APP_DIR/deploy/penscan-backend.service" /etc/systemd/system/penscan-backend.service
mkdir -p /var/log/penscan
chown "$APP_USER":"$APP_USER" /var/log/penscan
systemctl daemon-reload
systemctl enable --now penscan-backend

echo "==> Installing the Caddyfile (this step also fetches the HTTPS certificate)..."
cp "$APP_DIR/deploy/Caddyfile" /etc/caddy/Caddyfile
mkdir -p /var/log/caddy
chown caddy:caddy /var/log/caddy
systemctl enable --now caddy
systemctl reload caddy

echo "==> Done."
echo "Check status with:"
echo "  systemctl status penscan-backend"
echo "  systemctl status caddy"
echo "  docker ps"
echo "  tail -f /var/log/penscan/backend.log"
echo "  tail -f /var/log/caddy/penscan.log"
echo "Visit: https://$(grep -m1 -oE '^[a-zA-Z0-9.-]+' "$APP_DIR/deploy/Caddyfile")"

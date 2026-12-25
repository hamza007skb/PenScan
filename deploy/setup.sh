#!/usr/bin/env bash
# One-shot setup for a fresh Ubuntu VM (Oracle Cloud Always Free ARM, or
# any VM with a public IP + a DNS A record already pointed at it).
# Idempotent where it reasonably can be — re-running it after fixing a
# problem won't redo work that already succeeded.
#
# Usage (as a normal sudo-capable user, NOT as root directly):
#   git clone <your repo url> penscan && cd penscan
#   git checkout production   # the branch this VM always tracks — see deploy/README.md
#   cp deploy/.env.production.example .env && nano .env
#   sudo bash deploy/setup.sh <your repo's clone URL>
#
# What this does, in order:
#   1. Installs Docker + Docker Compose plugin, Caddy, Python 3.11, Node.
#   2. Creates a dedicated unprivileged `penscan` system user/group that
#      owns the app and runs the backend (never as root).
#   3. Clones the repo straight into /opt/penscan as a real git checkout
#      of the `production` branch (not a one-off copy) — this is what
#      lets deploy/redeploy.sh, and the GitHub Actions workflow that
#      calls it, just `git fetch && git reset --hard` on every deploy.
#   4. Sets up the Python venv + pip install, and the frontend's
#      production build (npm run build, NOT the dev server).
#   5. Brings up the lab infra via docker compose, with
#      deploy/docker-compose.prod.yml's host-port restrictions applied.
#   6. Installs + enables the systemd unit for the backend.
#   7. Installs the Caddyfile and reloads Caddy (this is also the step
#      that obtains the Let's Encrypt certificate, the first time).
#   8. Generates a dedicated SSH keypair for the `penscan` user and a
#      narrow sudoers rule letting it restart just its own backend
#      service — this is what the GitHub Actions deploy workflow
#      authenticates as later. Prints the private key once, at the end,
#      to paste into a GitHub secret — it is never written anywhere
#      else on disk readable by anyone but `penscan` itself.
#
# What it deliberately does NOT do: write your .env for you. Copy
# deploy/.env.production.example to .env and fill in every placeholder
# in the repo you ran this from BEFORE running this script, or the
# backend will start with no LLM key, no OAuth, no email — see that
# file's own comments.

set -euo pipefail

APP_DIR="/opt/penscan"
APP_USER="penscan"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_URL="${1:-}"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this with sudo: sudo bash deploy/setup.sh <repo-url>" >&2
  exit 1
fi

if [ -z "$REPO_URL" ] && [ ! -d "$APP_DIR/.git" ]; then
  echo "Usage: sudo bash deploy/setup.sh <your repo's clone URL>" >&2
  echo "(only needed the first time — $APP_DIR isn't a git checkout yet)" >&2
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
if [ ! -d "$APP_DIR/.git" ]; then
  # First run: a real clone, not a copy — redeploys from here on are a
  # plain `git fetch`/`reset` against this same checkout (deploy/redeploy.sh).
  sudo -u "$APP_USER" git clone --branch production "$REPO_URL" "$APP_DIR"
elif [ "$REPO_DIR" != "$APP_DIR" ]; then
  # Re-running the script from a fresh clone elsewhere, against an
  # already-set-up VM: just hand over this run's .env, leave the
  # existing $APP_DIR checkout (and its git history/remote) alone.
  cp "$REPO_DIR/.env" "$APP_DIR/.env"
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

echo "==> Setting up CI deploy access for the penscan user..."
SSH_KEY_PATH="/home/$APP_USER/.ssh/id_ed25519_deploy"
if [ ! -f "$SSH_KEY_PATH" ]; then
  sudo -u "$APP_USER" mkdir -p "/home/$APP_USER/.ssh"
  sudo -u "$APP_USER" ssh-keygen -t ed25519 -N "" -C "github-actions-deploy" -f "$SSH_KEY_PATH"
  sudo -u "$APP_USER" bash -c "cat '$SSH_KEY_PATH.pub' >> /home/$APP_USER/.ssh/authorized_keys"
  sudo -u "$APP_USER" chmod 600 "/home/$APP_USER/.ssh/authorized_keys"
fi
# GitHub Actions needs to run `systemctl restart penscan-backend` without a
# password — narrowed to exactly that one command, nothing else, so a
# compromised deploy key can restart the service and nothing more.
cat > /etc/sudoers.d/penscan-deploy <<EOF
$APP_USER ALL=(root) NOPASSWD: /usr/bin/systemctl restart penscan-backend
EOF
chmod 440 /etc/sudoers.d/penscan-deploy
visudo -cf /etc/sudoers.d/penscan-deploy

echo "==> Done."
echo "Check status with:"
echo "  systemctl status penscan-backend"
echo "  systemctl status caddy"
echo "  docker ps"
echo "  tail -f /var/log/penscan/backend.log"
echo "  tail -f /var/log/caddy/penscan.log"
echo "Visit: https://$(grep -m1 -oE '^[a-zA-Z0-9.-]+' "$APP_DIR/deploy/Caddyfile")"
echo
echo "==> One-time: add these 3 GitHub Actions secrets (repo Settings →"
echo "    Secrets and variables → Actions) so pushes to 'production' auto-deploy:"
echo "      PROD_HOST     = $(curl -s -4 ifconfig.me || echo '<this VM'"'"'s public IP>')"
echo "      PROD_SSH_USER = $APP_USER"
echo "      PROD_SSH_KEY  = the private key printed below (paste it whole, including the BEGIN/END lines)"
echo
cat "$SSH_KEY_PATH"

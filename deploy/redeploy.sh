#!/usr/bin/env bash
# Pulls the latest `production` branch and restarts the backend. This is
# the "day 2" counterpart to setup.sh's first-time install — it assumes
# setup.sh has already run once (Docker/Caddy/Python/Node installed, the
# systemd unit and sudoers rule in place, .env already written).
#
# Runs as the `penscan` user — no sudo needed except the one narrowed
# `systemctl restart` rule setup.sh granted it. Called by:
#   - .github/workflows/deploy.yml, over SSH as `penscan`, on every push
#     to the `production` branch.
#   - You, by hand, for anything that isn't a plain code change (a new
#     .env variable, a Caddyfile edit, a new lab infra container) —
#     those still need a manual step, noted below.

set -euo pipefail
cd /opt/penscan

echo "==> Pulling production..."
git fetch origin production
git reset --hard origin/production

echo "==> Python dependencies..."
.venv/bin/pip install --quiet -r requirements.txt

echo "==> Frontend build..."
(cd frontend && npm ci --silent && npm run build --silent)

echo "==> Restarting backend..."
sudo systemctl restart penscan-backend

echo "==> Done ($(git rev-parse --short HEAD))."
echo "Not handled by this script — do these by hand when they change:"
echo "  - .env itself (new variables, rotated secrets)"
echo "  - deploy/Caddyfile (needs: sudo cp deploy/Caddyfile /etc/caddy/Caddyfile && sudo systemctl reload caddy)"
echo "  - docker/docker-compose.yml / deploy/docker-compose.prod.yml (new or changed containers)"

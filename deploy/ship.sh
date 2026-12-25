#!/usr/bin/env bash
# Run this from your own machine (not the VM) when you want whatever's
# on `main` right now to go live. It does the merge-and-push dance from
# deploy/README.md in one step, then leaves you back on `main`.
#
# Usage: bash deploy/ship.sh
#
# This is the only thing that triggers a deploy — pushing to `main`
# itself never does (see .github/workflows/deploy.yml). Everyday
# commits/pushes to `main` are unaffected by this script's existence.

set -euo pipefail

if [ -n "$(git status --porcelain)" ]; then
  echo "Working tree isn't clean — commit or stash first." >&2
  exit 1
fi

CURRENT_BRANCH="$(git rev-parse --abbrev-ref HEAD)"
if [ "$CURRENT_BRANCH" != "main" ]; then
  echo "You're on '$CURRENT_BRANCH', not 'main'. Switch to main first — ship.sh always ships main's current state." >&2
  exit 1
fi

git fetch origin
git checkout -B production origin/production 2>/dev/null || git checkout -b production
git merge --no-edit main
git push origin production
git checkout main

echo "==> Pushed. GitHub Actions will deploy it — watch: gh run watch (or the repo's Actions tab)."

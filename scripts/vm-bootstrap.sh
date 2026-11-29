#!/usr/bin/env bash
# One-time setup on the GCP VM, run from the repo root: bash scripts/vm-bootstrap.sh
# Installs Docker + Compose v2 from Ubuntu's repos, adds persistent 2 GB swap, prepares the
# evidence folders, and fills the three required secrets in .env if they are empty.
set -euo pipefail

cd "$(dirname "$0")/.."

# 1. Docker Engine + Compose v2 (Ubuntu 24.04 packages; no curl | sh)
if ! command -v docker >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y docker.io docker-compose-v2
  sudo systemctl enable --now docker
fi
sudo docker compose version

# 2. Persistent 2 GB swap for the 4 GB e2-medium (Chromium + Postgres)
if ! swapon --show | grep -q /swapfile; then
  sudo fallocate -l 2G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile
  sudo swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
fi

# 3. Evidence folders. The web/classifier containers (uid 1000) and the Playwright verifier
#    (pwuser) have different uids and all need to write or delete here; Docker would otherwise
#    create the bind-mount folder as root and every screenshot write would fail.
mkdir -p data/evidence/screenshots data/evidence/html data/evidence/manual backups
chmod -R a+rwX data

# 4. .env with the secrets compose requires
[ -f .env ] || cp .env.example .env
fill_secret() {
  local key="$1"
  if grep -qE "^${key}=.+" .env; then
    return
  fi
  local value
  value="$(openssl rand -hex 24)"
  if grep -qE "^${key}=" .env; then
    sed -i "s|^${key}=.*|${key}=${value}|" .env
  else
    echo "${key}=${value}" >> .env
  fi
  echo "generated ${key}"
}
fill_secret POSTGRES_PASSWORD
fill_secret RADAR_VERIFIER_DB_PASSWORD
fill_secret RADAR_INTERNAL_TOKEN
chmod 600 .env

echo
echo "Done. Add your API keys to .env (RADAR_DEEPSEEK_API_KEY, RADAR_GEMINI_API_KEY,"
echo "RADAR_BRAVE_API_KEY, ...), then start everything with:"
echo "  sudo docker compose up -d --build"
echo "  sudo docker compose logs migrate   # should end with 'radar_verifier role applied'"

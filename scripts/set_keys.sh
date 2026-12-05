#!/usr/bin/env bash
# Prompt for each BlueDesk key without echoing it and save it to .env (git-ignored).
# Press Enter to skip a key; an existing value is kept unless you type a new one.
set -euo pipefail
cd "$(dirname "$0")/.."
touch .env
chmod 600 .env

keys=(
  AGENTVERSE_API_KEY
  RENDER_API_KEY
  GITHUB_TOKEN
  VIRUSTOTAL_API_KEY
  URLSCAN_API_KEY
  ABUSEIPDB_API_KEY
  OTX_API_KEY
  ABUSECH_AUTH_KEY
  GOOGLE_SAFE_BROWSING_KEY
  ASI_ONE_API_KEY
)

for key in "${keys[@]}"; do
  current=""
  grep -q "^${key}=." .env && current=" (already set, Enter keeps it)"
  printf '%s%s: ' "$key" "$current"
  IFS= read -rs value
  printf '\n'
  [ -z "$value" ] && continue
  grep -v "^${key}=" .env > .env.tmp || true
  printf '%s=%s\n' "$key" "$value" >> .env.tmp
  mv .env.tmp .env
  chmod 600 .env
done

echo "Saved to $(pwd)/.env. Keys set:"
sed -n 's/^\([A-Z_]*\)=.\{1,\}$/  \1/p' .env

#!/bin/sh
# Writes .env with fresh random secrets. Refuses to replace an existing one.
set -eu
cd "$(dirname "$0")/.."
[ ! -e .env ] || { echo ".env already exists; not touching it" >&2; exit 1; }
umask 077
hex() { openssl rand -hex 32; }
cat > .env <<EOF
LW_DOMAIN=${1:-localhost}
LW_OWNER_DB_PASSWORD=$(hex)
LW_APP_DB_PASSWORD=$(hex)
LW_KEY_PEPPER=$(hex)
LW_SIGNING_KEY=$(openssl rand -base64 32)
EOF
echo "wrote .env - back it up: losing LW_KEY_PEPPER invalidates every API key"

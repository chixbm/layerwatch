#!/bin/sh
# Install on a server: ./deploy/setup.sh detect.example.com "Customer name"
# Needs Docker, ports 80 and 443 open, and the domain already pointing at this server.
set -eu
cd "$(dirname "$0")/.."
[ $# -eq 2 ] || { echo "usage: $0 <domain> <customer name>" >&2; exit 2; }
docker compose version >/dev/null 2>&1 || { echo "Docker with Compose is needed: https://docs.docker.com/engine/install/" >&2; exit 1; }
[ -e .env ] || sh deploy/init-secrets.sh "$1"
docker compose up -d --build --wait db api worker caddy
echo
docker compose exec -T api layerwatch create-tenant --console "$2"
echo "Open https://$1 and sign in with the console_key above."
echo "Add another customer later with: docker compose exec api layerwatch create-tenant --console \"Name\""

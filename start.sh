#!/bin/sh
# Run Layerwatch on this computer. Options: --new-key  --port 8001
set -eu
cd "$(dirname "$0")"
if ! cmp -s requirements.lock .venv/installed.lock; then
  py=""
  for candidate in python3.12 python3.13 python3.14 python3; do
    if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 12))' 2>/dev/null; then py=$candidate; break; fi
  done
  [ -n "$py" ] || { echo "Python 3.12 or newer is needed: https://www.python.org/downloads/" >&2; exit 1; }
  "$py" -c 'import ensurepip, venv' 2>/dev/null || {
    echo "One part of Python is missing. On Ubuntu or Debian run: sudo apt install python3-venv" >&2; exit 1; }
  echo "Installing. This takes a minute or two and happens only once."
  [ -x .venv/bin/python ] || "$py" -m venv .venv
  .venv/bin/python -m pip install --quiet --disable-pip-version-check -c requirements.lock .
  cp requirements.lock .venv/installed.lock
fi
PYTHONPATH="$PWD/src" exec .venv/bin/python -m layerwatch start "$@"

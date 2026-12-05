#!/usr/bin/env bash
# SecureCharge showcase: red-team console for the attacker laptop (macOS/Linux). Lab use only.
#   ./start-attacker.sh [--legacy ws://HOST:9100 --secure wss://HOST:9000]
set -euo pipefail
cd "$(dirname "$0")"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11 or newer is required"; exit 1; }
[ -x .venv/bin/python ] || python3 -m venv .venv
.venv/bin/python -m pip install --quiet --disable-pip-version-check -r requirements.txt
(sleep 4; (command -v xdg-open >/dev/null && xdg-open http://127.0.0.1:8666) || open http://127.0.0.1:8666) >/dev/null 2>&1 &
exec .venv/bin/python -m showcase.attacker_console "$@"

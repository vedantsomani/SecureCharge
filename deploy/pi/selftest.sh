#!/usr/bin/env bash
# Check an installed SecureCharge deployment end to end.
#   sudo /opt/securecharge/deploy/pi/selftest.sh
set -euo pipefail

ENV_FILE=/etc/securecharge/securecharge.env
[ "$(id -u)" -eq 0 ] || { echo "run with sudo (the charger key is readable only by the service account)" >&2; exit 1; }
[ -f "$ENV_FILE" ] || { echo "$ENV_FILE not found; run deploy/pi/install.sh first" >&2; exit 1; }
set -a
# shellcheck source=/dev/null
. "$ENV_FILE"
set +a

cd /opt/securecharge
exec runuser -u securecharge -- env PYTHONDONTWRITEBYTECODE=1 /opt/securecharge/.venv/bin/python -m securecharge selftest \
    --keys "$SC_KEYS" --charger "$SC_CHARGER" \
    --backend "$SC_UPSTREAM" --gateway "ws://127.0.0.1:$SC_GATEWAY_PORT" \
    --ca "$SC_CA" --client-cert "$SC_GATEWAY_CERT" --client-key "$SC_GATEWAY_KEY"

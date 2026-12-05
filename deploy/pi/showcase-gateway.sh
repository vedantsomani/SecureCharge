#!/usr/bin/env bash
# Give this Pi the charger role for a split demo: charger simulator + retrofit gateway here,
# CSMS backend and dashboard on a laptop (docs/SHOWCASE.md, docs/RASPBERRY_PI.md section 7).
#
#   sudo bash deploy/pi/showcase-gateway.sh wss://LAPTOP_IP:9000 DIR [--gpio]
#
# DIR holds keys.json, ca.pem, gateway.pem and gateway-key.pem issued on the laptop
# (scripts/showcase.ps1 provision copies them). The CA and backend private keys never come here.
# The previous configuration is backed up in /root/securecharge-backup before anything changes.
set -euo pipefail

UPSTREAM="${1:-}"
FROM="${2:-}"
[ -n "$UPSTREAM" ] && [ -d "$FROM" ] || { echo "usage: sudo bash $0 wss://LAPTOP_IP:9000 DIR [--gpio]" >&2; exit 2; }
shift 2
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }

APP=/opt/securecharge
CONF=/etc/securecharge
PKI=$CONF/pki
STATE=/var/lib/securecharge
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STAMP=$(date +%Y%m%d%H%M%S)

for file in keys.json ca.pem gateway.pem gateway-key.pem; do
    [ -f "$FROM/$file" ] || { echo "missing $FROM/$file" >&2; exit 1; }
done
for file in ca-key.pem backend-key.pem; do
    [ ! -e "$FROM/$file" ] || { echo "refusing: $file must stay on the laptop" >&2; exit 1; }
done
LAPTOP="$(printf '%s' "$UPSTREAM" | sed -E 's#^wss://([^:/]+).*#\1#')"
resolved=0
for _ in 1 2 3 4 5 6; do  # mDNS over Wi-Fi occasionally drops a query
    if getent ahostsv4 "$LAPTOP" >/dev/null; then resolved=1; break; fi
    sleep 2
done
[ "$resolved" = 1 ] || {
    echo "this Pi cannot resolve $LAPTOP; nothing was changed. Use the laptop IP instead (-LaptopHost)." >&2
    exit 1
}

echo "==> Stopping SecureCharge services"
systemctl stop securecharge-gateway securecharge-backend securecharge-dashboard 2>/dev/null || true

if [ -d "$CONF" ]; then
    install -d -m 0700 /root/securecharge-backup
    tar -czf "/root/securecharge-backup/etc-securecharge-$STAMP.tar.gz" -C / etc/securecharge
    echo "previous configuration saved to /root/securecharge-backup/etc-securecharge-$STAMP.tar.gz"
fi

# The custody journal is authenticated with the charger key. A new key starts a new journal;
# the old journal and databases are archived, never deleted.
if [ -f "$CONF/keys.json" ] && ! cmp -s "$FROM/keys.json" "$CONF/keys.json"; then
    shopt -s nullglob
    old=("$STATE"/blackbox.sqlite* "$STATE"/backend.sqlite* "$STATE"/anchor-*.json)
    if [ "${#old[@]}" -gt 0 ]; then
        install -d -m 0700 "$STATE/archive-$STAMP"
        mv "${old[@]}" "$STATE/archive-$STAMP/"
        echo "previous journal and databases archived in $STATE/archive-$STAMP"
    fi
fi

echo "==> Installing the laptop-issued charger key and gateway certificate"
rm -rf "$PKI"
install -d -m 0750 "$CONF" "$PKI"
install -m 0640 "$FROM/keys.json" "$CONF/keys.json"
for file in ca.pem gateway.pem gateway-key.pem; do
    install -m 0640 "$FROM/$file" "$PKI/$file"
done

bash "$SRC/deploy/pi/install.sh" --mode gateway --upstream "$UPSTREAM" --no-dashboard "$@"

echo
echo "==> Installing the showcase charger screen (port 8080)"
printf 'SC_KIOSK_LEGACY_URL=ws://%s:9100\nSC_KIOSK_OPERATOR_URL=http://%s:8503\n' "$LAPTOP" "$LAPTOP" >"$CONF/kiosk.env"
chown root:securecharge "$CONF/kiosk.env"
chmod 0640 "$CONF/kiosk.env"
install -m 0644 "$APP/deploy/securecharge-kiosk.service" /etc/systemd/system/securecharge-kiosk.service
systemctl daemon-reload
systemctl enable --quiet securecharge-kiosk.service
systemctl restart securecharge-kiosk.service

echo
echo "==> Self-test against the laptop backend"
for _ in $(seq 1 15); do  # systemd reports "active" before the gateway has bound its port
    (exec 3<>/dev/tcp/127.0.0.1/9001) 2>/dev/null && break
    sleep 1
done
if "$APP/deploy/pi/selftest.sh"; then
    echo
    echo "Charger ready."
    echo "  Charger screen:  http://$(hostname -I | awk '{print $1}'):8080   (also http://$(hostname).local:8080)"
    echo "  Scripted session: cd $APP && .venv/bin/python -m securecharge charger-demo --pause-before-stop 20"
else
    echo "Self-test failed. Is the laptop backend running (scripts/showcase.ps1 server) and is $UPSTREAM reachable?" >&2
    exit 1
fi

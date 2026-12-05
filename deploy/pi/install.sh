#!/usr/bin/env bash
# SecureCharge installer for a Raspberry Pi 4 running Raspberry Pi OS (64-bit, Bookworm or later).
#
#   sudo deploy/pi/install.sh                       # gateway + backend + dashboard on this Pi
#   sudo deploy/pi/install.sh --gpio               # ...and drive the status LEDs
#   sudo deploy/pi/install.sh --mode gateway --upstream wss://laptop.local:9000
#
# Safe to re-run: keys, certificates and databases are kept; code, venv and units are refreshed.
set -euo pipefail

MODE=standalone
UPSTREAM=""
CHARGER=CP-01
GPIO=0
DASHBOARD=1
DASHBOARD_ADDRESS=0.0.0.0
CERT_DAYS=180
RENEW=0

APP=/opt/securecharge
CONF=/etc/securecharge
PKI=$CONF/pki
STATE=/var/lib/securecharge
SVC_USER=securecharge
CA_DIR=/root/securecharge-lab-ca
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

usage() {
    cat <<'EOF'
Usage: sudo deploy/pi/install.sh [options]

  --mode standalone|gateway   standalone (default): gateway, backend and dashboard all on this Pi
                              gateway: only the gateway; the backend runs elsewhere (--upstream)
  --upstream wss://HOST:9000  backend address for --mode gateway
  --charger ID                charger identity (default CP-01)
  --gpio                      drive status LEDs: green GPIO17, red GPIO27, amber GPIO22
  --no-dashboard              do not install the dashboard service
  --dashboard-address ADDR    dashboard bind address (default 0.0.0.0; use 127.0.0.1 on untrusted networks)
  --cert-days N               lab certificate lifetime in days (default 180, max 365)
  --renew-certs               replace the lab certificates (standalone mode)
EOF
}

die() { echo "error: $*" >&2; exit 1; }
log() { printf '\n==> %s\n' "$*"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --mode) MODE="${2:?--mode needs a value}"; shift 2 ;;
        --upstream) UPSTREAM="${2:?--upstream needs a value}"; shift 2 ;;
        --charger) CHARGER="${2:?--charger needs a value}"; shift 2 ;;
        --gpio) GPIO=1; shift ;;
        --no-dashboard) DASHBOARD=0; shift ;;
        --dashboard-address) DASHBOARD_ADDRESS="${2:?--dashboard-address needs a value}"; shift 2 ;;
        --cert-days) CERT_DAYS="${2:?--cert-days needs a value}"; shift 2 ;;
        --renew-certs) RENEW=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "run with sudo"
case "$MODE" in standalone|gateway) ;; *) die "--mode must be standalone or gateway" ;; esac
[[ "$CHARGER" =~ ^[A-Za-z0-9_.-]{1,40}$ ]] || die "invalid charger identity: $CHARGER"
[[ "$CERT_DAYS" =~ ^[0-9]+$ ]] && [ "$CERT_DAYS" -ge 1 ] && [ "$CERT_DAYS" -le 365 ] || die "--cert-days must be 1-365"
if [ "$MODE" = gateway ]; then
    [[ "$UPSTREAM" =~ ^wss://[A-Za-z0-9.-]+(:[0-9]+)?/?$ ]] || die "--mode gateway needs --upstream wss://HOST:PORT"
    UPSTREAM="${UPSTREAM%/}"
else
    [ -z "$UPSTREAM" ] || die "--upstream only applies to --mode gateway"
    UPSTREAM=wss://localhost:9000
fi
if ! grep -qs "Raspberry Pi" /proc/device-tree/model; then
    echo "warning: no Raspberry Pi board detected; continuing (GPIO and Pi measurements will not work)" >&2
    [ "$GPIO" = 0 ] || die "--gpio requires a Raspberry Pi"
fi
command -v systemctl >/dev/null || die "systemd is required"

log "Installing system packages"
PACKAGES=(python3 python3-venv python3-pip rsync sqlite3)
[ "$GPIO" = 0 ] || PACKAGES+=(python3-gpiozero python3-lgpio)
apt-get update
apt-get install -y "${PACKAGES[@]}"
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "Python 3.11 or later is required"

log "Creating service account $SVC_USER"
if ! id "$SVC_USER" >/dev/null 2>&1; then
    useradd --system --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
fi
if [ "$GPIO" = 1 ]; then
    getent group gpio >/dev/null || die "the gpio group is missing; is this Raspberry Pi OS?"
    usermod -aG gpio "$SVC_USER"
fi

log "Copying SecureCharge to $APP"
install -d -m 0755 "$APP"
if [ "$SRC" != "$APP" ]; then
    rsync -a --delete \
        --exclude '.git/' --exclude '.venv/' --exclude 'secrets/' --exclude 'state/' \
        --exclude '__pycache__/' --exclude '.pytest_cache/' --exclude '.hypothesis/' --exclude '.ruff_cache/' \
        --exclude '*.sqlite*' --exclude '*.pem' --exclude '*.keys.json' --exclude 'artifacts/archive/' \
        "$SRC/" "$APP/"
fi
chown -R root:root "$APP"
chmod 0755 "$APP/deploy/pi/"*.sh

log "Creating Python environment (this takes a while on first install)"
VENV_FLAGS=()
[ "$GPIO" = 0 ] || VENV_FLAGS+=(--system-site-packages)  # gpiozero/lgpio come from apt
if [ ! -x "$APP/.venv/bin/python" ]; then
    python3 -m venv "${VENV_FLAGS[@]}" "$APP/.venv"
elif [ "$GPIO" = 1 ]; then
    sed -i 's/^include-system-site-packages = false/include-system-site-packages = true/' "$APP/.venv/pyvenv.cfg"
fi
PY="$APP/.venv/bin/python"
export PYTHONDONTWRITEBYTECODE=1
"$PY" -m pip install --quiet --upgrade pip
"$PY" -m pip install --quiet -r "$APP/requirements.txt" "cryptography>=46,<49"
cd "$APP"

log "Provisioning keys and certificates in $CONF"
install -d -m 0750 -o root -g "$SVC_USER" "$CONF"
if [ ! -f "$CONF/keys.json" ]; then
    "$PY" -m securecharge keygen --out "$CONF/keys.json" --charger "$CHARGER" --kid "$(echo "$CHARGER" | tr 'A-Z' 'a-z')-v1"
    NEW_KEYS=1
else
    NEW_KEYS=0
    echo "keeping existing $CONF/keys.json"
fi
if [ "$MODE" = standalone ]; then
    if [ "$RENEW" = 1 ] && [ -d "$PKI" ]; then
        mv "$PKI" "$PKI.retired-$(date +%Y%m%d%H%M%S)"
    fi
    if [ ! -d "$PKI" ]; then
        "$PY" -m securecharge lab-pki --out "$PKI" --charger "$CHARGER" --hostname localhost --days "$CERT_DAYS"
        # The services never need the CA private key; keep it out of their reach.
        install -d -m 0700 "$CA_DIR"
        mv "$PKI/ca-key.pem" "$CA_DIR/ca-key-$(date +%Y%m%d%H%M%S).pem"
    else
        echo "keeping existing certificates in $PKI (use --renew-certs to replace them)"
    fi
else
    for file in ca.pem gateway.pem gateway-key.pem; do
        [ -f "$PKI/$file" ] || die "gateway mode needs $PKI/$file from the backend's lab PKI (see docs/RASPBERRY_PI.md)"
    done
    [ ! -f "$PKI/ca-key.pem" ] || die "remove $PKI/ca-key.pem: the CA private key must not be stored on the Pi"
fi
chown -R root:"$SVC_USER" "$CONF"
find "$CONF" -type d -exec chmod 0750 {} +
find "$CONF" -type f -exec chmod 0640 {} +

if [ "$GPIO" = 1 ] && [ "$MODE" = standalone ]; then
    BACKEND_INDICATOR=ok=17,alert=27
    GATEWAY_INDICATOR=wait=22
elif [ "$GPIO" = 1 ]; then
    BACKEND_INDICATOR=
    GATEWAY_INDICATOR=ok=17,alert=27,wait=22
else
    BACKEND_INDICATOR=
    GATEWAY_INDICATOR=
fi

ENV_FILE=$CONF/securecharge.env
[ ! -f "$ENV_FILE" ] || cp -p "$ENV_FILE" "$ENV_FILE.bak"
cat >"$ENV_FILE" <<EOF
# Written by deploy/pi/install.sh on $(date -u +%Y-%m-%dT%H:%M:%SZ). Re-run the installer to change it.
SC_MODE=$MODE
SC_CHARGER=$CHARGER
SC_KEYS=$CONF/keys.json
SC_CA=$PKI/ca.pem
SC_BACKEND_CERT=$PKI/backend.pem
SC_BACKEND_KEY=$PKI/backend-key.pem
SC_GATEWAY_CERT=$PKI/gateway.pem
SC_GATEWAY_KEY=$PKI/gateway-key.pem
SC_BACKEND_HOST=127.0.0.1
SC_BACKEND_PORT=9000
SC_UPSTREAM=$UPSTREAM
SC_GATEWAY_PORT=9001
SC_BACKEND_INDICATOR=$BACKEND_INDICATOR
SC_GATEWAY_INDICATOR=$GATEWAY_INDICATOR
SC_DASHBOARD_ADDRESS=$DASHBOARD_ADDRESS
SC_DASHBOARD_PORT=8501
SECURECHARGE_LIVE_DB=$STATE/backend.sqlite
EOF
chown root:"$SVC_USER" "$ENV_FILE"
chmod 0640 "$ENV_FILE"

log "Installing systemd services"
ENABLE=(securecharge-gateway.service)
DISABLE=()
if [ "$MODE" = standalone ]; then ENABLE=(securecharge-backend.service "${ENABLE[@]}"); else DISABLE+=(securecharge-backend.service); fi
if [ "$DASHBOARD" = 1 ]; then ENABLE+=(securecharge-dashboard.service); else DISABLE+=(securecharge-dashboard.service); fi
for unit in "${DISABLE[@]}"; do
    systemctl disable --now "$unit" 2>/dev/null || true
    rm -f "/etc/systemd/system/$unit"
done
for unit in "${ENABLE[@]}"; do
    install -m 0644 "$APP/deploy/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable "${ENABLE[@]}"
systemctl restart "${ENABLE[@]}"

log "Waiting for services"
for _ in $(seq 1 20); do
    if systemctl is-active --quiet "${ENABLE[@]}"; then break; fi
    sleep 1
done
FAILED=0
for unit in "${ENABLE[@]}"; do
    if systemctl is-active --quiet "$unit"; then
        echo "  running  $unit"
    else
        echo "  FAILED   $unit   (see: journalctl -u $unit -n 50)"
        FAILED=1
    fi
done

if [ "$GPIO" = 1 ]; then
    echo "Status LEDs: backend '${BACKEND_INDICATOR:-none}', gateway '${GATEWAY_INDICATOR:-none}'"
fi

if [ "$FAILED" = 0 ] && [ "$MODE" = standalone ]; then
    log "Running the deployment self-test"
    sleep 2
    "$APP/deploy/pi/selftest.sh" || echo "warning: self-test failed; check the service logs" >&2
fi

ADDRESS="$(hostname -I 2>/dev/null | awk '{print $1}')"
log "Done"
if [ "$DASHBOARD" = 1 ]; then
    echo "Dashboard:   http://${ADDRESS:-$(hostname)}:8501   (also http://$(hostname).local:8501)"
fi
echo "Self-test:   sudo $APP/deploy/pi/selftest.sh"
echo "Charger sim: cd $APP && .venv/bin/python -m securecharge charger-demo --pause-before-stop 20"
echo "Logs:        journalctl -u 'securecharge-*' -f"
if [ "$MODE" = gateway ] && [ "$NEW_KEYS" = 1 ]; then
    echo
    echo "A new charger key was created. Copy $CONF/keys.json to the backend over a protected channel"
    echo "(for example scp) and start the backend with --keys pointing at it before running the self-test."
fi
exit "$FAILED"

#!/usr/bin/env bash
# Remove the SecureCharge services and code from this Pi.
#   sudo deploy/pi/uninstall.sh           # keeps keys, certificates and databases
#   sudo deploy/pi/uninstall.sh --purge   # also deletes them and the service account
set -euo pipefail

PURGE=0
[ "${1:-}" != "--purge" ] || PURGE=1
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }

for unit in securecharge-dashboard.service securecharge-gateway.service securecharge-backend.service; do
    systemctl disable --now "$unit" 2>/dev/null || true
    rm -f "/etc/systemd/system/$unit"
done
systemctl daemon-reload
rm -rf /opt/securecharge

if [ "$PURGE" = 1 ]; then
    rm -rf /etc/securecharge /var/lib/securecharge /var/lib/securecharge-dashboard /root/securecharge-lab-ca
    userdel securecharge 2>/dev/null || true
    echo "SecureCharge removed, including keys, certificates, databases and the service account."
else
    echo "SecureCharge services and code removed."
    echo "Kept: /etc/securecharge (keys, certificates) and /var/lib/securecharge (bills, custody journal)."
    echo "Export an anchor or archive them before running again with --purge."
fi

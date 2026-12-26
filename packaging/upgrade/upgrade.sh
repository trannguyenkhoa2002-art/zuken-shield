#!/bin/bash
# Owner-run upgrade of an installed shield-monitor:  sudo ./upgrade.sh
# Verifies the package, sets unregistered earlier backups aside (nothing is
# deleted), then installs. preinst makes the verified database copy.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
DEB="$(ls shield-monitor_*_amd64.deb)"
[ "$(id -u)" = 0 ] || { echo "Chạy bằng sudo / run with: sudo ./upgrade.sh" >&2; exit 1; }
[ "$(wc -l <<<"$DEB")" = 1 ] || { echo "Cần đúng một file .deb trong thư mục này" >&2; exit 1; }
grep -F "  $DEB" SHA256SUMS | sha256sum -c -
TOOL_DIR="$(mktemp -d)"; trap 'rm -rf "$TOOL_DIR"' EXIT
dpkg-deb --control "$DEB" "$TOOL_DIR/control"
if [ -n "$(dpkg --audit)" ]; then
    echo "==> Lần cài trước bị ngắt, đang hoàn tất / finishing an interrupted installation"
    dpkg --configure -a
fi
python3 -I "$TOOL_DIR/control/shield-upgrade" prepare
python3 -I "$TOOL_DIR/control/shield-upgrade" check
# apt's sandbox user cannot read a home directory; give it a readable copy.
install -m 644 "$DEB" "$TOOL_DIR/$DEB"; chmod 755 "$TOOL_DIR"
apt-get install -y "$TOOL_DIR/$DEB"
systemctl --no-pager is-active shield-agent shield-privileged shield-guardian.timer
echo "==> Xong / done: $(dpkg-query -W -f '${Package} ${Version}' shield-monitor)"

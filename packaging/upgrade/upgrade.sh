#!/bin/bash
# Owner-run upgrade of an installed shield-monitor:  sudo ./upgrade.sh
# Verifies the package, sets unregistered earlier backups aside (nothing is
# deleted), then installs. preinst makes the verified database copy.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
DEB="$(ls shield-monitor_*_amd64.deb)"
[ "$(id -u)" = 0 ] || { echo "Chạy bằng sudo / run with: sudo ./upgrade.sh" >&2; exit 1; }
[ "$(wc -l <<<"$DEB")" = 1 ] || { echo "Cần đúng một file .deb trong thư mục này" >&2; exit 1; }
TOOL_DIR="$(mktemp -d)"; trap 'rm -rf "$TOOL_DIR"' EXIT
# Verify and use one root-owned copy: the file in this folder could be replaced
# between the check and its use. SHA256SUMS detects damage; to detect replacement,
# compare the printed value with one you received separately.
install -m 644 "$DEB" SHA256SUMS "$TOOL_DIR/"
cd "$TOOL_DIR"
grep -F "  $DEB" SHA256SUMS | sha256sum -c -
sha256sum "$DEB"
dpkg-deb --control "$DEB" "$TOOL_DIR/control"
if [ -n "$(dpkg --audit)" ]; then
    echo "==> Lần cài trước bị ngắt, đang hoàn tất / finishing an interrupted installation"
    # A broken earlier package may be unable to finish; the install below replaces it.
    dpkg --configure -a || true
fi
python3 -I "$TOOL_DIR/control/shield-upgrade" prepare
python3 -I "$TOOL_DIR/control/shield-upgrade" check
chmod 755 "$TOOL_DIR"      # apt's sandbox user reads the package
# After an interrupted run apt may still hold its lock for a while.
apt-get -o DPkg::Lock::Timeout=300 install -y "$TOOL_DIR/$DEB"
systemctl --no-pager is-active shield-agent shield-privileged shield-guardian.timer
echo "==> Xong / done: $(dpkg-query -W -f '${Package} ${Version}' shield-monitor)"

#!/bin/bash
# Owner-run upgrade of an installed shield-monitor:  sudo ./upgrade.sh
# Verifies the package, sets unregistered earlier backups aside (nothing is
# deleted), then installs. preinst makes the verified database copy.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
DEB="$(ls shield-monitor_*_amd64.deb)"
[ "$(id -u)" = 0 ] || { echo "Chạy bằng sudo / run with: sudo ./upgrade.sh" >&2; exit 1; }
[ "$(wc -l <<<"$DEB")" = 1 ] || { echo "Cần đúng một file .deb trong thư mục này" >&2; exit 1; }
WAL=/var/lib/shield/shield.db-wal
GUARDIAN_STOPPED=
TOOL_DIR="$(mktemp -d)"
finish() {
    rm -rf "$TOOL_DIR"
    [ -n "$GUARDIAN_STOPPED" ] || return 0
    # Not upgraded: watch the installed release again, unless that would keep a huge WAL alive.
    if [ "$(stat -c %s "$WAL" 2>/dev/null || echo 0)" -lt 4294967296 ]; then
        systemctl start shield-guardian.timer || true
    else
        echo "!!  shield-guardian vẫn dừng vì file WAL còn quá lớn. ĐỪNG khởi động lại shield-agent hay máy." >&2
        echo "!!  shield-guardian stays stopped: the WAL is still huge. Do NOT restart shield-agent or the computer." >&2
    fi
}
trap finish EXIT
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
if [ -e "$WAL" ] && [ -d /run/systemd/system ]; then
    # The guardian of 3.0.0a11 reads the whole database without a pause and keeps the WAL from shrinking.
    GUARDIAN_STOPPED=1
    systemctl stop shield-guardian.timer shield-guardian.service 2>/dev/null || true
    python3 -I "$TOOL_DIR/control/shield-upgrade" settle
fi
python3 -I "$TOOL_DIR/control/shield-upgrade" prepare
python3 -I "$TOOL_DIR/control/shield-upgrade" check
chmod 755 "$TOOL_DIR"      # apt's sandbox user reads the package
# After an interrupted run apt may still hold its lock for a while.
apt-get -o DPkg::Lock::Timeout=300 install -y "$TOOL_DIR/$DEB"
if [ -d /run/systemd/system ]; then
    # apt does nothing when this very version was already configured above: start it here.
    systemctl start shield-guardian.timer
    GUARDIAN_STOPPED=
    for unit in shield-agent.service shield-privileged.service shield-guardian.timer; do
        state="$(systemctl is-active "$unit" || true)"
        echo "$unit: $state"
        [ "$state" = active ] || { echo "!!  $unit không chạy / is not running: sudo systemctl status $unit" >&2; exit 1; }
    done
fi
echo "==> Xong / done: $(dpkg-query -W -f '${Package} ${Version}' shield-monitor)"

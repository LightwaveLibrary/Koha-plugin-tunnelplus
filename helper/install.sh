#!/bin/sh
# Koha TunnelPlus: one-time server setup, run as root.
#
#   sudo ./install.sh --instance library          enable TunnelPlus for one Koha instance
#   sudo ./install.sh --instance library --remove remove it again (same as deleting the plugin)
#
# What it does, and nothing more:
#   1. Installs wireguard-tools if missing.
#   2. Installs the helper as /usr/local/sbin/tunnelplus-helper (root-owned).
#   3. Adds /etc/sudoers.d/tunnelplus-<instance>, letting only <instance>-koha run that helper.
#   4. Registers the instance in /etc/tunnelplus/instances/.
#   5. Adds a one-minute timer that records VPN connections for the access log.
#   6. Records in /etc/tunnelplus/state.json what it added (packages, folders), so that deleting
#      the plugin, or --remove, puts the server back exactly as it was.
# Everything after this (ports, subnets, keys, devices) is done from the plugin in Koha.
# Run it again for each Koha instance that should get a VPN.
set -eu

HELPER_SRC="$(cd "$(dirname "$0")" && pwd)/tunnelplus-helper"
HELPER=/usr/local/sbin/tunnelplus-helper
ETC=/etc/tunnelplus

die() { echo "install.sh: $*" >&2; exit 1; }

INSTANCE=""
REMOVE=0
while [ $# -gt 0 ]; do
    case "$1" in
        --instance) INSTANCE="${2:-}"; shift 2 ;;
        --remove) REMOVE=1; shift ;;
        -h|--help) sed -n '2,15p' "$0"; exit 0 ;;
        *) die "unknown option $1 (try --help)" ;;
    esac
done

[ "$(id -u)" = 0 ] || die "run as root: sudo $0 --instance NAME"
echo "$INSTANCE" | grep -Eq '^[a-z0-9][a-z0-9_-]{0,62}$' || die "give a valid Koha instance name with --instance"
[ -d "/etc/koha/sites/$INSTANCE" ] || die "no Koha instance named $INSTANCE (looked in /etc/koha/sites)"
USER_NAME="$INSTANCE-koha"
id "$USER_NAME" >/dev/null 2>&1 || die "the instance user $USER_NAME does not exist"
SUDOERS="/etc/sudoers.d/tunnelplus-$INSTANCE"

if [ "$REMOVE" = 1 ]; then
    if [ -x "$HELPER" ] && [ -f "$ETC/instances/$INSTANCE.json" ]; then
        echo "{\"confirm\": \"$INSTANCE\"}" | "$HELPER" --instance "$INSTANCE" uninstall
        echo
    fi
    rm -f "$SUDOERS" "$ETC/instances/$INSTANCE.json"
    echo "TunnelPlus removed for $INSTANCE."
    exit 0
fi

[ -f "$HELPER_SRC" ] || die "can't find tunnelplus-helper next to this script"

command -v python3 >/dev/null 2>&1 || die "python3 is required (it is part of every standard Ubuntu install)"

# Checked before installing anything, because the wireguard-tools package creates /etc/wireguard.
CREATED_WG_DIR=0
[ -d /etc/wireguard ] || CREATED_WG_DIR=1

# wireguard-tools: the VPN. dnsmasq-base: the small DNS server that points the staff interface's
# name at the VPN address (the executable only, no system DNS service). nftables: the per-instance
# firewall rules. Only what's missing is installed, and only that is removed again later.
ADDED_PKG=""
MISSING=""
for pkg in wireguard-tools dnsmasq-base nftables; do
    dpkg -s "$pkg" >/dev/null 2>&1 || MISSING="$MISSING $pkg"
done
if [ -n "$MISSING" ]; then
    echo "Installing$MISSING..."
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get install -y $MISSING
    ADDED_PKG="${MISSING# }"
fi

install -m 0755 -o root -g root "$HELPER_SRC" "$HELPER"
install -d -m 0700 -o root -g root "$ETC" "$ETC/instances" /etc/wireguard

# Every minute, record VPN connections for the access log (removed with the last instance).
cat > /etc/systemd/system/tunnelplus-collect.service <<EOF
[Unit]
Description=Koha TunnelPlus: record VPN connections for the access log

[Service]
Type=oneshot
ExecStart=$HELPER --all collect
EOF
cat > /etc/systemd/system/tunnelplus-collect.timer <<EOF
[Unit]
Description=Koha TunnelPlus: record VPN connections every minute

[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
# The VPN's DNS server, one per VPN interface, started and stopped with it.
cat > "/etc/systemd/system/tunnelplus-dns@.service" <<EOF
[Unit]
Description=Koha TunnelPlus: DNS for VPN devices on %i
After=wg-quick@%i.service
BindsTo=wg-quick@%i.service

[Service]
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/tunnelplus/dns/%i.conf
Restart=on-failure
RestartSec=5

[Install]
WantedBy=wg-quick@%i.service
EOF
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable --now tunnelplus-collect.timer >/dev/null 2>&1 || echo "Warning: could not start tunnelplus-collect.timer" >&2
fi

# Remember what this script added. Merged, so a second instance doesn't forget the first's additions.
python3 -I - "$ETC/state.json" "$ADDED_PKG" "$CREATED_WG_DIR" <<'PY'
import json, os, sys
path, pkg, created = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
try:
    state = json.load(open(path))
except (OSError, ValueError):
    state = {"installed_packages": [], "created_wg_dir": False}
for p in pkg.split():
    if p not in state["installed_packages"]:
        state["installed_packages"].append(p)
state["created_wg_dir"] = state.get("created_wg_dir", False) or created
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(state, f, indent=2)
PY

REG="$ETC/instances/$INSTANCE.json"
if [ ! -f "$REG" ]; then
    printf '{\n  "enabled": true,\n  "enabled_at": %s\n}\n' "$(date +%s)" > "$REG"
    chmod 0600 "$REG"
fi

TMP=$(mktemp)
cat > "$TMP" <<EOF
# Koha TunnelPlus: lets the Koha instance $INSTANCE manage its own VPN through the helper.
# The helper checks which instance is calling and only touches that instance's interface.
$USER_NAME ALL=(root) NOPASSWD: $HELPER
EOF
if visudo -cqf "$TMP"; then
    install -m 0440 -o root -g root "$TMP" "$SUDOERS"
    rm -f "$TMP"
else
    rm -f "$TMP"
    die "the sudoers rule did not validate; nothing was changed in /etc/sudoers.d"
fi

# Check the whole path works the way the plugin will use it.
if sudo -n -u "$USER_NAME" sudo -n "$HELPER" version >/dev/null 2>&1; then
    echo "TunnelPlus is enabled for $INSTANCE."
else
    echo "Warning: $USER_NAME could not run the helper through sudo. Check $SUDOERS." >&2
fi
echo "Next: in Koha, open Administration > Plugins > Koha TunnelPlus > Configure,"
echo "fill in the server settings and press Set up server."

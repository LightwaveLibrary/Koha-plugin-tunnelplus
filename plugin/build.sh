#!/bin/sh
# Packages the Koha plugin as a .kpz (a zip of the Koha/ tree) in ../dist/.
set -eu
cd "$(dirname "$0")"
VERSION=$(sed -n "s/^our \$VERSION = '\(.*\)';/\1/p" Koha/Plugin/Pro/Koha/TunnelPlus.pm)
mkdir -p ../dist
OUT="../dist/koha-tunnelplus-$VERSION.kpz"
rm -f "$OUT"
# The server installer and helper go inside the plugin, so Koha unpacks them on the server and
# the administrator only has to run one command (shown on the settings page).
SERVER=Koha/Plugin/Pro/Koha/TunnelPlus/server
rm -rf "$SERVER"
mkdir -p "$SERVER"
cp ../helper/install.sh ../helper/tunnelplus-helper "$SERVER/"
# One version number for everything: the helper reports the plugin's version.
# The helper keeps its own version; the plugin says which one it needs. They must agree.
HELPER_WANTED=$(sed -n "s/^our \$HELPER_VERSION = '\(.*\)';/\1/p" Koha/Plugin/Pro/Koha/TunnelPlus.pm)
HELPER_HAS=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$SERVER/tunnelplus-helper")
[ "$HELPER_WANTED" = "$HELPER_HAS" ] || { echo "Helper is $HELPER_HAS but the plugin wants $HELPER_WANTED" >&2; exit 1; }
chmod 0755 "$SERVER/install.sh" "$SERVER/tunnelplus-helper"
zip -rq "$OUT" Koha -x '*.DS_Store' '*/__pycache__/*'
rm -rf "$SERVER"
echo "Built $OUT"

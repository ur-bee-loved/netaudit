#!/usr/bin/env bash
# Install netaudit's read-only web viewer as a systemd service on the Pi,
# started now and on every boot. Run it from the checkout:
#
#   sudo deploy/install.sh [--port N]   install or update, then (re)start it
#   sudo deploy/install.sh --uninstall  stop and remove it; data/ is kept
#
# The service runs as the owner of this folder, straight from it, so after a
# "git pull" a "sudo systemctl restart netaudit" is enough. It listens on
# 127.0.0.1 only: the hub's nginx publishes it at /netaudit/, so no firewall
# port is opened. Re-running this keeps the installed port unless --port is given.

set -euo pipefail

PROG=${0##*/}
UNIT=netaudit
UNIT_FILE=/etc/systemd/system/$UNIT.service
DEFAULT_PORT=8766
APP_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

die() { echo "$PROG: error: $*" >&2; exit 1; }
note() { echo "$PROG: $*"; }

usage() {
    cat <<EOF
usage: sudo $0 [--port N]    install or update the service and (re)start it
       sudo $0 --uninstall   stop and remove the service; data/ is kept
EOF
}

# The port the installed service uses, drop-ins included; empty if none.
installed_port() {
    systemctl show -p Environment --value "$UNIT" 2>/dev/null \
        | grep -o 'NW_WEB_PORT=[0-9]*' | tail -n 1 | cut -d = -f 2 || true
}

install_service() {
    case $APP_DIR in
        *[[:space:]%\&\|\\\"\']*) die "the unit file cannot take this folder's path, move it (e.g. to ~/netaudit): $APP_DIR" ;;
    esac
    [[ -f $APP_DIR/server.py && -f $APP_DIR/deploy/$UNIT.service ]] || die "$APP_DIR is not a netaudit checkout"
    local user
    user=$(stat -c %U -- "$APP_DIR")
    [[ $user != root ]] || die "$APP_DIR belongs to root; clone it as your normal user (or chown -R it) so the service does not run as root"
    if ! /usr/bin/python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
        die "netaudit needs /usr/bin/python3, version 3.10 or newer"
    fi

    local old
    old=$(installed_port)
    port=${port:-${old:-$DEFAULT_PORT}}
    if ! [[ $port =~ ^[1-9][0-9]{3,4}$ ]] || ((port < 1024 || port > 65535)); then
        die "the port must be a number from 1024 to 65535 (lower ones need root): $port"
    fi

    # The sandbox makes data/ the only writable folder, and systemd refuses
    # to start a unit whose ReadWritePaths= folder does not exist.
    install -d -o "$user" -g "$(stat -c %G -- "$APP_DIR")" -m 0750 "$APP_DIR/data"

    sed -e "s|^User=.*|User=$user|" \
        -e "s|/home/pi/netaudit|$APP_DIR|g" \
        -e "s|^Environment=NW_WEB_PORT=.*|Environment=NW_WEB_PORT=$port|" \
        "$APP_DIR/deploy/$UNIT.service" >"$UNIT_FILE.tmp"
    chmod 0644 "$UNIT_FILE.tmp"
    mv -f "$UNIT_FILE.tmp" "$UNIT_FILE"
    systemctl daemon-reload
    systemctl enable --quiet "$UNIT"
    # Type=notify: this returns once the server is listening, or fails.
    if ! systemctl restart "$UNIT"; then
        journalctl -u "$UNIT" -n 20 --no-pager >&2 || true
        die "the service did not start; the log above says why"
    fi

    port=$(installed_port)
    note "running as $user from $APP_DIR, on 127.0.0.1:$port; it also starts on boot"
    if [[ -f $APP_DIR/data/DataAudit.db ]]; then
        note "database: $APP_DIR/data/DataAudit.db"
    else
        note "no data/DataAudit.db yet: the page says so until you copy one there" \
             "(see 'Web viewer' in README.md); no restart is needed after copying"
    fi
    [[ $port == "$DEFAULT_PORT" ]] || note "the hub's nginx block expects port $DEFAULT_PORT: change its proxy_pass to $port"
    echo
    echo "Check it on this machine:  curl -s http://127.0.0.1:$port/api/status"
    echo "Through the hub:           http://<this machine>/netaudit/"
    echo "Status: systemctl status $UNIT    Log: journalctl -u $UNIT -f"
}

uninstall_service() {
    if [[ ! -f $UNIT_FILE ]]; then
        note "the service is not installed"
        return
    fi
    systemctl disable --now --quiet "$UNIT" || true
    rm -f "$UNIT_FILE"
    systemctl daemon-reload
    systemctl reset-failed "$UNIT" 2>/dev/null || true
    note "removed the service; the database is still in $APP_DIR/data"
}

port=""
uninstall=0
while (($#)); do
    case $1 in
        -p | --port)
            [[ $# -ge 2 ]] || die "$1 needs a value"
            port=$2
            shift 2
            ;;
        --port=*) port=${1#*=}; shift ;;
        --uninstall) uninstall=1; shift ;;
        -h | --h | --help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

[[ $EUID -eq 0 ]] || die "run it as root: sudo $0"
[[ -d /run/systemd/system ]] || die "systemd is not running on this machine"

if ((uninstall)); then
    uninstall_service
else
    install_service
fi

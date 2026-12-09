#!/usr/bin/env bash
# Install netaudit on the Pi as systemd services, started now and on every
# boot. Run it from the checkout:
#
#   sudo deploy/install.sh [--port N]   the read-only web viewer
#   sudo deploy/install.sh --monitor    the viewer and the monitor (fping + mtr)
#   sudo deploy/install.sh --uninstall  stop and remove both; data/ is kept
#
# The service runs as the owner of this folder, straight from it, so after a
# "git pull" a "sudo systemctl restart netaudit" is enough. It listens on
# 127.0.0.1 only: the hub's nginx publishes it at /netaudit/, so no firewall
# port is opened. Re-running this keeps the installed port unless --port is given.

set -euo pipefail

PROG=${0##*/}
UNIT=netaudit
UNIT_FILE=/etc/systemd/system/$UNIT.service
MONITOR=netaudit-monitor
MONITOR_FILE=/etc/systemd/system/$MONITOR.service
DEFAULT_PORT=8766
APP_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

die() { echo "$PROG: error: $*" >&2; exit 1; }
note() { echo "$PROG: $*"; }

usage() {
    cat <<EOF
usage: sudo $0 [--port N] [--monitor]   install or update and (re)start
       sudo $0 --uninstall              stop and remove both services; data/ is kept

  --port N    port of the viewer on 127.0.0.1 (default $DEFAULT_PORT)
  --monitor   also run the monitor, "netaudit run", as $MONITOR; once
              installed it is updated on every later run of this script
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
        note "no data/DataAudit.db yet: the page says so until the monitor's first audit" \
             "or until you copy a database there (see README.md); no restart is needed"
    fi
    [[ $port == "$DEFAULT_PORT" ]] || note "the hub's nginx block expects port $DEFAULT_PORT: change its proxy_pass to $port"
    echo
    echo "Check it on this machine:  curl -s http://127.0.0.1:$port/api/status"
    echo "Through the hub:           http://<this machine>/netaudit/"
    echo "Status: systemctl status $UNIT    Log: journalctl -u $UNIT -f"
}

# copy_example NAME USER: data/NAME from NAME's example, if missing. Prints 1 when it copied.
copy_example() {
    local name=$1 user=$2 group
    group=$(stat -c %G -- "$APP_DIR")
    if [[ -f $APP_DIR/data/$name ]]; then
        echo 0
    else
        install -o "$user" -g "$group" -m 0640 "$APP_DIR/${name%.txt}.example.txt" "$APP_DIR/data/$name"
        echo 1
    fi
}

install_monitor() {
    local user=$1 missing="" c
    for c in fping mtr; do
        command -v "$c" >/dev/null || missing+=" $c"
    done
    [[ -z $missing ]] || die "missing:$missing; install them with: sudo apt install fping mtr-tiny"

    local new group
    group=$(stat -c %G -- "$APP_DIR")
    new=$(copy_example targets.txt "$user")
    copy_example mtr_targets.txt "$user" >/dev/null
    copy_example ports.txt "$user" >/dev/null

    # Before this version the unit ran "netaudit run" itself, so it recorded
    # whenever it was up. If it is recording now, tell the supervisor to keep
    # recording, instead of ending the audit on this update.
    local resume=0
    if grep -q 'netaudit.py run$' "$MONITOR_FILE" 2>/dev/null && systemctl is-active --quiet "$MONITOR" \
        && [[ ! -f $APP_DIR/data/monitor.want ]]; then
        resume=1
    fi

    sed -e "s|^User=.*|User=$user|" \
        -e "s|/home/pi/netaudit|$APP_DIR|g" \
        "$APP_DIR/deploy/$MONITOR.service" >"$MONITOR_FILE.tmp"
    chmod 0644 "$MONITOR_FILE.tmp"
    mv -f "$MONITOR_FILE.tmp" "$MONITOR_FILE"
    if ((resume)); then
        printf 'run\n' >"$APP_DIR/data/monitor.want"
        chown "$user:$group" "$APP_DIR/data/monitor.want"
        chmod 0600 "$APP_DIR/data/monitor.want"
        note "the monitor was recording: it goes on, in a new audit, under the supervisor"
    fi
    systemctl daemon-reload
    systemctl enable --quiet "$MONITOR"
    # Type=simple: this returns at once, so look again after the first seconds.
    systemctl restart "$MONITOR"
    sleep 4
    if ! systemctl is-active --quiet "$MONITOR"; then
        journalctl -u "$MONITOR" -n 20 --no-pager >&2 || true
        die "the monitor did not keep running; the log above says why"
    fi

    echo
    note "monitor supervisor running as $user; audits start and stop from the page"
    if [[ $new == 1 ]]; then
        note "created $APP_DIR/data/targets.txt and mtr_targets.txt from the examples:" \
             "edit them before the first Start"
        local gw
        gw=$(ip route show default 2>/dev/null | awk '{print $3; exit}')
        [[ -z $gw ]] || note "this machine's gateway is $gw; the example assumes 192.168.1.1"
        echo "  nano $APP_DIR/data/targets.txt"
    fi
    echo "Start or stop an audit: the Monitor panel of http://<this machine>/netaudit/, or"
    echo "  sudo -u $user NW_HOME=$APP_DIR/data NW_RUN_DIR=/run/netaudit $APP_DIR/netaudit.py monitor start"
    echo "Status: systemctl status $MONITOR    Log: journalctl -u $MONITOR -f"
}

remove_unit() {
    local unit=$1 file=$2
    [[ -f $file ]] || return 0
    systemctl disable --now --quiet "$unit" || true
    rm -f "$file"
    systemctl reset-failed "$unit" 2>/dev/null || true
    note "removed $unit"
}

uninstall_service() {
    if [[ ! -f $UNIT_FILE && ! -f $MONITOR_FILE ]]; then
        note "netaudit is not installed"
        return
    fi
    remove_unit "$MONITOR" "$MONITOR_FILE"
    remove_unit "$UNIT" "$UNIT_FILE"
    systemctl daemon-reload
    note "the database and the audits are still in $APP_DIR/data"
}

port=""
uninstall=0
monitor=0
while (($#)); do
    case $1 in
        -p | --port)
            [[ $# -ge 2 ]] || die "$1 needs a value"
            port=$2
            shift 2
            ;;
        --port=*) port=${1#*=}; shift ;;
        --uninstall) uninstall=1; shift ;;
        --monitor) monitor=1; shift ;;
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
    if ((monitor)) || [[ -f $MONITOR_FILE ]]; then
        install_monitor "$(stat -c %U -- "$APP_DIR")"
    fi
fi

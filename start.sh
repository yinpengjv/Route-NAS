#!/bin/sh
# Save as /mnt/usb1_1/.nas/start.sh on the ONT.
# Everything lives on the USB stick so a firmware upgrade cannot wipe it.
# Keep it alive with crond (see install-autostart.sh / S99photobak).
# Do NOT hand-edit existing /etc/init.d scripts.
#
# Accounts are built in (user / admin). To override them, just drop a
# users.json in .nas/ - this script picks it up automatically, no edit needed:
#   {"users":[{"name":"user","password":"...","role":"user"},
#             {"name":"admin","password":"...","role":"admin"}]}

USB=/mnt/usb1_1
NAS=$USB/.nas
BIN=$NAS/photobak
ADDR=192.168.1.1:8088
DIR=$USB/Pictures
LOG=/var/photobak.log          # /var is tmpfs: avoids wearing out the flash

[ -x "$BIN" ] || exit 0
[ -d "$USB" ] || exit 0

# Check the listening port, NOT a process-name match: the S99photobak
# watchdog contains that word and would fool a name-based check forever.
if netstat -ltn | grep -e ':8088' >/dev/null 2>&1; then
    exit 0
fi

mkdir -p "$DIR"
EXTRA=""
if [ -r "$NAS/users.json" ]; then
    EXTRA="-users $NAS/users.json"
fi

# Keep this service from starving the ONT's own voice / IPTV workloads.
# nice lowers OS scheduling priority; GOMAXPROCS=1 leaves the other core
# alone and GOGC=150 trades a little RAM for fewer GC pauses on uploads.
NICE=""
if nice -n 10 true >/dev/null 2>&1; then
    NICE="nice -n 10"
fi
export GOMAXPROCS=1
export GOGC=150

if command -v nohup >/dev/null 2>&1; then
    nohup $NICE "$BIN" -addr "$ADDR" -dir "$DIR" -secret "$NAS/secret" $EXTRA >> "$LOG" 2>&1 &
else
    $NICE "$BIN" -addr "$ADDR" -dir "$DIR" -secret "$NAS/secret" $EXTRA >> "$LOG" 2>&1 &
fi

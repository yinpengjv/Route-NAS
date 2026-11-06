#!/bin/sh
# Run ONCE on the ONT as root:
#   sh /mnt/usb1_1/.nas/install-autostart.sh
# It adds one new file /etc/init.d/S99photobak and changes nothing else.
# Rollback:  rm /etc/init.d/S99photobak
NAS=/mnt/usb1_1/.nas
DEST=/etc/init.d/S99photobak

[ -x "$NAS/photobak" ] || { echo "missing $NAS/photobak"; exit 1; }
[ -x "$NAS/start.sh" ] || { echo "missing $NAS/start.sh"; exit 1; }
[ -r "$NAS/crontabs/root" ] || { echo "missing $NAS/crontabs/root"; exit 1; }

if [ ! -d /etc/init.d ] || [ ! -w /etc/init.d ]; then
    echo "ERROR: /etc/init.d is not writable on this firmware."
    echo "Send me the output of:"
    echo "  mount | grep -e etc -e overlay ; ls -ld /etc/init.d ; ls -la /etc/init.d"
    exit 1
fi

cat > "$DEST" <<'EOF'
#!/bin/sh
# S99photobak - bring up the photo backup after the USB stick is mounted.
NAS=/mnt/usb1_1/.nas
CR=/var/spool/cron/crontabs
(
    i=0
    while [ $i -lt 90 ]; do
        [ -x "$NAS/photobak" ] && break
        sleep 2
        i=$((i + 1))
    done
    [ -x "$NAS/photobak" ] || exit 0

    mkdir -p "$CR"
    cp "$NAS/crontabs/root" "$CR/root" 2>/dev/null
    chmod 600 "$CR/root" 2>/dev/null
    if ! ps | grep '[c]rond' >/dev/null 2>&1; then
        crond -c "$CR" 2>/dev/null
    fi

    while true; do
        "$NAS/start.sh"
        sleep 60
    done
) >/dev/null 2>&1 &
# Detach stdout/stderr too; otherwise this immortal child keeps the
# caller's terminal open and the install (or boot rcS) looks hung.
EOF

chmod 755 "$DEST"
[ -x "$DEST" ] || { echo "ERROR: failed to write $DEST"; exit 1; }
echo "installed $DEST"

"$DEST"
sleep 3
echo "== processes =="
ps | grep -e crond -e photobak | grep -v grep
echo "== port =="
netstat -ltn | grep 8088 || echo "8088 not listening yet; wait a minute and check again"
echo
echo "Rollback: rm $DEST"
echo "After a reboot, verify with: netstat -ltn | grep 8088"

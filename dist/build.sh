#!/bin/sh
# Cross-compile a static binary for the ONT (Linux 4.1.25, armv7l / Cortex-A9).
# GOARM=5 uses the conservative ARMv5 ISA with software floating point, and
# -tags purego disables hand-written ARM assembly in the standard library.
# Both avoid "Illegal instruction" on this vendor kernel.
# Requires Go >= 1.16. This script never installs anything.
# Copy the binary to /mnt/usb1_1/.nas/photobak on the USB stick.
set -e
cd "$(dirname "$0")"

export CGO_ENABLED=0
export GOOS=linux
export GOARCH=arm
export GOARM=5

go build -tags purego -trimpath -ldflags='-s -w' -o photobak .
echo "built: $(pwd)/photobak"
file photobak 2>/dev/null || true

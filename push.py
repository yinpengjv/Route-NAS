#!/usr/bin/env python3
"""Push a freshly built photobak binary to the ONT over HTTP.

After the first deployment, this replaces the "unplug the USB stick" routine:
  python push.py dist/photobak --pass 'admin-password'
  PHOTOBAK_ADMIN_PASS=... python push.py dist/photobak

The ONT validates the ELF header, runs the candidate with -version,
backs up the old binary, swaps it in, then restarts via the watchdog loop.
"""
import argparse
import json
import os
import pathlib
import sys
import time
import urllib.error
import urllib.request


def request(url, data=None, headers=None, method=None, timeout=60):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary", help="path to the freshly built ARM binary")
    ap.add_argument("--host", default="http://192.168.1.1:8088")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--pass", dest="password",
                    default=os.environ.get("PHOTOBAK_ADMIN_PASS", ""))
    ap.add_argument("--no-restart", action="store_true",
                    help="only upload and replace, do not restart")
    args = ap.parse_args()

    if not args.password:
        ap.error("provide --pass or set PHOTOBAK_ADMIN_PASS")
    p = pathlib.Path(args.binary)
    if not p.is_file():
        ap.error("binary not found: " + str(p))
    blob = p.read_bytes()
    host = args.host.rstrip("/")
    print("binary: %s (%d bytes)" % (p, len(blob)))

    status, body = request(
        host + "/api/login",
        json.dumps({"user": args.user, "pass": args.password}).encode(),
        {"Content-Type": "application/json"}, "POST", 15)
    if status != 200:
        print("login failed:", status, body.decode(errors="replace"))
        return 1
    info = json.loads(body)
    if info.get("role") != "admin":
        print("this account is not admin")
        return 1
    session = info["token"]
    print("logged in as %s (%s)" % (info["user"], info["role"]))

    status, body = request(
        host + "/api/update", blob,
        {"X-Session": session, "Content-Type": "application/octet-stream"},
        "POST", 180)
    if status != 200:
        print("update rejected:", status, body.decode(errors="replace"))
        return 1
    print("update:", body.decode(errors="replace").strip())

    if args.no_restart:
        print("skipped restart; click 重启服务 in the web UI")
        return 0

    status, body = request(
        host + "/api/restart", b"{}",
        {"X-Session": session, "Content-Type": "application/json"},
        "POST", 10)
    print("restart requested:", status)
    for i in range(45):
        time.sleep(2)
        try:
            s, _ = request(host + "/api/version", None,
                           {"X-Session": session}, "GET", 3)
            if s == 200:
                print("service is back after ~%ds" % ((i + 1) * 2))
                return 0
        except Exception:
            pass
    print("service did not return within 90s - check /var/photobak.log on the ONT")
    return 1


if __name__ == "__main__":
    sys.exit(main())

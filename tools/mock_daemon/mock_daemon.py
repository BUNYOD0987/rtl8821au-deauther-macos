#!/usr/bin/env python3
"""Mock of the rtl8821au control service, for testing the Dongle Wi-Fi menu bar app.

It speaks control protocol version 1 on a Unix domain stream socket: newline-delimited JSON, one
request object per line, one response object per line, connections may be reused.

Run it with:  python3 -I tools/mock_daemon/mock_daemon.py SOCKET_PATH [options]

The fake world:
  * a dongle that can be unplugged and replugged (control command "_mock", see below)
  * a few networks, supported and unsupported, plus one hidden entry with an empty ssid
  * join takes about 3 seconds to go "connecting" and then "connected", a scan takes 4 seconds, and a
    scan while connected pauses the link ("reconnecting") for a few seconds, like the real service
  * a join with the wrong key ends in lastError (the mock knows each network's passphrase, derives the
    PMK itself and compares it with the pmkHex it receives, so the app's key derivation is checked)
  * saved networks, auto connect, disconnect (turns auto connect off), forget

Test-only commands, not part of the protocol: {"cmd":"_mock","action":"reset|unplug|plug|stats|stall"}.
The status reply carries "mock": true so that clients can refuse to run state changing tests against
a real service.

Logging: every request is logged with its command and non-secret fields. Key material (pmkHex and
anything that looks like a passphrase) is never printed, and malformed lines are logged by size only.
"""

import argparse
import hashlib
import json
import math
import os
import signal
import socket
import socketserver
import sys
import threading
import time

PROTOCOL_VERSION = 1

# name, bssid, channel, band, base rssi, security, supported, passphrase (None for unsupported)
NETWORKS = [
    ("HomeNet-5G", "aa:bb:cc:00:11:01", 149, "5 GHz", -52, "WPA2-PSK", True, "home-secret-5g"),
    ("FTC-2025-RC", "aa:bb:cc:00:11:02", 6, "2.4 GHz", -61, "WPA2-PSK", True, "robotics-2025"),
    ("Guest-WPA2", "aa:bb:cc:00:11:03", 1, "2.4 GHz", -67, "WPA2-PSK", True, "guest-welcome"),
    ("CoffeeShop Guest", "aa:bb:cc:00:11:04", 11, "2.4 GHz", -70, "Open", False, None),
    ("Legacy-WEP", "aa:bb:cc:00:11:05", 1, "2.4 GHz", -75, "WEP", False, None),
    ("Corp-Enterprise", "aa:bb:cc:00:11:06", 36, "5 GHz", -66, "WPA2-Enterprise", False, None),
    ("WPA3-Only", "aa:bb:cc:00:11:07", 44, "5 GHz", -60, "WPA3-SAE", False, None),
    ("Far-Neighbour", "aa:bb:cc:00:11:08", 3, "2.4 GHz", -88, "WPA2-PSK", True, "far-away-pass"),
]
HIDDEN_ENTRY = ("", "aa:bb:cc:00:11:09", 11, "2.4 GHz", -72, "WPA2-PSK", True, None)
# Reachable only by typing its name ("Join Other Network...").
HIDDEN_NETWORK = ("Hidden-Lab", "aa:bb:cc:00:11:0a", 6, "2.4 GHz", -64, "WPA2-PSK", True, "hidden-lab-pass")

SECRET_KEY_HINTS = ("pmk", "pass", "psk", "secret", "key")


def derive_pmk(passphrase, ssid):
    return hashlib.pbkdf2_hmac("sha1", passphrase.encode("utf-8"), ssid.encode("utf-8"), 4096, 32).hex()


def find_network(ssid):
    for entry in NETWORKS + [HIDDEN_NETWORK]:
        if entry[0] == ssid:
            return entry
    return None


class Mock:
    def __init__(self, start, fail_mode, scale, log_path):
        self.lock = threading.RLock()
        self.scale = scale
        self.fail_mode = fail_mode
        self.log_path = log_path
        self.start = start
        self.stall_until = 0.0
        self.counts = {}
        self.joins = []  # (ssid, had_pmk) only, never keys
        self.log_status = False
        self.reset(initial=True)

    # ---- helpers

    def t(self, seconds):
        return seconds * self.scale

    def log(self, text):
        line = "%s %s" % (time.strftime("%H:%M:%S"), text)
        print(line, flush=True)
        if self.log_path:
            with open(self.log_path, "a") as handle:
                handle.write(line + "\n")

    # ---- state

    def reset(self, initial=False):
        with self.lock:
            now = time.time()
            self.dongle = not (initial and self.start == "nodongle")
            self.state = "idle" if self.dongle else "noDongle"
            self.auto = True if initial else False
            self.target = None          # ssid being joined or currently joined
            self.last_error = None
            self.scanning = False
            self.scan_end = 0.0
            self.last_scan = None
            self.transition_at = 0.0
            self.connect_ok = False
            self.connected_since = None
            self.idle_since = now
            self.saved = {}
            home = find_network("HomeNet-5G")
            self.saved["HomeNet-5G"] = {"pmk": derive_pmk(home[7], "HomeNet-5G"), "lastChannel": home[2]}
            if initial and self.start == "connected" and self.dongle:
                self.state = "connected"
                self.target = "HomeNet-5G"
                self.connected_since = now

    def tick(self):
        with self.lock:
            now = time.time()
            if self.scanning and now >= self.scan_end:
                self.scanning = False
                self.last_scan = now
            if self.state == "connecting" and now >= self.transition_at:
                if self.connect_ok:
                    self.state = "connected"
                    self.connected_since = now
                    self.last_error = None
                    self.log("state: connected to %s" % self.target)
                elif self.fail_mode == "retry":
                    self.last_error = "authentication failed: wrong passphrase? (will keep trying)"
                    self.transition_at = now + self.t(3)
                else:
                    self.last_error = "authentication failed: 4-way handshake timed out, wrong passphrase?"
                    self.state = "idle"
                    self.target = None
                    self.idle_since = now
                    self.log("state: join failed")
            if self.state == "reconnecting" and now >= self.transition_at:
                self.state = "connected"
                self.log("state: link back")
            if (self.auto and self.state == "idle" and self.dongle and self.last_error is None
                    and now - self.idle_since > self.t(3)):
                for ssid, record in self.saved.items():
                    network = find_network(ssid)
                    if network is not None and network in NETWORKS:
                        self.begin_connect(ssid, record["pmk"])
                        self.log("auto join: %s" % ssid)
                        break

    def begin_connect(self, ssid, pmk_hex):
        network = find_network(ssid)
        self.state = "connecting"
        self.target = ssid
        self.last_error = None
        self.connected_since = None
        self.connect_ok = bool(network and network[7] and derive_pmk(network[7], ssid) == pmk_hex)
        self.transition_at = time.time() + self.t(3)

    def rssi(self, base, index):
        return int(base + round(3 * math.sin(time.time() / 7.0 + index)))

    # ---- commands

    def handle(self, request):
        cmd = request.get("cmd")
        if not isinstance(cmd, str):
            return {"ok": False, "error": "missing cmd"}
        with self.lock:
            self.counts[cmd] = self.counts.get(cmd, 0) + 1
        if cmd == "_mock":
            return self.mock_action(request)
        stall = self.stall_until - time.time()
        if stall > 0:
            time.sleep(stall)
        handler = getattr(self, "cmd_" + cmd, None) if cmd.isidentifier() and not cmd.startswith("_") else None
        if handler is None:
            return {"ok": False, "error": "unknown command: %s" % cmd[:40]}
        with self.lock:
            return handler(request)

    def cmd_status(self, request):
        now = time.time()
        connected = self.state in ("connected", "reconnecting")
        network = find_network(self.target) if self.target else None
        reply = {
            "ok": True, "version": PROTOCOL_VERSION, "mock": True, "state": self.state,
            "message": self.message(), "ssid": None, "bssid": None, "channel": None, "band": None,
            "rssi": None, "address": None, "gateway": None, "interface": None, "connectedSeconds": None,
            "autoConnect": self.auto, "scanning": self.scanning, "lastError": self.last_error,
        }
        if self.state in ("connecting", "connected", "reconnecting") and self.target:
            reply["ssid"] = self.target
            if network:
                reply.update({"bssid": network[1], "channel": network[2], "band": network[3]})
        if connected and network:
            reply.update({"rssi": self.rssi(-58, 1), "address": "192.168.43.12", "gateway": "192.168.43.1",
                          "interface": "utun4",
                          "connectedSeconds": int(now - self.connected_since) if self.connected_since else 0})
        return reply

    def message(self):
        if self.state == "noDongle":
            return "Dongle not plugged in"
        if self.state == "idle":
            return "Not connected"
        if self.state == "connecting":
            return "Connecting to %s" % self.target
        if self.state == "reconnecting":
            return "Link paused, reconnecting"
        return "Connected to %s" % self.target

    def cmd_networks(self, request):
        now = time.time()
        results = []
        if self.dongle:
            entries = NETWORKS + [HIDDEN_ENTRY]
            for index, entry in enumerate(entries):
                ssid, bssid, channel, band, base, security, supported, _ = entry
                results.append({
                    "ssid": ssid, "bssid": bssid, "channel": channel, "band": band,
                    "rssi": self.rssi(base, index), "security": security, "supported": supported,
                    "saved": ssid in self.saved, "connected": self.state == "connected" and ssid == self.target,
                    "hidden": ssid == "",
                })
            results.sort(key=lambda r: -r["rssi"])
        return {"ok": True, "scanning": self.scanning,
                "scanAgeSeconds": round(now - self.last_scan, 1) if self.last_scan else None,
                "results": results}

    def cmd_scan(self, request):
        if not self.dongle:
            return {"ok": False, "error": "dongle not plugged in"}
        now = time.time()
        if not self.scanning:
            self.scanning = True
            self.scan_end = now + self.t(4)
            if self.state == "connected":
                self.state = "reconnecting"
                self.transition_at = self.scan_end + self.t(1.5)
        return {"ok": True}

    def cmd_join(self, request):
        ssid = request.get("ssid")
        if not isinstance(ssid, str) or not ssid:
            return {"ok": False, "error": "join needs an ssid"}
        if not self.dongle:
            return {"ok": False, "error": "dongle not plugged in"}
        pmk = request.get("pmkHex")
        if pmk is not None:
            if not (isinstance(pmk, str) and len(pmk) == 64 and all(c in "0123456789abcdef" for c in pmk)):
                return {"ok": False, "error": "pmkHex must be 64 lowercase hex characters"}
        elif ssid not in self.saved:
            return {"ok": False, "error": "%s is not a saved network, a pmkHex is needed" % ssid[:40]}
        else:
            pmk = self.saved[ssid]["pmk"]
        network = find_network(ssid)
        self.joins.append((ssid, request.get("pmkHex") is not None))
        self.saved[ssid] = {"pmk": pmk, "lastChannel": network[2] if network else None}
        self.begin_connect(ssid, pmk)
        self.auto = True
        return {"ok": True}

    def cmd_disconnect(self, request):
        self.auto = False
        if self.dongle:
            self.state = "idle"
            self.idle_since = time.time()
        self.target = None
        self.connected_since = None
        return {"ok": True}

    def cmd_setAutoConnect(self, request):
        enabled = request.get("enabled")
        if not isinstance(enabled, bool):
            return {"ok": False, "error": "setAutoConnect needs enabled true or false"}
        self.auto = enabled
        return {"ok": True}

    def cmd_forget(self, request):
        ssid = request.get("ssid")
        if not isinstance(ssid, str) or ssid not in self.saved:
            return {"ok": False, "error": "not a saved network"}
        del self.saved[ssid]
        if self.target == ssid and self.state in ("connecting", "connected", "reconnecting"):
            self.state = "idle"
            self.target = None
            self.idle_since = time.time()
        return {"ok": True}

    def cmd_saved(self, request):
        return {"ok": True, "networks": [{"ssid": s, "lastChannel": r["lastChannel"]} for s, r in self.saved.items()]}

    def mock_action(self, request):
        action = request.get("action")
        with self.lock:
            if action == "reset":
                self.reset()
                self.joins = []
                self.counts = {}
            elif action == "unplug":
                self.dongle = False
                self.state = "noDongle"
                self.target = None
                self.scanning = False
            elif action == "plug":
                self.dongle = True
                self.state = "idle"
                self.idle_since = time.time()
            elif action == "stall":
                seconds = request.get("seconds")
                self.stall_until = time.time() + (seconds if isinstance(seconds, (int, float)) else 4)
            elif action == "stats":
                return {"ok": True, "counts": dict(self.counts), "joins": [
                    {"ssid": s, "withPmk": p} for s, p in self.joins]}
            else:
                return {"ok": False, "error": "unknown _mock action"}
        return {"ok": True}


def redacted(request):
    """The request as a log string with every secret looking field replaced."""
    parts = []
    for key in sorted(request):
        value = request[key]
        if any(hint in key.lower() for hint in SECRET_KEY_HINTS):
            parts.append("%s=<redacted>" % key)
        else:
            text = json.dumps(value)
            parts.append("%s=%s" % (key, text if len(text) <= 80 else text[:77] + "..."))
    return " ".join(parts)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        mock = self.server.mock
        while True:
            try:
                line = self.rfile.readline(1 << 20)
            except (OSError, ConnectionError):
                return
            if not line:
                return
            try:
                request = json.loads(line.decode("utf-8"))
                if not isinstance(request, dict):
                    raise ValueError("not an object")
            except (ValueError, UnicodeDecodeError):
                mock.log("request: invalid JSON (%d bytes)" % len(line))
                reply = {"ok": False, "error": "invalid JSON"}
            else:
                if request.get("cmd") != "status" or mock.log_status:
                    mock.log("request: " + redacted(request))
                reply = mock.handle(request)
            try:
                self.wfile.write((json.dumps(reply) + "\n").encode("utf-8"))
                self.wfile.flush()
            except (OSError, ConnectionError):
                return


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("socket", help="path of the Unix socket to listen on")
    parser.add_argument("--start", choices=["idle", "connected", "nodongle"], default="idle")
    parser.add_argument("--fail-mode", choices=["idle", "retry"], default="idle",
                        help="after a bad passphrase: go idle with lastError, or stay connecting with lastError")
    parser.add_argument("--time-scale", type=float, default=1.0, help="multiply all delays (0.25 is 4x faster)")
    parser.add_argument("--log", help="also append the request log to this file")
    parser.add_argument("--log-status", action="store_true", help="log every status poll (noisy)")
    parser.add_argument("--exit-after", type=float, help="exit after this many seconds")
    args = parser.parse_args()

    path = args.socket
    if os.path.lexists(path):
        if not stat_is_socket(path):
            print("refusing to replace %s: not a socket" % path, file=sys.stderr)
            return 2
        os.unlink(path)

    mock = Mock(args.start, args.fail_mode, args.time_scale, args.log)
    mock.log_status = args.log_status
    server = Server(path, Handler)
    server.mock = mock
    os.chmod(path, 0o600)

    def ticker():
        while True:
            mock.tick()
            time.sleep(0.2)

    threading.Thread(target=ticker, daemon=True).start()

    def stop(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    if args.exit_after:
        timer = threading.Timer(args.exit_after, lambda: os.kill(os.getpid(), signal.SIGTERM))
        timer.daemon = True   # must not keep the process alive after a normal stop
        timer.start()
    mock.log("mock daemon listening on %s (start=%s, fail-mode=%s, time-scale=%s)" %
             (path, args.start, args.fail_mode, args.time_scale))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        try:
            os.unlink(path)
        except OSError:
            pass
        mock.log("mock daemon stopped")
    return 0


def stat_is_socket(path):
    import stat
    return stat.S_ISSOCK(os.stat(path).st_mode)


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3 -I
"""Throughput test server for the dongle driver. Listens on the given LAN address and exits by itself.

  port BASE     : sink, reads and discards everything (uplink test)
  port BASE + 1 : source, sends data for SECS seconds after connect (downlink test)

usage: bulk_server.py ADDRESS BASE_PORT LIFETIME_SECONDS [SECS_PER_CONNECTION]
"""
import os, socket, sys, threading, time

addr, base, life = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
secs = float(sys.argv[4]) if len(sys.argv) > 4 else 8.0
stop = time.time() + life

def serve(port, handler):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port)); s.listen(4); s.settimeout(1.0)
    while time.time() < stop:
        try: c, _ = s.accept()
        except socket.timeout: continue
        threading.Thread(target=handler, args=(c,), daemon=True).start()
    s.close()

def sink(c):
    c.settimeout(5)
    try:
        while c.recv(1 << 16): pass
    except Exception: pass
    c.close()

def source(c):
    buf = os.urandom(1 << 16); end = time.time() + secs
    try:
        while time.time() < end: c.sendall(buf)
    except Exception: pass
    c.close()

for port, h in ((base, sink), (base + 1, source)):
    threading.Thread(target=serve, args=(port, h), daemon=True).start()
while time.time() < stop: time.sleep(0.5)

import socket, json, sys
def call(req, path="/var/run/rtl8821au.sock"):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(5)
    s.connect(path); s.sendall((json.dumps(req) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        c = s.recv(65536)
        if not c: break
        buf += c
    s.close(); return json.loads(buf)
if __name__ == "__main__":
    print(json.dumps(call(json.loads(sys.argv[1])), indent=1))

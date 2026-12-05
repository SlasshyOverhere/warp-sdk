import json
import os
import socket
import sys
import threading
import time

ENV = os.environ
if ENV.get("FAKE_FAIL"):
    print("fake-daemon: simulated failure", file=sys.stderr, flush=True)
    sys.exit(9)
if ENV.get("FAKE_DELAY_MS"):
    time.sleep(int(ENV["FAKE_DELAY_MS"]) / 1000)
if ENV.get("FAKE_NEVER_READY"):
    while True:
        time.sleep(1)

TOKEN = ENV.get("FAKE_TOKEN", "fake-token")
SOCKS = ENV.get("FAKE_SOCKS", "127.0.0.1:1111")
HTTP = None if ENV.get("FAKE_NO_HTTP") else ENV.get("FAKE_HTTP", "127.0.0.1:2222")

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", 0))
server.listen(8)
CONTROL = "127.0.0.1:%d" % server.getsockname()[1]


def reply(request):
    if request.get("token") != TOKEN:
        return {"ok": False, "error": "invalid control token"}
    cmd = request.get("cmd")
    if cmd == "status":
        return {
            "ok": True,
            "pid": os.getpid(),
            "protocol": 1,
            "version": "fake",
            "socks": SOCKS,
            "http": HTTP,
            "control": CONTROL,
            "uptime": "1s",
            "endpoint": "203.0.113.10:2408",
            "activeConns": 0,
            "txBytes": 0,
            "rxBytes": 0,
            "rotations": 0,
            "failedRotations": 0,
            "recentEgress": [],
            "usedEgress": [],
        }
    if cmd == "rotate":
        return {"ok": True, "old": "203.0.113.1", "next": "203.0.113.2"}
    if cmd == "egress":
        return {"ok": True, "egress": "203.0.113.1"}
    if cmd == "stop":
        return {"ok": True, "stopping": True}
    return {"ok": False, "error": 'unknown command "%s"' % cmd}


def serve(conn):
    try:
        reader = conn.makefile("rb")
        for raw in reader:
            try:
                request = json.loads(raw.decode("utf-8"))
            except ValueError:
                conn.sendall(b'{"ok":false,"error":"bad json"}\n')
                return
            response = reply(request)
            conn.sendall(json.dumps(response).encode("utf-8") + b"\n")
            if request.get("cmd") == "stop" and response.get("ok"):
                time.sleep(0.01)
                os._exit(0)
    except OSError:
        pass
    finally:
        conn.close()


print(json.dumps({
    "event": "ready",
    "pid": os.getpid(),
    "protocol": 1,
    "version": "fake",
    "socks": SOCKS,
    "http": HTTP,
    "control": CONTROL,
    "token": TOKEN,
    "dataDir": "fake",
    "startedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}), flush=True)

while True:
    connection, _ = server.accept()
    threading.Thread(target=serve, args=(connection,), daemon=True).start()

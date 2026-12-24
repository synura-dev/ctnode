"""One request on the daemon's CLI socket: rpc.py <socket> <json>. Exit 0 iff the reply is ok.

`sb create` has no cpu/memory flags and admission counts the limits given at create, so the gate
creates through the socket with small limits (as scripts/bench/small-hw does).
"""
import json, socket, sys

with socket.socket(socket.AF_UNIX) as c:
    c.settimeout(60)
    c.connect(sys.argv[1])
    c.sendall((json.dumps(json.loads(sys.argv[2])) + "\n").encode())
    buf = b""
    while not buf.endswith(b"\n"):
        d = c.recv(65536)
        if not d:
            break
        buf += d
reply = buf.decode()
print(reply.strip())
sys.exit(0 if "ok" in json.loads(reply) else 1)

"""Simulated attacker. Run it ONLY against your own honeypot on 127.0.0.1."""
import argparse, random, socket, time

HOST = "127.0.0.1"


def sock(kind, src):
    s = socket.socket(socket.AF_INET, kind)
    try: s.bind((src, 0))               # fake a different "attacker" (needs: sudo ifconfig lo0 alias 127.0.0.2)
    except OSError: pass                # alias missing: fall back to 127.0.0.1
    return s


def scan(src):
    print(f"[{src}] TCP connect scan 8995-9029")
    for port in range(8995, 9030):
        s = sock(socket.SOCK_STREAM, src); s.settimeout(0.3)
        s.connect_ex((HOST, port)); s.close(); time.sleep(0.03)


def brute(src):
    print(f"[{src}] SSH-style brute force")
    for user, pw in [(u, p) for u in ("root", "admin") for p in ("123456", "password", "admin", "qwerty")]:
        s = sock(socket.SOCK_STREAM, src); s.settimeout(1)
        try:
            s.connect((HOST, 2222)); s.recv(100)
            s.sendall(f"{user}:{pw}\n".encode()); s.recv(100)
        except OSError: pass
        s.close(); time.sleep(random.uniform(0.1, 0.3))


def udp(src):
    print(f"[{src}] UDP probe/flood")
    s = sock(socket.SOCK_DGRAM, src)
    for i in range(30):
        s.sendto(b"\x00\x01\x00\x00\x00\x01", (HOST, 5354 if i % 3 else 1161)); time.sleep(0.04)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("kind", choices=["scan", "brute", "udp", "all"])
    ap.add_argument("--src", default="127.0.0.1")
    a = ap.parse_args()
    for name, fn in dict(scan=scan, brute=brute, udp=udp).items():
        if a.kind in (name, "all"): fn(a.src)

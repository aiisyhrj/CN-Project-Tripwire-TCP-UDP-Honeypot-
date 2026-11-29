"""Fake TCP and UDP services. Every connection or datagram is reported through emit()."""
import asyncio, time

HOST = "127.0.0.1"                      # loopback only: nothing outside your Mac can reach it
SSH_PORT, HTTP_PORT = 2222, 8080
UDP_PORTS = (5354, 1161)                # fake DNS / fake SNMP
DECOY_TCP = range(9000, 9030)           # many open ports so a port scan has something to find
BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
LOGIN = b"<html><body><h3>Admin Panel</h3><form method=post>user <input name=user> pass <input name=pass type=password></form></body></html>"


class Honeypot:
    def __init__(self, emit, is_blocked):
        self.emit, self.is_blocked = emit, is_blocked
        self.servers, self.udp = [], []

    async def start(self):
        loop = asyncio.get_running_loop()
        for port in [SSH_PORT, HTTP_PORT, *DECOY_TCP]:
            self.servers.append(await asyncio.start_server(self._tcp(port), HOST, port))
        for port in UDP_PORTS:
            t, _ = await loop.create_datagram_endpoint(lambda p=port: UDPService(p, self), local_addr=(HOST, port))
            self.udp.append(t)

    def stop(self):
        for s in self.servers: s.close()
        for t in self.udp: t.close()

    def ev(self, proto, ip, sport, dport, kind, state, detail):
        return self.emit(dict(proto=proto, src=ip, sport=sport, dport=dport, kind=kind, state=state, detail=detail))

    def _tcp(self, port):
        async def handle(reader, writer):
            ip, sport = writer.get_extra_info("peername")[:2]
            if self.is_blocked(ip):                      # firewall rule approved from the dashboard
                writer.close()
                await self.ev("TCP", ip, sport, port, "blocked", "CLOSED", "dropped by firewall rule")
                return
            t0 = time.time()
            # The kernel already did SYN / SYN-ACK / ACK before accept() returned.
            await self.ev("TCP", ip, sport, port, "connect", "ESTABLISHED", "3-way handshake complete")
            try:
                if port == SSH_PORT: await self._ssh(reader, writer, ip, sport)
                elif port == HTTP_PORT: await self._http(reader, writer, ip, sport)
                else: await asyncio.sleep(0.05)
            except (asyncio.TimeoutError, ConnectionError, OSError):
                pass
            finally:
                writer.close()
                await self.ev("TCP", ip, sport, port, "close", "CLOSED", f"FIN/RST after {time.time()-t0:.2f}s")
        return handle

    async def _ssh(self, r, w, ip, sport):
        w.write(BANNER); await w.drain()
        for _ in range(10):
            line = await asyncio.wait_for(r.readline(), 3)
            if not line: break
            text = line.decode(errors="replace").strip()[:80]
            kind = "auth" if ":" in text else "data"
            await self.ev("TCP", ip, sport, SSH_PORT, kind, "ESTABLISHED", f"login attempt {text}" if kind == "auth" else f"data {text}")
            w.write(b"Permission denied, please try again.\r\n"); await w.drain()

    async def _http(self, r, w, ip, sport):
        data = await asyncio.wait_for(r.read(2048), 3)
        text = data.decode(errors="replace")
        first = text.split("\r\n")[0][:80]
        if text.startswith("POST"):
            body = text.split("\r\n\r\n", 1)[-1][:80]
            await self.ev("TCP", ip, sport, HTTP_PORT, "auth", "ESTABLISHED", f"web login {body}")
            w.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
        else:
            await self.ev("TCP", ip, sport, HTTP_PORT, "data", "ESTABLISHED", first)
            w.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(LOGIN) + LOGIN)
        await w.drain()


class UDPService(asyncio.DatagramProtocol):
    def __init__(self, port, hp): self.port, self.hp = port, hp
    def connection_made(self, transport): self.t = transport
    def datagram_received(self, data, addr):
        ip, sport = addr
        if self.hp.is_blocked(ip):
            asyncio.ensure_future(self.hp.ev("UDP", ip, sport, self.port, "blocked", "none", "dropped by firewall rule"))
            return
        # No handshake and no connection state: each datagram stands alone (and the source IP could be spoofed).
        asyncio.ensure_future(self.hp.ev("UDP", ip, sport, self.port, "datagram", "none", f"{len(data)} bytes, hex {data[:8].hex()}"))
        self.t.sendto(data[:2] + b"\x81\x80", addr)

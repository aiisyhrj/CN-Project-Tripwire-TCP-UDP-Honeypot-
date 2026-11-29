"""Tripwire: honeypot + detector + live dashboard.  Run: python main.py  ->  http://127.0.0.1:8000"""
import asyncio, collections, ipaddress, itertools, json, sqlite3, sys, time
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
import analyst
from honeypot import Honeypot

BASE = Path(__file__).parent
db = sqlite3.connect(BASE / "tripwire.db", check_same_thread=False)
db.execute("create table if not exists events(ts, proto, src, sport, dport, kind, state, detail)")
db.execute("create table if not exists alerts(ts, type, src, severity, detail)")

events, alerts = collections.deque(maxlen=500), []
counters, blocked, clients = {"tcp": 0, "udp": 0}, set(), set()
windows, cooldown = collections.defaultdict(collections.deque), {}
aliases = itertools.cycle(["127.0.0.2", "127.0.0.3", "127.0.0.4"])


def detect(e):
    """Sliding-window rules per source IP."""
    now, w = e["ts"], windows[e["src"]]
    w.append((now, e["proto"], e["dport"], e["kind"]))
    while w and now - w[0][0] > 30: w.popleft()
    ports = {d for t, p, d, k in w if p == "TCP" and k == "connect" and now - t <= 5}
    logins = sum(1 for t, p, d, k in w if k == "auth")
    dgrams = sum(1 for t, p, d, k in w if p == "UDP" and now - t <= 5)
    found = []
    if len(ports) >= 8: found.append(("port_scan", "high", f"{len(ports)} distinct TCP ports in 5s"))
    if logins >= 5: found.append(("brute_force", "high", f"{logins} login attempts in 30s"))
    if dgrams >= 15: found.append(("udp_flood", "medium", f"{dgrams} UDP datagrams in 5s"))
    for typ, sev, detail in found:
        if now - cooldown.get((e["src"], typ), 0) > 30:
            cooldown[(e["src"], typ)] = now
            yield dict(ts=now, type=typ, src=e["src"], severity=sev, detail=detail)


async def broadcast(msg):
    for ws in list(clients):
        try: await ws.send_text(json.dumps(msg))
        except Exception: clients.discard(ws)


async def emit(e):
    e["ts"] = time.time()
    events.append(e)
    if e["kind"] == "connect": counters["tcp"] += 1
    if e["kind"] == "datagram": counters["udp"] += 1
    db.execute("insert into events values(?,?,?,?,?,?,?,?)", (e["ts"], e["proto"], e["src"], e["sport"], e["dport"], e["kind"], e["state"], e["detail"]))
    await broadcast({"t": "event", "d": e})
    if e["kind"] == "blocked": return
    for a in detect(e):
        alerts.append(a)
        db.execute("insert into alerts values(?,?,?,?,?)", (a["ts"], a["type"], a["src"], a["severity"], a["detail"]))
        await broadcast({"t": "alert", "d": a})
    db.commit()


hp = Honeypot(emit, lambda ip: ip in blocked)


@asynccontextmanager
async def lifespan(app):
    await hp.start(); yield; hp.stop()

app = FastAPI(lifespan=lifespan)


@app.get("/")
async def index(): return FileResponse(BASE / "static" / "index.html")


@app.websocket("/ws")
async def ws(ws: WebSocket):
    await ws.accept(); clients.add(ws)
    await ws.send_text(json.dumps({"t": "init", "events": list(events)[-200:], "alerts": alerts[-50:], "blocked": sorted(blocked), "counters": counters}))
    try:
        while True: await ws.receive_text()
    except WebSocketDisconnect: clients.discard(ws)


@app.post("/api/simulate/{kind}")
async def simulate(kind: str):
    if kind not in ("scan", "brute", "udp", "all"): raise HTTPException(400, "unknown attack")
    src = next(aliases)
    await asyncio.create_subprocess_exec(sys.executable, str(BASE / "attacker.py"), kind, "--src", src)
    return {"started": kind, "src": src}


@app.post("/api/analyze")
async def analyze(): return await analyst.analyze(alerts, counters)


@app.post("/api/block/{ip}")
async def block(ip: str):
    ipaddress.ip_address(ip); blocked.add(ip)       # human-approved action; honeypot now drops this IP
    await broadcast({"t": "blocked", "d": sorted(blocked)}); return {"blocked": sorted(blocked)}


@app.delete("/api/block/{ip}")
async def unblock(ip: str):
    blocked.discard(ip); await broadcast({"t": "blocked", "d": sorted(blocked)}); return {"blocked": sorted(blocked)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)

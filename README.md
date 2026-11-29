# Tripwire: TCP/UDP Honeypot with Live Dashboard and AI Analyst

A computer-network and security project that runs entirely on one machine. Fake TCP and UDP services listen on the loopback interface, a separate attacker process connects to them, and a web dashboard shows what happens in real time. Rules detect attacks, and an AI analyst explains them and proposes defensive actions that a human approves.

## What it demonstrates

| Assignment requirement | How Tripwire covers it |
|---|---|
| Uses TCP/UDP in the backend | Raw asyncio sockets: TCP servers and UDP datagram listeners (`honeypot.py`) |
| Demonstrates how the protocols work | TCP shows connection state (ESTABLISHED, CLOSED); UDP shows stateless datagrams; the dashboard compares them side by side |
| Uses Agentic AI | Built and tested with an AI coding agent; at runtime an AI analyst reads alerts, writes an incident report and proposes blocks that a human approves |

## Architecture

```
attacker.py --TCP/UDP--> honeypot.py (asyncio) --> main.py: event hub + detector + SQLite
                                                        |  WebSocket
                                                        v
                                              static/index.html (dashboard)
                                                        |
                                                        v
                                    analyst.py --> LLM (Ollama / Groq / Gemini) or rule-based fallback
```

## Screenshots
 
**1. Dashboard before any traffic.** The header lists the listening TCP and UDP ports.
 
![Tripwire dashboard idle](docs/01-dashboard-idle.png)
 
**2. Simulated attacks detected.** Two simulated attackers (127.0.0.1 and 127.0.0.2) triggered port scan, brute force and UDP flood alerts. The live feed shows TCP connections going from ESTABLISHED to CLOSED, and the AI analyst has written an incident report using a local LLM (llama3.2:3b).
 
![Attacks detected with AI report](docs/02-attacks-detected.png)
 
**3. Human-approved blocking.** After the analyst suggested blocking both IPs and the operator approved, the honeypot drops their traffic. The feed shows UDP datagrams marked "dropped by firewall rule".
 
![AI report and blocked traffic](docs/03-ai-report-and-blocking.png)


## Quick start (macOS)

Requires Python 3.9 or newer.

```bash
cd tripwire
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

Open **http://127.0.0.1:8000**, then click **All three** in the top right. Stop the server with `Ctrl+C`.

You can also launch attacks from a second Terminal tab:

```bash
python attacker.py all            # or: scan, brute, udp
python attacker.py all --src 127.0.0.2
```

### Optional: several attacker IPs

By default every attacker is `127.0.0.1`. Add loopback aliases so each simulation comes from a different IP:

```bash
sudo ifconfig lo0 alias 127.0.0.2
sudo ifconfig lo0 alias 127.0.0.3
sudo ifconfig lo0 alias 127.0.0.4
```

Undo with the same commands using `-alias` instead of `alias`. Aliases also disappear after a reboot.

## Listening ports (all bound to 127.0.0.1)

| Port | Protocol | Fake service |
|---|---|---|
| 2222 | TCP | SSH-style banner, logs `user:password` attempts |
| 8080 | TCP | Web admin login page, logs POSTed credentials |
| 9000-9029 | TCP | Decoy ports so a port scan has open ports to find |
| 5354 | UDP | Fake DNS, replies with a short answer |
| 1161 | UDP | Fake SNMP |

Port 5354 is used instead of the standard 5353 because macOS Bonjour (mDNS) already owns 5353.

## Dashboard guide

- **Counters and chart:** TCP connections, UDP datagrams, alerts and blocked IPs. The chart shows events per second for the last minute (blue = TCP, amber = UDP). A port scan appears as a sharp blue spike.
- **TCP and UDP side by side:** the dashed chips (SYN, SYN-ACK, ACK) are the three-way handshake, done by the kernel before the app sees the connection. ESTABLISHED, data and CLOSED light up as events arrive. UDP has no handshake and no state, so each datagram is a single event.
- **Live event feed:** time, protocol, source `IP:port`, destination port, state and details. UDP rows show state `none` because UDP has no connection state.
- **Alerts:** raised by the detection rules below.
- **AI analyst:** writes an incident report, suggests which IPs to block and shows firewall rules for macOS (pf) and Linux (iptables).
- **Approve / Unblock:** the AI only proposes. Approving adds the IP to a blocklist and the honeypot starts dropping its traffic.
- **Top sources and ports:** which IPs and ports got the most traffic.

## Detection rules (`main.py`)

| Alert | Meaning | Trigger |
|---|---|---|
| port_scan | Attacker probing many ports | 8+ distinct TCP ports from one IP within 5 s |
| brute_force | Password guessing | 5+ login attempts from one IP within 30 s |
| udp_flood | UDP probe or flood | 15+ datagrams from one IP within 5 s |

Each alert has a 30-second cooldown per IP and type so it is not repeated for the same burst.

## Free AI analyst setup

The analyst works with any OpenAI-compatible API. The default is Ollama, which runs free on your own machine.

```bash
# 1. Install Ollama from https://ollama.com, then:
ollama pull llama3.2:3b
# 2. Keep Ollama running and click "Analyze alerts" in the dashboard
```

To use a hosted free tier instead, set environment variables before `python main.py`:

```bash
export LLM_BASE_URL=https://api.groq.com/openai/v1
export LLM_API_KEY=your-key
export LLM_MODEL=llama-3.1-8b-instant
```

Free-tier limits change, so check the provider's page. If no LLM is reachable, the dashboard still shows a rule-based summary (`Source: rules`).

## Troubleshooting

| Problem | Fix |
|---|---|
| `Address already in use` on port 8000 or others | An old copy is still running. Press `Ctrl+C` in that Terminal, or run `lsof -i :8000` to find it |
| Header stuck on "Connecting..." | Hard refresh with `Cmd+Shift+R`; make sure `python main.py` is still running; check the browser Console for errors |
| All attackers show `127.0.0.1` | Add the loopback aliases above |
| You approved a block and the simulator went silent | You blocked `127.0.0.1`. Click **Unblock** in the Blocked IPs panel |
| `LLM unavailable` in the AI panel | Install and start Ollama, or set the `LLM_*` variables. Rule-based fallback is used meanwhile |
| Text looks different (font) | The Google font needs internet; the page falls back to a system font offline |


## Suggested demo script

1. Show the quiet dashboard and explain the ports on the header.
2. Click **Port scan**: the blue spike appears and a port_scan alert fires.
3. Click **Brute force**: login attempts appear in the feed and a brute_force alert fires.
4. Click **UDP probe**: amber bars appear, and the UDP chips light up with state `none`.
5. Point at the TCP/UDP panel and explain handshake vs connectionless.
6. Click **Analyze alerts**, read the report, then **Approve** a block and show the traffic being dropped.

## Security notes

- Everything binds to `127.0.0.1`; nothing outside your computer can reach the honeypot.
- Use `attacker.py` only against your own machine.
- Attacker-controlled text (usernames, passwords, payloads) is escaped before it is displayed, which prevents the dashboard from running injected HTML or scripts (XSS).
- The AI never changes anything by itself. A person approves each block.
- Limits: loopback has no real packet loss or latency, and the blocklist is application-level, not an operating system firewall.

## Project files

- `main.py` event hub, SQLite log (`tripwire.db`), detection rules, FastAPI and WebSocket server
- `honeypot.py` fake TCP and UDP services
- `analyst.py` AI incident report and firewall rule suggestions
- `attacker.py` port scan, brute force and UDP probe simulator
- `static/index.html` dashboard

---------------------------------------
Siti Aisyah R - 
Dept. Computer and Information Security

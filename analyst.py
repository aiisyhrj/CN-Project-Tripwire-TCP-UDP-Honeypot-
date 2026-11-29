"""AI analyst: rules decide WHAT happened, the LLM explains it. Works with any OpenAI-compatible API."""
import asyncio, collections, json, os, urllib.request

BASE = os.getenv("LLM_BASE_URL", "http://localhost:11434/v1")   # Ollama by default (free, local)
MODEL = os.getenv("LLM_MODEL", "llama3.2:3b")
KEY = os.getenv("LLM_API_KEY", "ollama")


def _llm(prompt):
    body = json.dumps({"model": MODEL, "temperature": 0.2, "messages": [
        {"role": "system", "content": "You are a SOC analyst. Be concise and factual. Use only the data given."},
        {"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(BASE.rstrip("/") + "/chat/completions", body,
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {KEY}"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)["choices"][0]["message"]["content"].strip()


async def analyze(alerts, counters):
    by_ip = collections.defaultdict(list)
    for a in alerts: by_ip[a["src"]].append(a)
    actions = [{"ip": ip, "reason": ", ".join(sorted({a["type"] for a in al}))} for ip, al in by_ip.items()]
    rules = [f"macOS pf:  block drop quick from {x['ip']} to any\n  Linux:     iptables -A INPUT -s {x['ip']} -j DROP" for x in actions]
    if not alerts:
        return dict(source="rules", summary="No alerts yet. Run a simulated attack and analyze again.", actions=[], rules=[])
    facts = "\n".join(f"- {a['src']}: {a['type']} ({a['severity']}) {a['detail']}" for a in alerts[-15:])
    prompt = (f"Honeypot totals: {counters['tcp']} TCP connections, {counters['udp']} UDP datagrams.\nAlerts:\n{facts}\n\n"
              "Write an incident report under 120 words: what happened, how the attacker behaved, "
              "why TCP vs UDP matters here, and what to do next.")
    try:
        summary, source = await asyncio.to_thread(_llm, prompt), f"LLM ({MODEL})"
    except Exception as e:  # LLM offline or rate-limited: the dashboard still works
        summary = "LLM unavailable (" + type(e).__name__ + "). Rule-based summary: " + "; ".join(
            f"{x['ip']} triggered {x['reason']}" for x in actions)
        source = "rules"
    return dict(source=source, summary=summary, actions=actions, rules=rules)

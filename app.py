#!/usr/bin/env python3
"""
Mutual Watch — lightweight HTTP / TLS health sentinel.

Pure Python stdlib, zero third-party dependencies, tiny memory footprint.
Configuration comes entirely from environment variables; the repository
contains no targets, domains, tokens or chat ids.
"""

from __future__ import annotations

import html
import json
import math
import os
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UA = "MutualSentinel/1.0"

PORT = int(os.environ.get("PORT", "8080") or "8080")
CHECK_INTERVAL_SEC = max(1, int(os.environ.get("CHECK_INTERVAL_SEC", "180") or "180"))
FAIL_THRESHOLD = max(1, int(os.environ.get("FAIL_THRESHOLD", "2") or "2"))
TLS_WARN_DAYS = int(os.environ.get("TLS_WARN_DAYS", "14") or "14")
TITLE = (os.environ.get("TITLE", "").strip() or "Sentinel · Mutual Watch")
NOTIFY_ON_START = os.environ.get("NOTIFY_ON_START", "0").strip() == "1"

TG_BOT_TOKEN = os.environ.get("TG_BOT_TOKEN", "").strip()
TG_CHAT_ID = os.environ.get("TG_CHAT_ID", "").strip()
TG_API_BASE = os.environ.get("TG_API_BASE", "https://api.telegram.org").rstrip("/")
NTFY_URL = os.environ.get("NTFY_URL", "").strip()

TLS_WARN_REPEAT_SEC = 86400


def log(msg: str) -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sys.stdout.write(f"{stamp} {msg}\n")
    sys.stdout.flush()


def iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# Configuration (targets arrive only via TARGETS_JSON)
# --------------------------------------------------------------------------

def load_targets() -> list[dict]:
    raw = os.environ.get("TARGETS_JSON", "").strip()
    if not raw:
        log("[config] TARGETS_JSON is empty")
        return []
    try:
        data = json.loads(raw)
    except Exception as e:
        log(f"[config] TARGETS_JSON invalid json ({type(e).__name__})")
        return []
    if not isinstance(data, list):
        log("[config] TARGETS_JSON must be a JSON list")
        return []
    out: list[dict] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        url = str(item.get("url") or "").strip()
        if not name or not url:
            continue
        expect = item.get("expect_status", [200])
        if isinstance(expect, int):
            expect = [expect]
        if not isinstance(expect, list) or not expect:
            expect = [200]
        try:
            expect = [int(x) for x in expect]
        except Exception:
            expect = [200]
        cfg = {
            "name": name,
            "url": url,
            "expect_status": expect,
            "check_tls": bool(item.get("check_tls", False)),
            "timeout": float(item.get("timeout", 12) or 12),
            "expect_substr": item.get("expect_substr") or None,
            "forbid_substr": item.get("forbid_substr") or None,
        }
        out.append(cfg)
    return out


# --------------------------------------------------------------------------
# Checks
# --------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = urllib.request.build_opener(_NoRedirect)


def classify_error(e: Exception) -> str:
    if isinstance(e, (socket.timeout, TimeoutError)):
        return "timeout"
    if isinstance(e, urllib.error.URLError):
        r = getattr(e, "reason", None)
        if isinstance(r, (socket.timeout, TimeoutError)):
            return "timeout"
        if isinstance(r, ConnectionRefusedError):
            return "connection refused"
        if isinstance(r, socket.gaierror):
            return "dns error"
        if isinstance(r, ssl.SSLError):
            return "tls error"
        return "unreachable"
    if isinstance(e, ConnectionRefusedError):
        return "connection refused"
    if isinstance(e, ssl.SSLError):
        return "tls error"
    return "unreachable"


def http_check(cfg: dict) -> dict:
    timeout = cfg["timeout"]
    req = urllib.request.Request(
        cfg["url"], headers={"User-Agent": UA, "Accept": "*/*"}, method="GET"
    )
    started = time.monotonic()
    status = None
    body = b""
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            status = resp.status
            try:
                body = resp.read(200_000)
            except Exception:
                body = b""
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            body = e.read(200_000)
        except Exception:
            body = b""
    except Exception as e:
        ms = int((time.monotonic() - started) * 1000)
        return {"ok": False, "status_code": None, "latency_ms": ms, "reason": classify_error(e)}

    ms = int((time.monotonic() - started) * 1000)
    text = body.decode("utf-8", "replace")

    if status not in cfg["expect_status"]:
        return {"ok": False, "status_code": status, "latency_ms": ms, "reason": f"HTTP {status}"}

    forbid = cfg.get("forbid_substr")
    if forbid:
        items = forbid if isinstance(forbid, list) else [forbid]
        for f in items:
            if f and isinstance(f, str) and f in text:
                return {"ok": False, "status_code": status, "latency_ms": ms, "reason": "challenge page"}

    expect_sub = cfg.get("expect_substr")
    if expect_sub and expect_sub not in text:
        return {"ok": False, "status_code": status, "latency_ms": ms, "reason": "content mismatch"}

    return {"ok": True, "status_code": status, "latency_ms": ms, "reason": ""}


def tls_days_left(host: str, port: int, timeout: float) -> int | None:
    # Verify the certificate chain but skip hostname matching so we only read
    # the expiry date (the HTTP check already proves the endpoint answers).
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
    not_after = (cert or {}).get("notAfter")
    if not not_after:
        return None
    exp = ssl.cert_time_to_seconds(not_after)
    return int(math.floor((exp - time.time()) / 86400.0))


# --------------------------------------------------------------------------
# Notifications
# --------------------------------------------------------------------------

def send_tg(text: str) -> bool:
    if not (TG_BOT_TOKEN and TG_CHAT_ID):
        return False
    url = f"{TG_API_BASE}/bot{TG_BOT_TOKEN}/sendMessage"
    payload = urllib.parse.urlencode(
        {"chat_id": TG_CHAT_ID, "text": text, "disable_web_page_preview": "true"}
    ).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"User-Agent": UA}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            ok = 200 <= r.status < 300
    except Exception as e:
        log(f"[notify] tg_ok=False err={type(e).__name__}")
        return False
    log(f"[notify] tg_ok={ok}")
    return ok


def send_ntfy(text: str, priority: str = "default", tags: str = "satellite") -> bool:
    if not NTFY_URL:
        return False
    safe_title = "".join(ch for ch in TITLE if 32 <= ord(ch) < 127).strip() or "Mutual Watch"
    req = urllib.request.Request(
        NTFY_URL,
        data=text.encode("utf-8"),
        headers={
            "User-Agent": UA,
            "Title": safe_title,
            "Priority": priority,
            "Tags": tags,
            "Content-Type": "text/plain; charset=utf-8",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            ok = 200 <= r.status < 300
    except Exception as e:
        log(f"[notify] ntfy_ok=False err={type(e).__name__}")
        return False
    log(f"[notify] ntfy_ok={ok}")
    return ok


def notify(kind: str, text: str, priority: str = "default", tags: str = "satellite") -> None:
    tg_ok = send_tg(text) if (TG_BOT_TOKEN and TG_CHAT_ID) else False
    ntfy_ok = send_ntfy(text, priority=priority, tags=tags) if NTFY_URL else False
    log(f"[notify] kind={kind} tg_ok={tg_ok} ntfy_ok={ntfy_ok}")


# --------------------------------------------------------------------------
# State machine
# --------------------------------------------------------------------------

class TargetState:
    __slots__ = (
        "name", "cfg", "ok", "status_code", "latency_ms", "tls_days",
        "last_check_utc", "consecutive_fails", "checks", "ok_checks",
        "alerted_down", "tls_warn_ts", "reason",
    )

    def __init__(self, cfg: dict):
        self.name: str = cfg["name"]
        self.cfg: dict = cfg
        self.ok: bool | None = None
        self.status_code: int | None = None
        self.latency_ms: int | None = None
        self.tls_days: int | None = None
        self.last_check_utc: str | None = None
        self.consecutive_fails: int = 0
        self.checks: int = 0
        self.ok_checks: int = 0
        self.alerted_down: bool = False
        self.tls_warn_ts: float = 0.0
        self.reason: str = ""


STATES: list[TargetState] = [TargetState(c) for c in load_targets()]
LOCK = threading.Lock()


def _safe_log_name(name: str) -> str:
    return name.replace('"', "'").replace("\n", " ")[:60]


def check_round() -> None:
    for st in STATES:
        cfg = st.cfg
        res = http_check(cfg)
        now = time.time()

        tls_days = None
        if cfg.get("check_tls"):
            parts = urllib.parse.urlsplit(cfg["url"])
            if parts.scheme == "https" and parts.hostname:
                try:
                    tls_days = tls_days_left(parts.hostname, parts.port or 443, cfg["timeout"])
                except Exception:
                    tls_days = None

        alert_kind = None
        alert_text = ""
        priority = "default"
        tags = "satellite"

        with LOCK:
            st.last_check_utc = iso_utc(now)
            st.status_code = res["status_code"]
            st.latency_ms = res["latency_ms"]
            st.tls_days = tls_days
            st.checks += 1

            if res["ok"]:
                st.ok = True
                st.ok_checks += 1
                st.consecutive_fails = 0
                st.reason = ""
                if st.alerted_down:
                    st.alerted_down = False
                    alert_kind = "UP"
                    priority = "default"
                    tags = "white_check_mark"
                    alert_text = (
                        f"🟢 RECOVERED · {st.name}\n"
                        f"Back online · {st.latency_ms} ms · HTTP {st.status_code}\n"
                        f"{st.last_check_utc}"
                    )
                if (
                    cfg.get("check_tls")
                    and st.tls_days is not None
                    and st.tls_days <= TLS_WARN_DAYS
                    and now - st.tls_warn_ts >= TLS_WARN_REPEAT_SEC
                ):
                    st.tls_warn_ts = now
                    exp_date = datetime.now(timezone.utc) + timedelta(days=st.tls_days)
                    alert_kind = "TLS_WARN"
                    priority = "high" if st.tls_days <= 3 else "default"
                    tags = "warning"
                    warn_text = (
                        f"🟠 TLS EXPIRING · {st.name}\n"
                        f"Certificate expires in {st.tls_days} days "
                        f"({exp_date.strftime('%Y-%m-%d')} UTC)\n"
                        f"{st.last_check_utc}"
                    )
                    alert_text = (alert_text + "\n\n" + warn_text) if alert_text else warn_text
            else:
                st.ok = False
                st.reason = res["reason"]
                st.consecutive_fails += 1
                if st.consecutive_fails >= FAIL_THRESHOLD and not st.alerted_down:
                    st.alerted_down = True
                    alert_kind = "DOWN"
                    priority = "high"
                    tags = "rotating_light"
                    alert_text = (
                        f"🔴 DOWN · {st.name}\n"
                        f"Failed {st.consecutive_fails}× in a row · {res['reason']}\n"
                        f"{st.last_check_utc}"
                    )

            log(
                f'[check] name="{_safe_log_name(st.name)}" state={"up" if st.ok else "down"} '
                f"status={st.status_code if st.status_code is not None else '-'} "
                f"latency_ms={st.latency_ms if st.latency_ms is not None else '-'} "
                f"tls_days={st.tls_days if st.tls_days is not None else '-'} "
                f"fails={st.consecutive_fails}"
                + (f" reason={st.reason}" if st.reason else "")
            )

        if alert_kind and alert_text:
            notify(alert_kind, alert_text, priority=priority, tags=tags)


def send_start_summary() -> None:
    lines = [f"🛰️ {TITLE} started", f"Interval {CHECK_INTERVAL_SEC}s · threshold {FAIL_THRESHOLD}×"]
    with LOCK:
        up = sum(1 for s in STATES if s.ok)
        lines.append(f"{up}/{len(STATES)} targets up")
        for s in STATES:
            if s.ok:
                tls = f" · TLS {s.tls_days}d" if s.tls_days is not None else ""
                lines.append(f"✅ {s.name} · {s.latency_ms} ms · HTTP {s.status_code}{tls}")
            else:
                lines.append(f"❌ {s.name} · {s.reason or 'no check yet'}")
    notify("START", "\n".join(lines), priority="default", tags="satellite")


def worker() -> None:
    first = True
    while True:
        try:
            check_round()
            if first and NOTIFY_ON_START:
                send_start_summary()
        except Exception as e:
            log(f"[loop] error={type(e).__name__}")
        first = False
        time.sleep(CHECK_INTERVAL_SEC)


# --------------------------------------------------------------------------
# HTTP server
# --------------------------------------------------------------------------

def snapshot() -> dict:
    with LOCK:
        targets = []
        for s in STATES:
            uptime = round(100.0 * s.ok_checks / s.checks, 1) if s.checks else None
            targets.append({
                "name": s.name,
                "ok": s.ok,
                "status_code": s.status_code,
                "latency_ms": s.latency_ms,
                "tls_days": s.tls_days,
                "last_check_utc": s.last_check_utc,
                "consecutive_fails": s.consecutive_fails,
                "uptime_pct": uptime,
            })
        return {
            "title": TITLE,
            "generated_utc": iso_utc(time.time()),
            "interval_sec": CHECK_INTERVAL_SEC,
            "fail_threshold": FAIL_THRESHOLD,
            "targets": targets,
        }


PAGE_CSS = """
:root{color-scheme:light dark;--bg:#f4f6fa;--card:#ffffff;--fg:#161c26;--muted:#5c6675;--line:#e3e8f0;--up:#128a4c;--upbg:#e6f6ec;--dn:#c62b2b;--dnbg:#fdeaea;--warn:#b26a00;--warnbg:#fff3dd;--shadow:0 1px 2px rgba(16,24,40,.06),0 1px 3px rgba(16,24,40,.08)}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#171c24;--fg:#e8edf4;--muted:#94a0b2;--line:#262e3a;--up:#4ad58a;--upbg:#12301f;--dn:#ff7b7b;--dnbg:#3a1717;--warn:#ffc061;--warnbg:#352811;--shadow:none}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans TC","Noto Sans SC","PingFang TC","Microsoft JhengHei",sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:960px;margin:0 auto;padding:22px 16px 40px}
header{display:flex;flex-wrap:wrap;align-items:baseline;gap:6px 14px;margin-bottom:6px}
h1{font-size:21px;margin:0;letter-spacing:.2px}
.sub{color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-top:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 16px;box-shadow:var(--shadow)}
.card-top{display:flex;align-items:center;justify-content:space-between;gap:10px}
.name{font-weight:650;font-size:16px;word-break:break-word}
.pill{font-size:12px;font-weight:700;padding:3px 10px;border-radius:999px;white-space:nowrap}
.pill.up{color:var(--up);background:var(--upbg)}
.pill.down{color:var(--dn);background:var(--dnbg)}
.pill.warn{color:var(--warn);background:var(--warnbg)}
.pill.idle{color:var(--muted);background:var(--line)}
.metrics{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 12px;margin-top:12px}
.m label{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.4px;color:var(--muted)}
.m b{font-size:15px;font-weight:650;font-variant-numeric:tabular-nums}
.m .small{font-size:13px;font-weight:500}
.tc{grid-column:1/-1}
footer{margin-top:22px;color:var(--muted);font-size:12px;text-align:center}
"""


def _fmt_time_pair(iso: str | None) -> tuple[str, str]:
    if not iso:
        return ("—", "—")
    try:
        dt = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except Exception:
        return (html.escape(iso), "—")
    cst = dt.astimezone(timezone(timedelta(hours=8)))
    return (dt.strftime("%H:%M:%S UTC"), cst.strftime("%H:%M:%S CST"))


def card_html(t: dict) -> str:
    name = html.escape(str(t["name"]))
    ok = t.get("ok")
    status = t.get("status_code")
    lat = t.get("latency_ms")
    tls = t.get("tls_days")
    fails = t.get("consecutive_fails") or 0
    uptime = t.get("uptime_pct")
    utc, cst = _fmt_time_pair(t.get("last_check_utc"))

    if ok is True:
        cls, label = "up", "Up · 正常"
        if tls is not None and tls <= TLS_WARN_DAYS:
            cls, label = "warn", f"Up · TLS {tls}d"
    elif ok is False:
        cls, label = "down", "Down · 離線"
    else:
        cls, label = "idle", "Checking…"

    lat_txt = f"{lat} ms" if isinstance(lat, (int, float)) else "—"
    code_txt = f"HTTP {status}" if status is not None else "—"
    tls_txt = f"{tls} d" if tls is not None else "—"
    up_txt = f"{uptime}%" if uptime is not None else "—"
    fails_txt = str(fails) if isinstance(fails, int) else "—"

    return (
        f'<div class="card">'
        f'<div class="card-top"><span class="name">{name}</span>'
        f'<span class="pill {cls}">{html.escape(label)}</span></div>'
        f'<div class="metrics">'
        f'<div class="m"><label>Latency</label><b>{html.escape(lat_txt)}</b></div>'
        f'<div class="m"><label>Status</label><b>{html.escape(code_txt)}</b></div>'
        f'<div class="m"><label>TLS left</label><b>{html.escape(tls_txt)}</b></div>'
        f'<div class="m"><label>Uptime</label><b>{html.escape(up_txt)}</b></div>'
        f'<div class="m"><label>Fails in a row</label><b>{html.escape(fails_txt)}</b></div>'
        f'<div class="m tc"><label>Last checked</label><b class="small">{utc} · {cst}</b></div>'
        f'</div></div>'
    )


PAGE_JS = """
<script>
const THRESHOLD = __THRESHOLD__;
function pair(iso){
  if(!iso) return ["—","—"];
  const d = new Date(iso);
  if(isNaN(d)) return [String(iso),"—"];
  const p = n => String(n).padStart(2,"0");
  const u = p(d.getUTCHours())+":"+p(d.getUTCMinutes())+":"+p(d.getUTCSeconds())+" UTC";
  const c = new Date(d.getTime()+8*3600*1000);
  const s = p(c.getUTCHours())+":"+p(c.getUTCMinutes())+":"+p(c.getUTCSeconds())+" CST";
  return [u,s];
}
function el(tag, cls, text){const e=document.createElement(tag); if(cls) e.className=cls; if(text!==undefined) e.textContent=text; return e;}
function render(d){
  const grid = document.getElementById("grid");
  grid.textContent = "";
  (d.targets||[]).forEach(t=>{
    const card = el("div","card");
    const top = el("div","card-top");
    top.appendChild(el("span","name",t.name));
    let cls="idle", label="Checking…";
    if(t.ok===true){cls="up"; label="Up · 正常"; if(t.tls_days!==null && t.tls_days!==undefined && t.tls_days<=THRESHOLD){cls="warn"; label="Up · TLS "+t.tls_days+"d";}}
    else if(t.ok===false){cls="down"; label="Down · 離線";}
    top.appendChild(el("span","pill "+cls,label));
    card.appendChild(top);
    const met = el("div","metrics");
    const add = (label,val,extra)=>{const m=el("div","m"+(extra?" "+extra:"")); m.appendChild(el("label","",label)); m.appendChild(el("b",extra==="tc"?"small":"",val)); met.appendChild(m);};
    add("Latency", t.latency_ms==null?"—":t.latency_ms+" ms");
    add("Status", t.status_code==null?"—":"HTTP "+t.status_code);
    add("TLS left", t.tls_days==null?"—":t.tls_days+" d");
    add("Uptime", t.uptime_pct==null?"—":t.uptime_pct+"%");
    add("Fails in a row", t.consecutive_fails==null?"—":String(t.consecutive_fails));
    const tt = pair(t.last_check_utc);
    add("Last checked", tt[0]+" · "+tt[1], "tc");
    card.appendChild(met);
    grid.appendChild(card);
  });
  const g = document.getElementById("gen");
  if(g && d.generated_utc){ g.textContent = pair(d.generated_utc)[0]+" · "+pair(d.generated_utc)[1]; }
}
async function refresh(){
  try{
    const r = await fetch("/api/status",{cache:"no-store"});
    if(!r.ok) return;
    render(await r.json());
  }catch(e){}
}
setInterval(refresh, 60000);
document.addEventListener("visibilitychange", ()=>{ if(!document.hidden) refresh(); });
</script>
""".replace("__THRESHOLD__", str(TLS_WARN_DAYS))


def render_page(snap: dict) -> str:
    title = html.escape(str(snap["title"]))
    cards = "".join(card_html(t) for t in snap["targets"])
    if not cards:
        cards = '<div class="card"><div class="name">No targets configured</div></div>'
    gen_utc, gen_cst = _fmt_time_pair(snap["generated_utc"])
    return f"""<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{title}</title>
<style>{PAGE_CSS}</style>
</head>
<body>
<div class="wrap">
<header>
  <h1>{title}</h1>
  <span class="sub">HTTP / TLS mutual watch · every {int(snap["interval_sec"])}s</span>
</header>
<div class="sub">Updated <span id="gen">{gen_utc} · {gen_cst}</span></div>
<div class="grid" id="grid">{cards}</div>
<footer>Powered by mutual watch · auto-refresh 60s</footer>
</div>
{PAGE_JS}
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "MutualWatch/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):  # keep stdout clean & free of client details
        return

    def _send(self, code: int, ctype: str, body: bytes, cache: str = "no-store"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except Exception:
                pass

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/health":
            self._send(200, "text/plain; charset=utf-8", b"ok")
        elif path == "/api/status":
            body = json.dumps(snapshot(), ensure_ascii=False).encode("utf-8")
            self._send(200, "application/json; charset=utf-8", body)
        elif path in ("/", "/index.html"):
            page = render_page(snapshot()).encode("utf-8")
            self._send(200, "text/html; charset=utf-8", page)
        elif path == "/favicon.ico":
            self._send(204, "image/x-icon", b"")
        else:
            self._send(404, "text/plain; charset=utf-8", b"not found")

    def do_HEAD(self):
        self.do_GET()


def main() -> None:
    log(f"[start] {TITLE} · port={PORT} interval={CHECK_INTERVAL_SEC}s "
        f"threshold={FAIL_THRESHOLD} tls_warn_days={TLS_WARN_DAYS} targets={len(STATES)}")
    log(f"[start] notify tg={'on' if (TG_BOT_TOKEN and TG_CHAT_ID) else 'off'} "
        f"ntfy={'on' if NTFY_URL else 'off'} notify_on_start={NOTIFY_ON_START}")
    t = threading.Thread(target=worker, name="checker", daemon=True)
    t.start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

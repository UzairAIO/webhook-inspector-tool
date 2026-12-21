"""AIO Inspector: a webhook dashboard for the local tunnel, loaded into mitmweb with -s."""
import asyncio
import base64
import csv
import datetime
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import time
from collections import OrderedDict
from urllib.parse import urlsplit

import tornado.web
from mitmproxy import connection, ctx, flow, http
from mitmproxy import io as mio
from mitmproxy.addons.savehar import SaveHar

DEFAULT_ROUTES = "POST /api/webhook/payment-webhook/adyen,POST /api/webhook/platform,POST /api/webhook/onboarding-adyen"
DELIVER_TIMEOUT = 120
OPEN_SECS = 300  # a request a page reported as open stays this long, even past dash_max_flows
MAX_BODY = 256 * 1024
LOG_TAIL = 40 * 1024 * 1024
PAGE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "webhook_inspector.html")
ZERO_DECIMAL = {"JPY", "KRW", "VND", "CLP", "ISK", "XOF", "XAF", "UGX", "PYG", "RWF", "KMF", "GNF", "DJF", "BIF", "XPF", "VUV"}
THREE_DECIMAL = {"BHD", "KWD", "OMR", "JOD", "TND", "LYD", "IQD"}
TOKEN_RE = re.compile(r'(-)?(?:([A-Za-z]+):)?("(?:[^"\\]|\\.)*"|\S+)')
NUM_RE = re.compile(r"(>=|<=|>|<|=)?\s*(-?\d+(?:\.\d+)?)")
LOG_TS = re.compile(r"(\d{1,2})/(\d{1,2})/(\d{4}), (\d{1,2}):(\d{2}):(\d{2})\s*([AP]M)")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
FILTER_KEYS = {"event", "status", "method", "path", "psp", "ref", "success", "amount", "body", "resp", "response",
               "header", "h", "field", "key", "ms", "is", "has", "from", "ip", "note", "hmac", "account"}
HMAC_KEYS = ("ADYEN_PAYMENT_HMAC_KEY", "ADYEN_PLATFORM_TRANSFER_HMAC_KEY", "ADYEN_PLATFORM_TRANSACTION_HMAC_KEY", "ADYEN_ONBOARDING_HMAC_KEY")

# AIO wordmark (header) and favicon (same look as the web dashboard's favicon), paths from its AIOLogo component.
LOGO = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1874.34 903.08" role="img" aria-label="AIO"><g fill="#F9674E"><path d="M942.36,0c-48.63,0-88.32,39.69-88.32,88.32s39.56,88.32,88.32,88.32,88.32-39.69,88.32-88.32S990.99,0,942.36,0ZM942.36,132.89c-24.66,0-44.57-19.91-44.57-44.57s20.05-44.57,44.57-44.57,44.57,19.91,44.57,44.57-19.91,44.57-44.57,44.57Z"/><path d="M1874.29,658.89v-188.43c0-50.66-6.64-124.35-64.07-179.35l.14.14c-55.27-52.97-128.69-59.2-179.22-59.2h-256.43c-57.17,0-129.64,6.91-183.83,60.82-25.74,25.47-43.35,57.84-52.29,96.18-5.42,23.16-7.99,49.04-7.99,81.41v.27c0,.1,0,1.96,0,5.52-.03,0-.05.02-.08.03v151.85c0,36.46,29.87,66.02,66.72,66.02s66.72-29.56,66.72-66.02v-199.79c4.96-36.7,36.39-64.99,74.45-64.99h328.69c41.5,0,75.15,33.65,75.15,75.15v255.65c0,41.5-33.65,75.15-75.15,75.15h-28.57c-2.4.16-4.82.26-7.26.26h-669.46c-96.45,0-142.91-59.6-170.95-99.84l-238.15-380.79c-23.03-37.52-50.93-58.86-109.59-58.86s-87.51,21.34-110.54,58.86l-241.36,384.15s-.1-.02-.15-.03L10.12,801.53c-19.44,30.85-10.03,71.71,21,91.27,31.04,19.56,71.96,10.41,91.39-20.44l30.53-48.45c5.43-8.22,10.93-17.04,16.71-26.43,3.38-5.38,9.34-14.88,17.27-27.5l53-84.12c-.05,0-.1-.02-.15-.02,81.76-130.16,202.7-322.66,202.7-322.66l226.77,362.64c82.63,123.68,169.74,176.37,289.75,176.37h619.83l83.78.56c116.97,0,211.58-95.4,211.58-213.08v-21.5s.07,0,0,0c.11-3.06,0-6.19,0-9.28Z"/><rect x="876.34" y="233.43" width="132.04" height="460.73" rx="66.02" ry="66.02"/></g></svg>"""

ICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="AIO Inspector"><g fill="#F9674E" transform="translate(2 17.55) scale(0.03201)"><path d="M942.36,0c-48.63,0-88.32,39.69-88.32,88.32s39.56,88.32,88.32,88.32,88.32-39.69,88.32-88.32S990.99,0,942.36,0ZM942.36,132.89c-24.66,0-44.57-19.91-44.57-44.57s20.05-44.57,44.57-44.57,44.57,19.91,44.57,44.57-19.91,44.57-44.57,44.57Z"/><path d="M1874.29,658.89v-188.43c0-50.66-6.64-124.35-64.07-179.35l.14.14c-55.27-52.97-128.69-59.2-179.22-59.2h-256.43c-57.17,0-129.64,6.91-183.83,60.82-25.74,25.47-43.35,57.84-52.29,96.18-5.42,23.16-7.99,49.04-7.99,81.41v.27c0,.1,0,1.96,0,5.52-.03,0-.05.02-.08.03v151.85c0,36.46,29.87,66.02,66.72,66.02s66.72-29.56,66.72-66.02v-199.79c4.96-36.7,36.39-64.99,74.45-64.99h328.69c41.5,0,75.15,33.65,75.15,75.15v255.65c0,41.5-33.65,75.15-75.15,75.15h-28.57c-2.4.16-4.82.26-7.26.26h-669.46c-96.45,0-142.91-59.6-170.95-99.84l-238.15-380.79c-23.03-37.52-50.93-58.86-109.59-58.86s-87.51,21.34-110.54,58.86l-241.36,384.15s-.1-.02-.15-.03L10.12,801.53c-19.44,30.85-10.03,71.71,21,91.27,31.04,19.56,71.96,10.41,91.39-20.44l30.53-48.45c5.43-8.22,10.93-17.04,16.71-26.43,3.38-5.38,9.34-14.88,17.27-27.5l53-84.12c-.05,0-.1-.02-.15-.02,81.76-130.16,202.7-322.66,202.7-322.66l226.77,362.64c82.63,123.68,169.74,176.37,289.75,176.37h619.83l83.78.56c116.97,0,211.58-95.4,211.58-213.08v-21.5s.07,0,0,0c.11-3.06,0-6.19,0-9.28Z"/><rect x="876.34" y="233.43" width="132.04" height="460.73" rx="66.02" ry="66.02"/></g></svg>"""

FAVICON = "/favicon.svg?v=" + hashlib.md5(ICON.encode()).hexdigest()[:8]  # new URL whenever the icon changes, so browsers drop the cached one

LOCKED = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>AIO Inspector · locked</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#F6F6F6;color:#242528;font:15px/1.5 Poppins,system-ui,sans-serif}
.card{max-width:440px;padding:32px;border:1px solid #E9E9F4;border-radius:14px;background:#fff;text-align:center}
img{width:48px;height:48px}h1{font-size:18px;margin:14px 0 6px}p{color:#53575D;margin:0}code{color:#C22D13}
@media (prefers-color-scheme:dark){body{background:#17181A;color:#F4F4F4}.card{background:#1E1F22;border-color:#2C2E33}p{color:#B7BAC3}code{color:#FF8F7A}}</style></head>
<body><div class="card"><img src="/favicon.svg" alt=""><h1>This inspector link has expired</h1>
<p>Open the <code>Inspector:</code> link printed in the terminal that started it. It changes every time the inspector starts.</p></div></body></html>""".replace("/favicon.svg", FAVICON)


def amount_parts(amount):
    if not isinstance(amount, dict) or amount.get("value") is None:
        return None, None
    cur = amount.get("currency") or ""
    digits = 2
    if cur in ZERO_DECIMAL:
        digits = 0
    elif cur in THREE_DECIMAL:
        digits = 3
    try:
        major = int(amount["value"]) / 10 ** digits
    except (TypeError, ValueError):
        return None, None
    return f"{cur} {major:,.{digits}f}".strip(), major


def summarize(text):
    """Pull the useful fields out of an Adyen standard notification or a typed platform event."""
    try:
        d = json.loads(text)
    except (ValueError, TypeError):
        return None, None
    if not isinstance(d, dict):
        return None, None
    items = d.get("notificationItems")
    if isinstance(items, list) and items and isinstance(items[0], dict):
        it = items[0].get("NotificationRequestItem") or {}
        ok = it.get("success")
        label, major = amount_parts(it.get("amount"))
        return {
            "kind": "adyen",
            "event": it.get("eventCode"),
            "success": None if ok is None else str(ok).lower() == "true",
            "amount": label,
            "pspReference": it.get("pspReference"),
            "originalReference": it.get("originalReference"),
            "merchantReference": it.get("merchantReference"),
            "merchantAccount": it.get("merchantAccountCode"),
            "paymentMethod": it.get("paymentMethod"),
            "reason": it.get("reason"),
            "live": d.get("live"),
            "items": len(items),
        }, major
    if isinstance(d.get("type"), str):
        data = d.get("data") if isinstance(d.get("data"), dict) else {}
        transfer = data.get("transfer") if isinstance(data.get("transfer"), dict) else {}
        cat = next((c for c in (data.get("categoryData"), transfer.get("categoryData")) if isinstance(c, dict)), {})
        label, major = amount_parts(data.get("amount"))
        return {
            "kind": "event",
            "event": d["type"],
            "id": data.get("id"),
            "status": data.get("status"),
            "amount": label,
            "reference": data.get("reference"),
            "merchantReference": cat.get("paymentMerchantReference"),
            "originalReference": cat.get("pspPaymentReference"),
            "environment": d.get("environment"),
        }, major
    return None, None


def js_str(v):
    """String(v) as the backend's JavaScript verifier computes it."""
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def adyen_item_sig(item, key):
    amt = item.get("amount") if isinstance(item.get("amount"), dict) else {}
    fields = (item.get("pspReference"), item.get("originalReference"), item.get("merchantAccountCode"),
              item.get("merchantReference"), amt.get("value"), amt.get("currency"), item.get("eventCode"), item.get("success"))
    msg = ":".join(js_str(f) for f in fields)
    return base64.b64encode(hmac.new(key, msg.encode(), hashlib.sha256).digest()).decode()


def sig_equal(a, b):
    try:
        return hmac.compare_digest(base64.b64decode(a), base64.b64decode(b))
    except (ValueError, TypeError):
        return False


def platform_key_name(d, path):
    t = d.get("type") if isinstance(d, dict) else None
    if isinstance(t, str) and t.startswith("balancePlatform.transfer."):
        return "ADYEN_PLATFORM_TRANSFER_HMAC_KEY"
    if isinstance(t, str) and t.startswith("balancePlatform.transaction."):
        return "ADYEN_PLATFORM_TRANSACTION_HMAC_KEY"
    if "onboarding" in path.lower():
        return "ADYEN_ONBOARDING_HMAC_KEY"
    return None


def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield k, v
            yield from walk(v)
    elif isinstance(o, list):
        for v in o:
            yield from walk(v)


def num_match(expr, x):
    m = NUM_RE.fullmatch(expr.strip())
    if not m or x is None:
        return False
    op, n = m.group(1) or "=", float(m.group(2))
    return {"=": x == n, ">": x > n, "<": x < n, ">=": x >= n, "<=": x <= n}[op]


def parse_query(q):
    terms = []
    for neg, key, val in TOKEN_RE.findall(q or ""):
        if len(val) >= 2 and val[0] == val[-1] == '"':
            val = val[1:-1].replace('\\"', '"')
        key = key.lower()
        if key and key not in FILTER_KEYS:
            val, key = f"{key}:{val}", ""
        if val:
            terms.append((bool(neg), key, val))
    return terms


def slug(text):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text or "request").strip("-")[:60] or "request"


def log_time(line, tz):
    m = LOG_TS.search(line[:60])
    if not m:
        return None
    mo, d, y, h, mi, s, ap = m.groups()
    h = int(h) % 12 + (12 if ap == "PM" else 0)
    return datetime.datetime(int(y), int(mo), int(d), h, int(mi), int(s), tzinfo=tz).timestamp()


def scan_log(path, refs, t, before, after, tz):
    """Lines that mention a reference, and lines logged around the request time; continuation lines follow their parent."""
    res = {"file": os.path.basename(path), "mentions": [], "around": [], "missing": False}
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            fh.seek(max(0, size - LOG_TAIL))
            data = fh.read().decode("utf-8", "replace")
    except OSError:
        res["missing"] = True
        return res
    kind = None
    for raw in data.splitlines():
        line = ANSI.sub("", raw).rstrip()
        if not line:
            continue
        ts = log_time(line, tz)
        if ts is not None:
            if refs and any(r in line for r in refs):
                kind = "mentions"
            elif t - before <= ts <= t + after:
                kind = "around"
            else:
                kind = None
        elif refs and any(r in line for r in refs):
            kind = "mentions"
        if kind:
            res[kind].append(line)
    res["mentions"] = res["mentions"][-300:]
    res["around"] = res["around"][:400]
    return res


class Base(tornado.web.RequestHandler):
    public = False

    def initialize(self, dash):
        self.dash = dash

    def prepare(self):
        port = ctx.options.dash_port
        if self.request.host not in (f"127.0.0.1:{port}", f"localhost:{port}"):
            raise tornado.web.HTTPError(403)  # blocks DNS rebinding
        if self.request.method == "POST" and self.request.headers.get("X-Dash") != "1":
            raise tornado.web.HTTPError(403)  # blocks cross-site form posts
        token = ctx.options.web_password
        if self.public or not token or hmac.compare_digest(self.get_cookie("wi_token", ""), token):
            return
        if isinstance(self, Index) and hmac.compare_digest(self.get_argument("token", ""), token):
            self.set_cookie("wi_token", token, httponly=True, samesite="Strict")
            self.redirect("/")
            return
        if isinstance(self, Index):
            self.set_status(403)
            self.set_header("Cache-Control", "no-store")
            self.finish(LOCKED)
            return
        raise tornado.web.HTTPError(403)

    def json(self, data):
        self.set_header("Content-Type", "application/json")
        self.set_header("Cache-Control", "no-store")
        self.finish(json.dumps(data))

    def body_json(self):
        try:
            return json.loads(self.request.body or b"{}")
        except ValueError:
            raise tornado.web.HTTPError(400, reason="Invalid JSON")

    def attach(self, name, body, ctype):
        self.set_header("Content-Type", ctype)
        self.set_header("Content-Disposition", f'attachment; filename="{name}"')
        self.set_header("Cache-Control", "no-store")
        self.finish(body)

    def meta(self, fid):
        m = self.dash.flows.get(fid)
        if not m:
            raise tornado.web.HTTPError(404)
        return m


class Index(Base):
    def get(self):
        if self._finished:
            return
        with open(PAGE_FILE, encoding="utf-8") as fh:
            page = fh.read()
        self.set_header("Cache-Control", "no-store")
        self.finish(page.replace("{{LOGO}}", LOGO).replace("{{ICON}}", ICON).replace("/favicon.svg", FAVICON))


class Logo(Base):
    public = True

    def get(self):
        self.set_header("Content-Type", "image/svg+xml")
        self.set_header("Cache-Control", "max-age=86400")
        self.finish(ICON)


class Flows(Base):
    async def get(self):
        since = int(self.get_argument("since", "0") or 0)
        d = self.dash
        if self.get_argument("sel", ""):
            d.open[self.get_argument("sel")] = time.time()
        if self.get_argument("wait", "") and since >= d.v and since >= d.reset_v:
            try:
                await asyncio.wait_for(d.changed.wait(), 25)  # long-poll: answer as soon as something changes
            except TimeoutError:
                pass
        reset = since < d.reset_v
        flows = [m["row"] for m in d.flows.values() if reset or m["v"] > since]
        self.json({"v": d.v, "reset": reset, "ids": list(d.flows.keys()), "flows": flows,
                   "held": len(d.held_ids), "job": d.job, "mode": d.mode, "publicUrl": ctx.options.dash_public_url})


class Search(Base):
    def get(self):
        terms = parse_query(self.get_argument("q", ""))
        self.json({"ids": [fid for fid, m in self.dash.flows.items() if self.dash.matches(m, terms)]})


class Detail(Base):
    def get(self, fid):
        m = self.meta(fid)
        self.dash.open[fid] = time.time()
        self.json(self.dash.detail(m))


class Download(Base):
    def get(self, fid):
        m = self.meta(fid)
        part = self.get_argument("part", "exchange")
        f, row = m["flow"], m["row"]
        stamp = datetime.datetime.fromtimestamp(row["t"]).strftime("%H%M%S")
        base = f"{slug((row['summary'] or {}).get('event') or row['path'].split('?')[0].rsplit('/', 1)[-1])}-{stamp}"
        if part == "exchange":
            self.attach(f"{base}-exchange.json", json.dumps(self.dash.exchange(m), indent=2), "application/json")
            return
        msg = f.request if part == "request" else f.response
        if not msg:
            raise tornado.web.HTTPError(404)
        ctype = msg.headers.get("content-type", "application/octet-stream")
        ext = "json" if "json" in ctype else "txt" if ctype.startswith("text/") else "bin"
        self.attach(f"{base}-{part}.{ext}", msg.get_content(strict=False) or b"", ctype)


class Logs(Base):
    async def get(self, fid):
        m = self.meta(fid)
        s = m["row"]["summary"] or {}
        refs = sorted({str(s.get(k)) for k in ("pspReference", "originalReference", "merchantReference", "id", "reference")
                       if s.get(k) and len(str(s.get(k))) >= 6})
        tz = datetime.timezone.utc if ctx.options.dash_log_tz.upper() == "UTC" else None
        t = m["row"]["t"]
        files = [p for p in ctx.options.dash_logs.split(",") if p.strip()]
        results = await asyncio.gather(*(asyncio.to_thread(scan_log, p.strip(), refs, t, 3, 15, tz) for p in files))
        self.json({"refs": refs, "files": results})


class Export(Base):
    def get(self):
        terms = parse_query(self.get_argument("q", ""))
        fmt = self.get_argument("format", "json")
        ids = self.get_argument("ids", None)
        only = None if ids is None else set(ids.split(","))
        metas = [m for fid, m in self.dash.flows.items() if self.dash.matches(m, terms) and (only is None or fid in only)]
        stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
        if fmt == "csv":
            out = io.StringIO()
            w = csv.writer(out)
            w.writerow(["time", "method", "path", "status", "duration_ms", "event", "success", "amount", "psp_reference",
                        "original_reference", "merchant_reference", "hmac", "error", "origin", "pinned", "note"])
            for m in metas:
                r, s = m["row"], m["row"]["summary"] or {}
                w.writerow([datetime.datetime.fromtimestamp(r["t"]).isoformat(timespec="seconds"), r["method"], r["path"], r["status"],
                            r["ms"], s.get("event"), s.get("success"), s.get("amount"), s.get("pspReference"), s.get("originalReference"),
                            s.get("merchantReference") or s.get("reference"), r["hmac"]["state"], r["error"], r["origin"], r["pinned"], r["note"]])
            self.attach(f"webhooks-{stamp}.csv", out.getvalue(), "text/csv")
        elif fmt == "har":
            har = SaveHar().make_har([m["flow"] for m in metas if m["flow"].response])
            self.attach(f"webhooks-{stamp}.har", json.dumps(har, indent=2), "application/json")
        elif fmt == "ndjson":
            body = "\n".join(json.dumps(self.dash.exchange(m)) for m in metas) + "\n"
            self.attach(f"webhooks-{stamp}.ndjson", body, "application/x-ndjson")
        else:
            self.attach(f"webhooks-{stamp}.json", json.dumps([self.dash.exchange(m) for m in metas], indent=2), "application/json")


class Replay(Base):
    def post(self, fid):
        f = self.meta(fid)["flow"].copy()
        f.response = None
        f.error = None
        f.marked = ""
        f.comment = ""
        f.metadata = {"wi_origin": "replay", "wi_source": fid}
        ctx.master.commands.call("replay.client", [f])
        self.json({"ok": True, "id": f.id})


class Send(Base):
    def post(self):
        b = self.body_json()
        path = b.get("path") or "/"
        if not path.startswith("/"):
            raise tornado.web.HTTPError(400, reason="Path must start with /")
        headers = [(str(k), str(v)) for k, v in b.get("headers") or [] if str(k).strip()]
        body, sign_note = b.get("body") or "", None
        if b.get("sign"):
            body, headers, sign_note = self.dash.sign(body, headers, path)
        f = self.dash.make_flow(b.get("method") or "POST", path, headers, body)
        f.metadata = {"wi_origin": b.get("origin") or "composer", "wi_source": b.get("source")}
        ctx.master.commands.call("replay.client", [f])
        self.json({"ok": True, "id": f.id, "signed": sign_note})


class Pin(Base):
    def post(self, fid):
        m = self.meta(fid)
        m["flow"].marked = ":star:" if self.body_json().get("pinned") else ""
        self.dash.touch(m, persist=True)
        self.json({"ok": True})


class Note(Base):
    def post(self, fid):
        m = self.meta(fid)
        m["flow"].comment = str(self.body_json().get("note") or "")[:2000]
        self.dash.touch(m, persist=True)
        self.json({"ok": True})


class Release(Base):
    def post(self, fid, action):
        m = self.meta(fid)
        if not m["flow"].metadata.get("wi_held"):
            raise tornado.web.HTTPError(409, reason="This webhook is not held")
        if action == "drop":
            if self.dash.job and self.dash.job["running"]:
                raise tornado.web.HTTPError(409, reason="Wait for the delivery run to finish, or stop it first")
            self.json({"ok": True, "dropped": self.dash.drop([m])})
            return
        self.dash.start_delivery([fid], False)
        self.json({"ok": True})


class Deliver(Base):
    def post(self):
        b = self.body_json()
        ids = [m["flow"].id for m in self.dash.pick_held(b)]
        if not ids:
            raise tornado.web.HTTPError(400, reason="No held webhooks match")
        self.dash.start_delivery(ids, bool(b.get("thenForward")))
        self.json({"ok": True, "total": len(ids)})


class DeliverStop(Base):
    def post(self):
        if self.dash.job and self.dash.job["running"]:
            self.dash.job["stop"] = "user"
        self.json({"ok": True})


class DropHeld(Base):
    def post(self):
        if self.dash.job and self.dash.job["running"]:
            raise tornado.web.HTTPError(409, reason="Wait for the delivery run to finish, or stop it first")
        self.json({"ok": True, "dropped": self.dash.drop(self.dash.pick_held(self.body_json()))})


class PublicUrl(Base):
    def post(self):
        url = str(self.body_json().get("url") or "").strip()
        if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d+)?/?", url):
            raise tornado.web.HTTPError(400, reason="Not a URL")
        ctx.options.update(dash_public_url=url.rstrip("/"))
        self.dash.notify()
        self.json({"ok": True})


class Mode(Base):
    def post(self):
        b = self.body_json()
        kind = b.get("kind") if b.get("kind") in ("forward", "fail", "delay", "hold") else "forward"
        try:
            status, delay = int(b.get("status") or 500), float(b.get("delay") or 5)
        except (TypeError, ValueError):
            raise tornado.web.HTTPError(400, reason="Bad status or delay")
        self.dash.mode = {"kind": kind, "status": status, "delay": delay}
        self.dash.notify()
        self.json({"ok": True, "mode": self.dash.mode})


class Import(Base):
    def post(self):
        n = self.dash.import_bytes(self.request.body)
        self.json({"ok": True, "imported": n})


class Clear(Base):
    def post(self):
        self.dash.clear()
        self.json({"ok": True})


class Status(Base):
    async def get(self):
        d = self.dash
        port = d.backend_port()
        up = False
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), 0.5)
            w.close()
            up = True
        except OSError:  # includes TimeoutError
            pass
        token = ctx.options.web_password
        self.json({
            "backend": up,
            "backendPort": port,
            "publicUrl": ctx.options.dash_public_url,
            "listenPort": ctx.options.listen_port,
            "mitmwebUrl": f"http://127.0.0.1:{ctx.options.web_port}/" + (f"?token={token}" if token else ""),
            "mode": d.mode,
            "held": len(d.held_ids),
            "heldMax": ctx.options.dash_held_max,
            "job": d.job,
            "routes": d.route_list(),
            "hmacKeys": sorted(d.keys()),
            "history": bool(ctx.options.dash_history),
            "logs": [os.path.basename(p.strip()) for p in ctx.options.dash_logs.split(",") if p.strip()],
        })


class Dashboard:
    def __init__(self):
        self.flows = OrderedDict()
        self.open = {}  # flow id -> last time a page had it open
        self.v = 0
        self.reset_v = 0
        self.server = None
        self.changed = asyncio.Event()
        self.mode = {"kind": "forward", "status": 500, "delay": 5}
        self.history = None
        self._keys, self._keys_mtime = {}, None
        self.held_ids = set()
        self.waiting = {}
        self.job = None
        self.job_task = None

    def load(self, loader):
        loader.add_option("dash_port", int, 4040, "AIO Inspector dashboard port.")
        loader.add_option("dash_public_url", str, "", "Public tunnel URL shown in the dashboard.")
        loader.add_option("dash_env_file", str, "", "Backend .env file to read Adyen HMAC keys from.")
        loader.add_option("dash_logs", str, "", "Comma-separated log files to search for a request's logs.")
        loader.add_option("dash_log_tz", str, "UTC", "Timezone of the log timestamps (UTC or local).")
        loader.add_option("dash_history", str, "", "File that keeps requests across restarts.")
        loader.add_option("dash_routes", str, DEFAULT_ROUTES,
                          "Comma-separated 'METHOD /path' the tunnel may reach; a trailing * matches a prefix, * alone allows everything.")
        loader.add_option("dash_hold", bool, False, "Start in hold mode: answer webhooks with [accepted] and keep them until delivered.")
        loader.add_option("dash_max_flows", int, 2000, "Requests kept in the inspector; held webhooks are always kept.")
        loader.add_option("dash_held_max", int, 20000, "Most webhooks to hold; beyond this the inspector answers 503 so the sender retries later.")

    def running(self):
        if self.server:
            return
        if ctx.options.dash_hold:
            self.mode = {**self.mode, "kind": "hold"}
        self.restore()
        f = r"([0-9a-f\-]+)"
        routes = [
            (r"/", Index), (r"/favicon\.svg", Logo), (r"/favicon\.ico", Logo),
            (r"/api/flows", Flows), (r"/api/search", Search), (r"/api/export", Export), (r"/api/send", Send),
            (r"/api/import", Import), (r"/api/mode", Mode), (r"/api/clear", Clear), (r"/api/status", Status),
            (r"/api/deliver", Deliver), (r"/api/deliver/stop", DeliverStop), (r"/api/held/drop", DropHeld),
            (r"/api/public-url", PublicUrl),
            (rf"/api/flows/{f}", Detail), (rf"/api/flows/{f}/download", Download), (rf"/api/flows/{f}/logs", Logs),
            (rf"/api/flows/{f}/replay", Replay), (rf"/api/flows/{f}/pin", Pin), (rf"/api/flows/{f}/note", Note),
            (rf"/api/flows/{f}/(release|drop)", Release),
        ]
        app = tornado.web.Application([(p, h, {"dash": self}) for p, h in routes])
        self.server = app.listen(ctx.options.dash_port, address="127.0.0.1")

    def done(self):
        if self.job and self.job["running"]:
            self.job["stop"] = "shutdown"
        if self.server:
            self.server.stop()
        if self.history:
            self.history.close()

    # ── history ──
    def open_history(self, path, mode, flows=()):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        fh = open(path, mode)
        os.chmod(path, 0o600)
        w = mio.FlowWriter(fh)
        for f in flows:
            w.add(f)
        fh.flush()
        return fh

    def restore(self):
        path = ctx.options.dash_history
        if not path:
            return
        latest = OrderedDict()
        if os.path.exists(path):
            try:
                with open(path, "rb") as fh:
                    for f in mio.FlowReader(fh).stream():
                        if isinstance(f, http.HTTPFlow):
                            latest.pop(f.id, None)
                            latest[f.id] = f
            except Exception as e:  # a half-written last record must not stop startup
                ctx.log.warn(f"AIO Inspector: history partly unreadable ({e}), original kept as {path}.bak")
                shutil.copyfile(path, path + ".bak")
        flows = sorted(latest.values(), key=lambda x: x.request.timestamp_start)
        always = [f for f in flows if f.marked or f.metadata.get("wi_held")]
        rest = [f for f in flows if not (f.marked or f.metadata.get("wi_held"))]
        room = max(0, max(ctx.options.dash_max_flows, 1) - len(always))
        kept = sorted(always + rest[len(rest) - room:], key=lambda x: x.request.timestamp_start)
        with self.open_history(path + ".tmp", "wb", kept):
            pass
        os.replace(path + ".tmp", path)
        self.history = self.open_history(path, "ab")
        for f in kept:
            f.metadata.setdefault("wi_origin", "tunnel")
            f.metadata["wi_restored"] = True
            self.track(f)
        held = len(self.held_ids)
        if held:
            ctx.log.warn(f"AIO Inspector: {held} held webhooks are waiting to be delivered")

    def persist(self, f):
        if self.history and not f.intercepted and not f.metadata.get("wi_blocked"):
            try:
                mio.FlowWriter(self.history).add(f)
                self.history.flush()
            except OSError as e:
                ctx.log.warn(f"AIO Inspector: could not save history ({e})")

    def clear(self):
        held = [(fid, m) for fid, m in self.flows.items() if fid in self.held_ids]
        self.flows = OrderedDict(held)
        if self.history:
            self.history.close()
            self.history = self.open_history(ctx.options.dash_history, "wb", [m["flow"] for _, m in held])
        self.v += 1
        self.reset_v = self.v
        self.notify()

    # ── routes, hold & delivery ──
    def route_list(self):
        spec = ctx.options.dash_routes.strip()
        return ["*"] if spec == "*" else [r.strip() for r in spec.split(",") if r.strip()]

    def allowed(self, f):
        routes = self.route_list()
        if routes == ["*"]:
            return True
        path = f.request.path.split("?")[0]
        if ".." in path or "%2e" in path.lower() or "\\" in path or "//" in path:
            return False
        path = path.rstrip("/") or "/"
        for r in routes:
            method, _, want = r.partition(" ")
            want = want.strip()
            if method != "*" and method.upper() != f.request.method.upper():
                continue
            if (want.endswith("*") and path.startswith(want[:-1])) or path == (want.rstrip("/") or "/"):
                return True
        return False

    def held_flows(self, terms=None):
        ms = [self.flows[fid] for fid in self.held_ids if fid in self.flows]
        if terms:
            ms = [m for m in ms if self.matches(m, terms)]
        return sorted(ms, key=lambda m: m["flow"].request.timestamp_start)

    def pick_held(self, b):
        ms = self.held_flows(parse_query(str(b.get("q") or "")))
        if isinstance(b.get("ids"), list):
            want = {str(i) for i in b["ids"]}
            ms = [m for m in ms if m["flow"].id in want]
        return ms

    def drop(self, metas):
        n = 0
        for m in metas:
            md = m["flow"].metadata
            if md.pop("wi_held", None):
                md["wi_dropped"] = True
                self.track(m["flow"])
                self.persist(m["flow"])
                n += 1
        return n

    def start_delivery(self, ids, then_forward):
        if self.job and self.job["running"]:
            raise tornado.web.HTTPError(409, reason="A delivery run is already going")
        self.job = {"running": True, "total": len(ids), "done": 0, "ok": 0, "failed": 0, "current": None,
                    "stop": None, "error": None, "thenForward": then_forward, "switched": False,
                    "started": time.time(), "finished": None}
        self.job_task = asyncio.ensure_future(self.run_delivery(list(ids)))
        self.notify()

    async def run_delivery(self, ids):
        job, tried = self.job, set()
        try:
            while True:
                for fid in ids:
                    if job["stop"]:
                        break
                    m = self.flows.get(fid)
                    tried.add(fid)
                    if not m or not m["flow"].metadata.get("wi_held"):
                        job["total"] -= 1
                        continue
                    job["current"] = fid
                    self.notify()
                    outcome = await self.deliver(m)
                    job["done"] += 1
                    job["ok" if outcome == "ok" else "failed"] += 1
                    if outcome == "unreachable":
                        job["stop"] = "backend"
                        job["error"] = "The backend didn't answer, so the run stopped. Start the backend and deliver again."
                    self.notify()
                if job["stop"] or not job["thenForward"]:
                    break
                ids = [m["flow"].id for m in self.held_flows() if m["flow"].id not in tried]
                if ids:
                    job["total"] += len(ids)
                    continue
                if not self.held_ids:
                    self.mode = {**self.mode, "kind": "forward"}
                    job["switched"] = True
                break
        except Exception as e:
            job["error"] = f"Delivery run crashed: {e}"
            ctx.log.error(f"AIO Inspector: delivery run crashed ({e})")
        finally:
            job["running"] = False
            job["current"] = None
            job["finished"] = time.time()
            self.notify()

    async def deliver(self, m):
        src = m["flow"]
        c = src.copy()
        c.response = None
        c.error = None
        c.marked = ""
        c.comment = ""
        c.metadata = {"wi_origin": "delivered", "wi_source": src.id}
        fut = asyncio.get_running_loop().create_future()
        self.waiting[c.id] = fut
        ctx.master.commands.call("replay.client", [c])
        try:
            await asyncio.wait_for(fut, DELIVER_TIMEOUT)
        except TimeoutError:
            pass
        finally:
            self.waiting.pop(c.id, None)
        r = c.response
        if r is None:
            outcome = "unreachable"
        elif r.status_code >= 400 or self.refused(c):
            outcome = "failed"
        else:
            outcome = "ok"
        if outcome == "ok":
            src.metadata.pop("wi_held", None)
            src.metadata.pop("wi_attempt", None)
            src.metadata["wi_delivered"] = c.id
        else:
            src.metadata["wi_attempt"] = {"id": c.id, "status": r.status_code if r else None,
                                          "error": c.error.msg if c.error else (None if r else "no answer in time"),
                                          "refused": bool(r) and self.refused(c), "t": time.time()}
        self.track(src)
        self.persist(src)
        return outcome

    @staticmethod
    def refused(f):
        r = f.response
        if not r or not 200 <= r.status_code < 300 or f.metadata.get("wi_held") or f.metadata.get("wi_dropped"):
            return False
        if "json" not in r.headers.get("content-type", "") and not (r.raw_content or b"").lstrip().startswith(b"{"):
            return False
        try:
            d = json.loads(r.get_text(strict=False) or "")
        except (ValueError, TypeError):
            return False
        return isinstance(d, dict) and d.get("success") is False

    # ── keys & signatures ──
    def keys(self):
        path = ctx.options.dash_env_file
        try:
            mtime = os.path.getmtime(path) if path else None
        except OSError:
            mtime = None
        if mtime != self._keys_mtime:
            self._keys_mtime, self._keys = mtime, {}
            if mtime is not None:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        mt = re.match(r"\s*(?:export\s+)?([A-Z0-9_]+)\s*=\s*(.*)$", line)
                        if not mt or mt.group(1) not in HMAC_KEYS:
                            continue
                        raw = mt.group(2).strip()
                        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "'\"":
                            raw = raw[1:-1]
                        raw = re.sub(r"\s+", "", re.sub(r"\s+#.*$", "", raw))
                        if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", raw):
                            self._keys[mt.group(1)] = bytes.fromhex(raw)
        return self._keys

    def check_hmac(self, f):
        """Verify the Adyen signature the same way apps/backend's hmac.strategy.ts does."""
        text = f.request.get_text(strict=False) or ""
        try:
            d = json.loads(text) if text else None
        except ValueError:
            return {"state": "n/a", "key": None}
        keys = self.keys()
        items = d.get("notificationItems") if isinstance(d, dict) else None
        if isinstance(items, list) and items:
            name = "ADYEN_PAYMENT_HMAC_KEY"
            if name not in keys:
                return {"state": "nokey", "key": name}
            for w in items:
                item = (w.get("NotificationRequestItem") or w) if isinstance(w, dict) else {}
                sig = (item.get("additionalData") or {}).get("hmacSignature") if isinstance(item.get("additionalData"), dict) else None
                if not sig:
                    return {"state": "missing", "key": name}
                if not sig_equal(sig, adyen_item_sig(item, keys[name])):
                    return {"state": "invalid", "key": name}
            return {"state": "valid", "key": name}
        name = platform_key_name(d, f.request.path)
        if not name:
            return {"state": "n/a", "key": None}
        if name not in keys:
            return {"state": "nokey", "key": name}
        sig = f.request.headers.get("hmacsignature")
        if not sig:
            return {"state": "missing", "key": name}
        good = base64.b64encode(hmac.new(keys[name], f.request.raw_content or b"", hashlib.sha256).digest()).decode()
        return {"state": "valid" if sig_equal(sig, good) else "invalid", "key": name}

    def sign(self, body, headers, path):
        try:
            d = json.loads(body)
        except ValueError:
            return body, headers, "not signed: body is not JSON"
        keys = self.keys()
        items = d.get("notificationItems") if isinstance(d, dict) else None
        if isinstance(items, list) and items:
            key = keys.get("ADYEN_PAYMENT_HMAC_KEY")
            if not key:
                return body, headers, "not signed: ADYEN_PAYMENT_HMAC_KEY not found in the backend .env"
            for w in items:
                item = w.get("NotificationRequestItem") if isinstance(w, dict) and "NotificationRequestItem" in w else w
                if isinstance(item, dict):
                    item.setdefault("additionalData", {})["hmacSignature"] = adyen_item_sig(item, key)
            return json.dumps(d), headers, "signed with ADYEN_PAYMENT_HMAC_KEY"
        name = platform_key_name(d, path)
        if not name or name not in keys:
            return body, headers, f"not signed: {name or 'no matching key for this payload'}{' not found in the backend .env' if name else ''}"
        sig = base64.b64encode(hmac.new(keys[name], body.encode(), hashlib.sha256).digest()).decode()
        headers = [(k, v) for k, v in headers if k.lower() != "hmacsignature"] + [("hmacsignature", sig)]
        return body, headers, f"signed with {name}"

    # ── flows ──
    def backend_port(self):
        for mode in ctx.options.mode:
            m = re.search(r":(\d+)/?$", mode)
            if m:
                return int(m.group(1))
        return 3001

    def make_flow(self, method, path, headers, body):
        port = self.backend_port()
        host = urlsplit(ctx.options.dash_public_url).netloc or f"127.0.0.1:{port}"
        hdrs = [(k, v) for k, v in headers if k.lower() not in ("host", "content-length")]
        req = http.Request.make(method.upper(), f"http://127.0.0.1:{port}{path}", b"", [(b"host", host.encode())] + [(k.encode(), v.encode()) for k, v in hdrs])
        req.content = body.encode() if isinstance(body, str) else body
        req.headers["content-length"] = str(len(req.raw_content or b""))
        f = http.HTTPFlow(connection.Client(peername=("127.0.0.1", 0), sockname=("127.0.0.1", 0), timestamp_start=time.time()),
                          connection.Server(address=("127.0.0.1", port)))
        f.request = req
        return f

    def import_bytes(self, data):
        flows = []
        try:
            flows = [f for f in mio.FlowReader(io.BytesIO(data)).stream() if isinstance(f, http.HTTPFlow)]
        except Exception:
            text = data.decode("utf-8", "replace").strip()
            try:
                items = json.loads(text)
                items = items if isinstance(items, list) else [items]
            except ValueError:
                items = [json.loads(line) for line in text.splitlines() if line.strip()]
            for ex in items:
                if not isinstance(ex, dict) or "request" not in ex:
                    continue
                u = urlsplit(ex.get("url") or ex.get("path") or "/")
                req, resp = ex.get("request") or {}, ex.get("response") or {}
                body = req.get("body")
                f = self.make_flow(ex.get("method") or "POST", (u.path or "/") + (f"?{u.query}" if u.query else ""),
                                   req.get("headers") or [], body if isinstance(body, str) else json.dumps(body) if body is not None else "")
                try:
                    t = datetime.datetime.fromisoformat(ex["time"]).timestamp()
                except (KeyError, ValueError, TypeError):
                    t = time.time()
                f.request.timestamp_start = f.request.timestamp_end = t
                if resp.get("status"):
                    rb = resp.get("body")
                    f.response = http.Response.make(int(resp["status"]), rb if isinstance(rb, str) else json.dumps(rb) if rb is not None else "",
                                                    [(str(k).encode(), str(v).encode()) for k, v in resp.get("headers") or []])
                    f.response.timestamp_start = t
                    f.response.timestamp_end = t + (ex.get("durationMs") or 0) / 1000
                elif ex.get("error"):
                    f.error = flow.Error(str(ex["error"]), timestamp=t + (ex.get("durationMs") or 0) / 1000)
                f.marked = ":star:" if ex.get("pinned") else ""
                f.comment = ex.get("note") or ""
                flows.append(f)
        for f in flows:
            f.metadata["wi_origin"] = "imported"
            self.track(f)
            self.persist(f)
        return len(flows)

    def notify(self):
        self.changed.set()
        self.changed = asyncio.Event()

    def track(self, f: http.HTTPFlow):
        m = self.flows.get(f.id)
        if not m:
            m = self.flows[f.id] = {"flow": f}
            body = f.request.get_text(strict=False) or ""
            m["summary"], m["amount"] = summarize(body) if body else (None, None)
            m["hmac"] = self.check_hmac(f)
        if f.metadata.get("wi_held"):
            self.held_ids.add(f.id)
        else:
            self.held_ids.discard(f.id)
        self.evict(f.id)
        self.touch(m)

    def evict(self, current=None):
        extra = len(self.flows) - len(self.held_ids) - max(ctx.options.dash_max_flows, 1)
        if extra <= 0:
            return
        now = time.time()
        self.open = {k: t for k, t in self.open.items() if now - t < OPEN_SECS}
        drop = []
        for fid, x in self.flows.items():
            if len(drop) >= extra:
                break
            if fid not in self.held_ids and fid not in self.waiting and fid not in self.open and fid != current and not x["flow"].marked:
                drop.append(fid)
        for fid in drop:
            del self.flows[fid]

    def touch(self, m, persist=False):
        self.v += 1
        m["v"] = self.v
        m["row"] = self.row(m)
        if persist:
            self.persist(m["flow"])
        self.notify()

    def source(self, f):
        h = f.request.headers
        return h.get("cf-connecting-ip") or (h.get("x-forwarded-for") or "").split(",")[0].strip() or f.client_conn.peername[0]

    def row(self, m):
        f = m["flow"]
        req, resp = f.request, f.response
        end = (resp and resp.timestamp_end) or (f.error and f.error.timestamp)
        md = f.metadata
        return {
            "id": f.id,
            "t": req.timestamp_start,
            "method": req.method,
            "path": req.path,
            "status": resp.status_code if resp else None,
            "ms": round((end - req.timestamp_start) * 1000) if end else None,
            "error": f.error.msg if f.error else None,
            "replay": bool(f.is_replay),
            "origin": md.get("wi_origin") or ("replay" if f.is_replay else "tunnel"),
            "source": md.get("wi_source"),
            "restored": bool(md.get("wi_restored")),
            "injected": md.get("wi_injected"),
            "delayed": md.get("wi_delayed"),
            "held": bool(md.get("wi_held")),
            "blocked": bool(md.get("wi_blocked")),
            "dropped": bool(md.get("wi_dropped")),
            "delivered": md.get("wi_delivered"),
            "attempt": md.get("wi_attempt"),
            "refused": self.refused(f),
            "pinned": bool(f.marked),
            "note": f.comment or "",
            "size": len(req.raw_content or b""),
            "from": self.source(f),
            "hmac": m["hmac"],
            "summary": m["summary"],
        }

    def index(self, m):
        """Lowercased search text for one flow, rebuilt only when the flow changes."""
        if m.get("idx_v") != m["v"]:
            f = m["flow"]
            req_text = f.request.get_text(strict=False) or ""
            try:
                parsed = json.loads(req_text) if req_text else None
            except ValueError:
                parsed = None
            hdrs = list(f.request.headers.items(multi=True)) + (list(f.response.headers.items(multi=True)) if f.response else [])
            m["idx"] = {
                "req": req_text.lower(),
                "resp": ((f.response.get_text(strict=False) if f.response else "") or "").lower(),
                "hdrs": [(k.lower(), v.lower()) for k, v in hdrs],
                "json": parsed,
            }
            m["idx_v"] = m["v"]
        return m["idx"]

    def matches(self, m, terms):
        return all(self.term(m, key, val) != neg for neg, key, val in terms)

    @staticmethod
    def problem(r):
        if r["blocked"] or r["dropped"]:
            return False
        return bool(r["error"]) or (r["status"] or 0) >= 400 or r["refused"] or bool(r["attempt"]) or (r["summary"] or {}).get("success") is False

    def term(self, m, key, val):
        r, s, v = m["row"], m["row"]["summary"] or {}, val.lower()
        if key == "event":
            return v in (s.get("event") or "").lower()
        if key == "status":
            st = r["status"]
            if v in ("error", "err"):
                return bool(r["error"])
            if v == "pending":
                return st is None and not r["error"]
            if re.fullmatch(r"[1-5]xx", v):
                return st is not None and str(st)[0] == v[0]
            return num_match(v, st)
        if key == "method":
            return r["method"].lower() == v
        if key == "path":
            return v in r["path"].lower()
        if key == "psp":
            return any(v in (s.get(k) or "").lower() for k in ("pspReference", "originalReference"))
        if key == "ref":
            return any(v in (s.get(k) or "").lower() for k in ("merchantReference", "reference", "id"))
        if key == "account":
            return v in (s.get("merchantAccount") or "").lower()
        if key == "success":
            return s.get("success") is (v in ("true", "yes", "1", "ok"))
        if key == "amount":
            return num_match(v, m.get("amount"))
        if key == "ms":
            return num_match(v, r["ms"])
        if key in ("from", "ip"):
            return v in (r["from"] or "").lower()
        if key == "note":
            return v in r["note"].lower()
        if key == "hmac":
            return r["hmac"]["state"] == v
        if key == "is":
            return {
                "replay": r["origin"] == "replay", "sent": r["origin"] in ("composer", "edit"), "imported": r["origin"] == "imported",
                "error": bool(r["error"]), "webhook": "webhook" in r["path"].lower(), "adyen": s.get("kind") == "adyen",
                "problem": self.problem(r), "failed": s.get("success") is False, "success": s.get("success") is True,
                "pinned": r["pinned"], "held": r["held"], "injected": bool(r["injected"]), "restored": r["restored"],
                "blocked": r["blocked"], "refused": r["refused"], "dropped": r["dropped"],
                "delivered": r["origin"] == "delivered" or bool(r["delivered"]),
            }.get(v, False)
        if key == "has":
            idx = self.index(m)
            return {"body": bool(idx["req"]), "response": bool(idx["resp"]), "summary": bool(s), "note": bool(r["note"])}.get(v, False)
        idx = self.index(m)
        if key == "body":
            return v in idx["req"]
        if key in ("resp", "response"):
            return v in idx["resp"]
        if key in ("header", "h"):
            name, _, want = v.partition("=")
            return any(k == name and want in hv for k, hv in idx["hdrs"])
        if key in ("field", "key"):
            name, sep, want = v.partition("=")
            for k, fv in walk(idx["json"]):
                if k.lower() == name and (not sep or (not isinstance(fv, (dict, list)) and want in str(fv).lower())):
                    return True
            return False
        hay = " ".join(str(x) for x in (r["method"], r["path"], r["status"], r["error"], r["from"], r["note"], *s.values()) if x is not None).lower()
        return v in hay or v in idx["req"] or v in idx["resp"] or any(v in k or v in hv for k, hv in idx["hdrs"])

    def exchange(self, m):
        f, r = m["flow"], m["row"]
        req, resp = f.request, f.response

        def body(msg):
            text = msg.get_text(strict=False) if msg else None
            try:
                return json.loads(text) if text else text
            except ValueError:
                return text

        return {
            "id": r["id"], "time": datetime.datetime.fromtimestamp(r["t"]).astimezone().isoformat(timespec="milliseconds"),
            "method": r["method"], "url": (ctx.options.dash_public_url or "") + r["path"], "status": r["status"],
            "durationMs": r["ms"], "error": r["error"], "origin": r["origin"], "from": r["from"], "hmac": r["hmac"],
            "pinned": r["pinned"], "note": r["note"], "summary": r["summary"],
            "request": {"headers": list(req.headers.items(multi=True)), "body": body(req)},
            "response": {"status": r["status"], "reason": resp.reason if resp else None,
                         "headers": list(resp.headers.items(multi=True)) if resp else [], "body": body(resp)},
        }

    def detail(self, m):
        f = m["flow"]
        req, resp = f.request, f.response

        def body(msg):
            text = (msg.get_text(strict=False) if msg else "") or ""
            return text[:MAX_BODY], len(text) > MAX_BODY

        req_body, req_cut = body(req)
        resp_body, resp_cut = body(resp)
        return {
            **m["row"], "host": req.headers.get("host", req.pretty_host),
            "reqHeaders": list(req.headers.items(multi=True)), "reqBody": req_body, "reqCut": req_cut,
            "respHeaders": list(resp.headers.items(multi=True)) if resp else [], "respBody": resp_body, "respCut": resp_cut,
            "reason": resp.reason if resp else None,
        }

    # ── proxy hooks ──
    async def request(self, f: http.HTTPFlow):
        if f.is_replay:
            f.metadata.setdefault("wi_origin", "replay")
            self.track(f)
            return
        f.metadata.setdefault("wi_origin", "tunnel")
        if not self.allowed(f):
            f.metadata["wi_blocked"] = True
            f.response = http.Response.make(404, b"", {"content-type": "text/plain"})
            self.track(f)
            return
        mode = self.mode
        if mode["kind"] == "fail":
            f.metadata["wi_injected"] = mode["status"]
            f.response = http.Response.make(mode["status"], json.dumps({"error": "Failure injected by AIO Inspector"}),
                                            {"content-type": "application/json"})
        elif mode["kind"] == "hold":
            if len(self.held_ids) >= ctx.options.dash_held_max:
                f.metadata["wi_injected"] = 503
                f.response = http.Response.make(503, json.dumps({"error": "AIO Inspector hold is full"}),
                                                {"content-type": "application/json", "retry-after": "600"})
            else:
                f.metadata["wi_held"] = True
                f.response = http.Response.make(200, b"[accepted]", {"content-type": "text/plain"})
        self.track(f)
        if mode["kind"] == "delay":
            f.metadata["wi_delayed"] = mode["delay"]
            self.track(f)
            await asyncio.sleep(mode["delay"])

    def settle(self, f):
        fut = self.waiting.get(f.id)
        if fut and not fut.done():
            fut.set_result(None)

    def response(self, f: http.HTTPFlow):
        self.track(f)
        self.persist(f)
        self.settle(f)

    def error(self, f: http.HTTPFlow):
        self.track(f)
        self.persist(f)
        self.settle(f)

    def intercept(self, f):
        if f.id in self.flows:
            self.track(f)

    def resume(self, f):
        if f.id in self.flows:
            self.track(f)


addons = [Dashboard()]

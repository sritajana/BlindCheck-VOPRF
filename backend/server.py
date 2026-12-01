"""
BACKEND – the BlindCheck checking server.

Holds the secret key k and the breach list, and serves the BlindCheck website.
All password handling for the VOPRF check happens in the visitor's browser
(web/src/voprf.js); this server only ever receives a 32-byte blinded element.

Protocol API (unchanged from the original prototype)
  GET  /pk                 public key commitment pk = k·G
  POST /evaluate           {"blinded": hex} -> {"evaluated": hex, "proof": hex}   (BlindEvaluate + DLEQ proof)
  GET  /filter             keyed Golomb–Rice filter of F(k, b) fingerprints (downloaded once)
  GET  /range/<5 hex>      SHA-1 hash-prefix API — the HIBP-style BASELINE, it reveals the prefix by design

Operations
  GET  /health             liveness + key/filter self-test result
  GET  /api/config         public key, pinning info, dataset, limits (no secrets)
  GET  /api/metrics        request counters and timings (no password-derived data)
  GET  /log?sid=…          what the server received for one demo session (the "server's view")
  GET  /console            server console page
  GET  /                   the website (web/)

Demo control: a request may carry "mode" (JSON body) or ?mode= to make the server misbehave
on purpose: wrongkey | replay | random | splitview. Only that request is affected.
Switch off with DEMO_MODES=0.

  python backend/server.py                 (local: http://127.0.0.1:8000)
"""
import argparse
import gzip
import hashlib
import json
import mimetypes
import os
import pickle
import sys
import threading
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "core"))
import gcs  # noqa: E402
import voprf as V  # noqa: E402

WEB = os.path.join(ROOT, "web")
FIG = os.path.join(ROOT, "results", "fig")
MODES = {"honest", "wrongkey", "replay", "random", "splitview"}
DEMO_MODES = os.environ.get("DEMO_MODES", "1") == "1"
HOSTED = os.environ.get("HOSTED") == "1"
RATE = int(os.environ.get("RATE_PER_MIN", "60"))           # protocol requests per minute per IP
ALLOWED_ORIGIN = os.environ.get("ALLOWED_ORIGIN", "*")      # CORS for the API (no cookies are used)
MAX_BODY = 4096
# Where the browser finds the independently published public key. The public site compares against the copy
# committed to GitHub; a local or test run pins to its own key (it has its own, different key).
PIN_URL = os.environ.get("PINNED_PK_URL") or (
    "https://raw.githubusercontent.com/sritajana/BlindCheck-VOPRF/main/web/pinned_pk.txt" if HOSTED else "/pinned-local")
STATIC_TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
                ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
                ".txt": "text/plain; charset=utf-8", ".json": "application/json", ".ico": "image/x-icon"}
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self' https://raw.githubusercontent.com; frame-ancestors 'none'; base-uri 'none'")


class State:
    sk = pk = filter_blob = table = None
    evil_sk = evil_pk = None
    last_proof = None
    meta = {}
    selftest = "not run"
    dict_by_prefix = {}
    dict_size = 0
    log = []
    lock = threading.Lock()
    started = time.time()
    counters = defaultdict(int)
    eval_ms = deque(maxlen=500)
    hits = defaultdict(deque)


def jlog(event, **kw):
    """Structured operational log line. Never contains passwords, keys or unblinded outputs."""
    print(json.dumps({"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": event, **kw}), flush=True)


def log_entry(sid, **kw):
    kw["t"] = time.strftime("%H:%M:%S")
    kw["sid"] = sid
    with State.lock:
        kw["n"] = len(State.log) + 1
        State.log.append(kw)
        del State.log[:-500]


def attack_prefix(prefix):
    cands = State.dict_by_prefix.get(prefix, [])
    return {"dict": State.dict_size, "left": len(cands),
            "top": [{"w": w.decode("utf-8", "replace"), "c": c} for w, c in cands[:6]]}


def allowed(ip):
    now = time.time()
    with State.lock:
        q = State.hits[ip]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE:
            return False
        q.append(now)
        return True


class Handler(BaseHTTPRequestHandler):
    server_version = "BlindCheck"
    sys_version = ""

    def log_message(self, *a):
        pass

    # ------------------------------------------------------------------ helpers
    def _ip(self):
        fwd = self.headers.get("X-Forwarded-For", "")
        return fwd.split(",")[0].strip() if fwd else self.client_address[0]

    def _sid(self, q=None):
        s = self.headers.get("X-Demo-Session") or (q or {}).get("sid", [""])[0]
        return "".join(ch for ch in s if ch.isalnum())[:32] or "local"

    def _send(self, code, body: bytes, ctype="application/json", cache="no-store"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Demo-Session")
        if ctype.startswith("text/html"):
            # the console page has an inline script, so it gets a policy that allows only that
            csp = CSP.replace("script-src 'self'", "script-src 'self' 'unsafe-inline'") if self.path.startswith("/console") else CSP
            self.send_header("Content-Security-Policy", csp)
            self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj).encode())

    def _static(self, base, rel):
        path = os.path.realpath(os.path.join(base, rel))
        if not path.startswith(os.path.realpath(base) + os.sep) or not os.path.isfile(path):
            return self._json({"error": "not found"}, 404)
        ext = os.path.splitext(path)[1]
        ctype = STATIC_TYPES.get(ext) or mimetypes.guess_type(path)[0] or "application/octet-stream"
        with open(path, "rb") as fh:
            self._send(200, fh.read(), ctype, "public, max-age=300")

    # ------------------------------------------------------------------ routes
    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Demo-Session")
        self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path
        if p in ("/health", "/healthz"):
            ok = State.selftest == "passed"
            return self._json({"status": "ok" if ok else "degraded", "selftest": State.selftest,
                               "suite": "ristretto255-SHA512", "mode": "VOPRF",
                               "filter_entries": State.meta.get("n"), "uptime_s": int(time.time() - State.started)},
                              200 if ok else 503)
        if p == "/pk":
            mode = q.get("mode", ["honest"])[0]
            pk = State.evil_pk if (DEMO_MODES and mode == "splitview") else State.pk
            return self._json({"suite": "ristretto255-SHA512", "mode": "VOPRF", "pk": pk.hex()})
        if p == "/api/config":
            return self._json({"pk": State.pk.hex(), "suite": "ristretto255-SHA512",
                               "pinned_pk_url": PIN_URL,
                               "dataset": State.meta.get("dataset"), "filter_entries": State.meta.get("n"),
                               "fingerprint_bits": State.meta.get("f"), "filter_bytes": len(State.filter_blob),
                               "demo_modes": DEMO_MODES, "rate_per_min": RATE, "hosted": HOSTED,
                               "attacker_dictionary": State.dict_size})
        if p == "/pinned-local":
            return self._send(200, State.pk.hex().encode(), "text/plain; charset=utf-8")
        if p == "/api/results":
            return self._static(os.path.join(ROOT, "results"), "results.json")
        if p == "/api/metrics":
            ms = list(State.eval_ms)
            return self._json({"uptime_s": int(time.time() - State.started), **State.counters,
                               "eval_ms_median": round(sorted(ms)[len(ms) // 2], 3) if ms else None})
        if p == "/filter":
            State.counters["filter_downloads"] += 1
            log_entry(self._sid(q), kind="filter", received="filter download request",
                      note=f"sent {len(State.filter_blob):,} bytes")
            return self._send(200, State.filter_blob, "application/octet-stream", "public, max-age=3600")
        if p.startswith("/range/"):
            prefix = p[7:].upper()
            if len(prefix) != 5 or any(ch not in "0123456789ABCDEF" for ch in prefix):
                return self._json({"error": "prefix must be 5 hex characters"}, 400)
            if not allowed(self._ip()):
                return self._json({"error": f"rate limit: {RATE} requests per minute"}, 429)
            State.counters["range_queries"] += 1
            lines = State.table.get(prefix, [])
            log_entry(self._sid(q), kind="hibp", received=prefix, note=f"returned {len(lines)} suffixes",
                      attack=attack_prefix(prefix))
            jlog("range", prefix_len=5, returned=len(lines))
            return self._send(200, "\r\n".join(lines).encode(), "text/plain")
        if p == "/log":
            since = int(q.get("since", ["0"])[0] or 0)
            sid = self._sid(q)
            with State.lock:
                rows = [e for e in State.log if e["n"] > since and (e["sid"] == sid or (not HOSTED and sid == "local"))]
            return self._json(rows)
        if p == "/console":
            page = open(os.path.join(ROOT, "backend", "console.html"), encoding="utf-8").read()
            page = page.replace("__PK__", State.pk.hex()).replace("__DICT__", f"{State.dict_size:,}")
            return self._send(200, page.encode(), "text/html; charset=utf-8")
        if p.startswith("/fig/"):
            return self._static(FIG, p[5:])
        if p in ("/", "/index.html"):
            return self._static(WEB, "index.html")
        return self._static(WEB, p.lstrip("/"))

    def do_POST(self):
        u = urlparse(self.path)
        if u.path != "/evaluate":
            return self._json({"error": "not found"}, 404)
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._json({"error": "bad request"}, 400)
        if n <= 0 or n > MAX_BODY:
            return self._json({"error": "request too large"}, 413)
        if not allowed(self._ip()):
            return self._json({"error": f"rate limit: {RATE} requests per minute"}, 429)
        try:
            body = json.loads(self.rfile.read(n))
            M = bytes.fromhex(body["blinded"])
        except Exception:
            return self._json({"error": "bad request: expected {\"blinded\": hex}"}, 400)
        if len(M) != V.ELEM:
            return self._json({"error": "blinded element must be 32 bytes"}, 400)
        mode = body.get("mode", "honest")
        mode = mode if (DEMO_MODES and mode in MODES) else "honest"
        try:
            t0 = time.perf_counter()
            if mode == "honest":
                Z, proof = V.blind_evaluate(State.sk, State.pk, M)
                State.last_proof = proof
                note = "evaluated with committed key k"
            elif mode in ("wrongkey", "splitview"):
                Z, proof = V.blind_evaluate(State.evil_sk, State.evil_pk, M)
                note = "CHEATING: used a different key k'" if mode == "wrongkey" else \
                    "CHEATING: used key k' and gave this client the matching fake public key"
            elif mode == "replay":
                if not V.is_valid_point(M):
                    raise ValueError("invalid blinded element")
                Z = V.mul(State.evil_sk, M)
                proof = State.last_proof or V.blind_evaluate(State.sk, State.pk, V.blind(b"x")[1])[1]
                note = "CHEATING: different key + replayed old proof"
            else:
                if not V.is_valid_point(M):
                    raise ValueError("invalid blinded element")
                Z = V.mul_base(V.scalar_random())
                proof = V.blind_evaluate(State.sk, State.pk, M)[1]
                note = "CHEATING: random answer"
            ms = (time.perf_counter() - t0) * 1000
        except ValueError:
            return self._json({"error": "invalid blinded element"}, 400)
        State.counters["evaluations"] += 1
        State.eval_ms.append(ms)
        log_entry(self._sid(), kind="voprf", received=M.hex(), note=note, mode=mode, ms=round(ms, 3))
        jlog("evaluate", mode=mode, ms=round(ms, 3))
        self._json({"evaluated": Z.hex(), "proof": proof.hex(), "server_ms": round(ms, 3)})


def self_test():
    """The public key must match the secret key, and the filter must have been built with this key."""
    if V.mul_base(State.sk) != State.pk:
        return "FAILED: pk does not match the secret key"
    word = State.meta.get("selftest")
    if word and not gcs.Filter(State.filter_blob).contains(V.evaluate(State.sk, word.encode())):
        return "FAILED: filter was not built with this key"
    return "passed"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=os.path.join(ROOT, "corpus"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8000)))
    ap.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    ap.add_argument("--dict", default=os.environ.get("DICT_FILE", os.path.join(ROOT, "data", "top1m.txt.gz")))
    ap.add_argument("--dict-top", type=int, default=int(os.environ.get("DICT_TOP", 0)),
                    help="load only the N most common passwords into the attacker view (0 = all)")
    a = ap.parse_args()
    if not os.path.exists(os.path.join(a.corpus, "filter.gcs")):
        sys.exit("No breach list yet. Run first:  python tools/build_corpus.py data/top1m.txt.gz --top 0")
    State.sk = open(os.path.join(a.corpus, "server_key.bin"), "rb").read()
    State.pk = bytes.fromhex(open(os.path.join(a.corpus, "pk.hex")).read())
    State.filter_blob = open(os.path.join(a.corpus, "filter.gcs"), "rb").read()
    with open(os.path.join(a.corpus, "hibp.bin"), "rb") as fh:   # written by our own build_corpus.py
        State.table = pickle.load(fh)
    try:
        import ast
        State.meta = ast.literal_eval(open(os.path.join(a.corpus, "meta.txt")).read())
    except (OSError, ValueError, SyntaxError):
        State.meta = {}
    State.meta.setdefault("n", len(gcs.Filter(State.filter_blob)))
    State.evil_sk, State.evil_pk = V.generate_key_pair()
    State.selftest = self_test()
    jlog("startup", selftest=State.selftest, filter_entries=State.meta.get("n"), pk=State.pk.hex())
    opener = gzip.open if a.dict.endswith(".gz") else open
    with opener(a.dict, "rb") as fh:
        for line in fh:
            if a.dict_top and State.dict_size >= a.dict_top:
                break
            c, _, w = line.strip().partition(b" ")
            if w:
                State.dict_size += 1
                State.dict_by_prefix.setdefault(hashlib.sha1(w).hexdigest()[:5].upper(), []).append((w, int(c)))
    print(f"[backend] BlindCheck on http://{a.host}:{a.port}   console: /console   health: /health", flush=True)
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()

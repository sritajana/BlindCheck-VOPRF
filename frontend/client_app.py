"""
FRONTEND – the user's client app.

Runs on http://127.0.0.1:8080. It serves the web interface (index.html) and does all
the client-side cryptography on the user's own device:
  blind the password  ->  call the BACKEND /evaluate over HTTP  ->  verify the DLEQ proof
  against the pinned public key  ->  unblind  ->  look up in the locally cached filter.
It also runs the HIBP-style baseline against the backend's /range API for comparison.

  python frontend/client_app.py            (the backend must be running on port 8000)
"""
import argparse
import hashlib
import json
import os
import sys
import time
import threading
import urllib.error
import urllib.request
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "core"))
import gcs  # noqa: E402
import voprf as V  # noqa: E402

BACKEND = "http://127.0.0.1:8000"
CACHE = os.path.join(ROOT, "frontend", ".cache")
HOSTED = os.environ.get("HOSTED") == "1"      # set when running as a public online demo
MAX_BODY = 4096                                # bytes; a check request is ~100 bytes
MAX_PW = 256                                   # characters
RATE = int(os.environ.get("RATE_PER_MIN", "30"))  # checks per minute per visitor
_hits = defaultdict(deque)
_hits_lock = threading.Lock()


def allowed(ip: str) -> bool:
    """Simple sliding-window rate limit: at most RATE checks per 60 s per IP address."""
    now = time.time()
    with _hits_lock:
        q = _hits[ip]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE:
            return False
        q.append(now)
        return True

BANNER = ('<div style="background:#B0303F;color:#fff;padding:8px 16px;font:14px/1.4 system-ui,sans-serif;text-align:center">'
          'Public online demo of a student research prototype. Here the client part runs on the demo machine, not your device, '
          '– <b>do not type a real password</b>. Run it locally (see GitHub README) for the private version.</div>')


class App:
    pk = None
    flt = None
    filter_bytes = 0
    filter_ms = 0


def http_get(path):
    with urllib.request.urlopen(BACKEND + path, timeout=10) as r:
        return r.read()


def http_post(path, obj):
    req = urllib.request.Request(BACKEND + path, data=json.dumps(obj).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read()


def setup():
    """Pin the server's public key and download the filter once (cached on disk)."""
    App.pk = bytes.fromhex(json.loads(http_get("/pk"))["pk"])
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, f"filter_{App.pk.hex()[:16]}.gcs")
    t0 = time.perf_counter()
    if not os.path.exists(path):
        open(path, "wb").write(http_get("/filter"))
    blob = open(path, "rb").read()
    App.flt = gcs.Filter(blob)
    App.filter_bytes = len(blob)
    App.filter_ms = (time.perf_counter() - t0) * 1000
    print(f"[frontend] pinned pk {App.pk.hex()[:24]}…, filter {len(App.flt):,} entries ({len(blob)/1e6:.1f} MB) cached")


def last_log(kind):
    entries = json.loads(http_get("/log"))
    return next((e for e in reversed(entries) if e["kind"] == kind), None)


def baseline(pw: bytes):
    h = hashlib.sha1(pw).hexdigest().upper()
    t0 = time.perf_counter()
    body = http_get(f"/range/{h[:5]}").decode()
    ms = (time.perf_counter() - t0) * 1000
    lines = [l for l in body.split("\r\n") if l]
    count = next((l.split(":")[1] for l in lines if l.split(":")[0] == h[5:]), None)
    srv = last_log("hibp") or {}
    att = srv.get("attack", {"dict": 0, "left": 0, "top": []})
    pwd = pw.decode("utf-8", "replace")
    att["guess_no"] = next((i + 1 for i, c in enumerate(att["top"]) if c["w"] == pwd), None)
    if att["guess_no"] is None and att["left"] > len(att["top"]):
        att["guess_no"] = None
    return {"sha1": h, "sent": h[:5], "bucket": len(lines), "bytes": 5 + len(body), "found": count is not None,
            "count": count, "ms": round(ms, 2), "attack": att}


def voprf(pw: bytes, mode: str):
    steps = []
    t0 = time.perf_counter()
    P = V.hash_to_group(pw)
    r, M = V.blind(pw)
    t_blind = time.perf_counter() - t0
    steps.append({"who": "client", "name": "Hash to curve", "val": f"H(x) = {P.hex()}",
                  "why": "The password is mapped to a point on the ristretto255 elliptic curve (RFC 9380 hash-to-curve). Same password always gives the same point, so this point must never be sent."})
    steps.append({"who": "client", "name": "Blind", "val": f"r = random secret number (stays on this device)\nM = r · H(x) = {M.hex()}",
                  "why": "Multiply the point by a fresh random number r. Because the group has prime order, M is a uniformly random point: every password is equally likely to give this M. That is why the server learns nothing, and why M changes every time."})

    pinned = App.pk
    if mode == "splitview":  # the server hands this client a fake public key from the start
        pinned = bytes.fromhex(json.loads(http_get("/pk?mode=splitview"))["pk"])
    t0 = time.perf_counter()
    resp = json.loads(http_post("/evaluate", {"blinded": M.hex(), "mode": mode}))
    rtt = (time.perf_counter() - t0) * 1000
    Z, proof = bytes.fromhex(resp["evaluated"]), bytes.fromhex(resp["proof"])
    srv = last_log("voprf") or {}
    steps.append({"who": "network", "name": "Send to backend", "val": f"POST {BACKEND}/evaluate   (32 bytes)\nround trip {rtt:.1f} ms",
                  "why": "The blinded point is the ONLY thing sent to the checking server. Open the server console (port 8000) to see exactly what it received."})
    steps.append({"who": "server", "name": "Evaluate", "val": f"Z = k · M = {Z.hex()}",
                  "why": "The backend multiplies M by its secret key k. It never sees the password, H(x), or r. Server log says: " + srv.get("note", "")})
    steps.append({"who": "server", "name": "Prove (DLEQ)", "val": f"c = {proof[:32].hex()}\ns = {proof[32:].hex()}",
                  "why": "A 64-byte Chaum–Pedersen proof, made non-interactive with Fiat–Shamir. It proves log_G(pk) = log_M(Z): the SAME secret k was used for the public key and for this answer, without revealing k."})

    t0 = time.perf_counter()
    ok = V.verify_proof(V.GENERATOR, pinned, [M], [Z], proof)
    steps.append({"who": "client", "name": "Verify proof", "ok": ok,
                  "val": f"pinned public key = {pinned.hex()}\n→ {'VALID' if ok else 'INVALID – answer rejected'}",
                  "why": "The client checks the proof against the public key it pinned at setup. If the server used any other key, the check fails and the answer is discarded before it is used."})
    hit = None
    if ok:
        N = V.mul(V.scalar_invert(r), Z)
        y = hashlib.sha512(V.lp(pw) + V.lp(N) + b"Finalize").digest()
        fp = gcs.fingerprint(y, App.flt.f)
        hit = App.flt.contains(y)
        steps.append({"who": "client", "name": "Unblind + finalize", "val": f"N = r⁻¹ · Z = k · H(x) = {N.hex()}\ny = SHA-512(x, N) = {y.hex()[:64]}…",
                      "why": "Remove r: r⁻¹ · k · r · H(x) = k · H(x). Hashing it with the password gives y = F(k, x), the ‘stamped’ password. Only the client knows y."})
        steps.append({"who": "client", "name": "Local lookup", "val": f"fingerprint = first {App.flt.f} bits of y = {fp:011x}\nin cached filter of {len(App.flt):,} stamped passwords?  {'YES' if hit else 'NO'}",
                      "why": "The client looks the fingerprint up in the filter it downloaded once at setup. Nothing is sent at this step, so the server never learns whether the password was found."})
    t_client = t_blind + (time.perf_counter() - t0)
    return {"mode": mode, "sent": M.hex(), "Z": Z.hex(), "verified": ok, "found": hit, "steps": steps,
            "ms": {"client": round(t_client * 1000, 3), "server": resp.get("server_ms"), "rtt": round(rtt, 2)},
            "dict": (srv and 999993) or 999993}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ctype, code=200):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _ip(self):
        fwd = self.headers.get("X-Forwarded-For", "")
        return fwd.split(",")[0].strip() if fwd else self.client_address[0]

    def _proxy(self, path):
        """Show the backend's console and log through this app, so one public address is enough."""
        try:
            with urllib.request.urlopen(BACKEND + path, timeout=10) as r:
                return self._send(r.read(), r.headers.get("Content-Type", "application/json"))
        except OSError:
            return self._send(b'{"error": "backend not reachable"}', "application/json", 502)

    def do_GET(self):
        if self.path == "/healthz":
            return self._send(b'{"status": "ok"}', "application/json")
        if self.path in ("/server", "/server/"):
            return self._proxy("/console")
        if self.path.startswith("/log"):
            return self._proxy(self.path)
        if self.path.startswith("/fig/"):
            name = os.path.basename(self.path[5:])
            p = os.path.join(ROOT, "results", "fig", name)
            if name.endswith(".png") and os.path.exists(p):
                return self._send(open(p, "rb").read(), "image/png")
            return self._send(b"not found", "text/plain", 404)
        page = open(os.path.join(ROOT, "frontend", "index.html"), encoding="utf-8").read()
        page = (page.replace("__PK__", App.pk.hex()).replace("__N__", f"{len(App.flt):,}")
                .replace("__FBYTES__", f"{App.filter_bytes / 1e6:.1f}").replace("__DICT__", "999,993"))
        if HOSTED:
            page = page.replace("<body>", "<body>" + BANNER, 1)
        self._send(page.encode("utf-8"), "text/html; charset=utf-8")

    def do_POST(self):
        err = lambda code, msg: self._send(json.dumps({"error": msg}).encode(), "application/json", code)
        if self.path != "/check":
            return err(404, "not found")
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return err(400, "bad request")
        if n <= 0 or n > MAX_BODY:
            return err(413, "request too large")
        try:
            req = json.loads(self.rfile.read(n))
            pw = str(req.get("pw", ""))
            mode = str(req.get("mode", "honest"))
        except (ValueError, AttributeError):
            return err(400, "bad request")
        if not pw or len(pw) > MAX_PW:
            return err(400, f"password must be 1-{MAX_PW} characters")
        if not allowed(self._ip()):
            return err(429, f"too many checks – limit is {RATE} per minute")
        pw = pw.encode("utf-8")
        try:
            out = {"baseline": baseline(pw), "voprf": voprf(pw, mode)}
        except OSError:
            return self._send(json.dumps({"error": "Backend not reachable on port 8000. Is backend/server.py running?"}).encode(), "application/json", 502)
        self._send(json.dumps(out).encode(), "application/json")


def main():
    global BACKEND
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default=BACKEND)
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8080)))
    ap.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    a = ap.parse_args()
    BACKEND = a.backend
    for i in range(30):
        try:
            setup()
            break
        except OSError:
            if i == 0:
                print("[frontend] waiting for the backend on port 8000 ...")
            time.sleep(1)
    else:
        sys.exit("Backend not reachable. Start it first:  python backend/server.py")
    print(f"[frontend] client app on http://{a.host}:{a.port}")
    ThreadingHTTPServer((a.host, a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()

"""
Checking server. Two services on one port so both schemes can be demoed side by side:

  GET  /pk               public key commitment
  POST /evaluate         VOPRF BlindEvaluate + DLEQ proof   body: {"blinded": hex}
  GET  /filter           Golomb-coded set of VOPRF fingerprints (downloaded once)
  GET  /range/<5 hex>    hash-prefix baseline (HIBP-style)

Everything the server receives is printed, so the audience can see what it learns.

  python server.py                 honest server
  python server.py --evil 0.5      uses a second, uncommitted key on 50% of queries
"""
import argparse
import json
import os
import pickle
import random
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import voprf as V

GREY, RED, GREEN, RESET = "\033[90m", "\033[91m", "\033[92m", "\033[0m"


class State:
    sk = pk = filter_blob = table = None
    evil = 0.0
    evil_sk = evil_pk = None
    lock = threading.Lock()
    n_eval = 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body: bytes, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/pk":
            self._send(200, json.dumps({"suite": "ristretto255-SHA512", "mode": "VOPRF",
                                        "pk": State.pk.hex()}).encode())
        elif self.path == "/filter":
            print(f"{GREY}[filter] client downloaded the filter "
                  f"({len(State.filter_blob):,} bytes){RESET}")
            self._send(200, State.filter_blob, "application/octet-stream")
        elif self.path.startswith("/range/"):
            prefix = self.path[7:].upper()
            lines = State.table.get(prefix, [])
            print(f"{RED}[hash-prefix] received SHA-1 prefix {prefix} "
                  f"-> returning {len(lines)} suffixes{RESET}")
            self._send(200, "\r\n".join(lines).encode(), "text/plain")
        else:
            self._send(404, b"{}")

    def do_POST(self):
        if self.path != "/evaluate":
            return self._send(404, b"{}")
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        blinded = bytes.fromhex(body["blinded"])
        cheat = random.random() < State.evil
        sk, pk = (State.evil_sk, State.evil_pk) if cheat else (State.sk, State.pk)
        try:
            ev, proof = V.blind_evaluate(sk, pk, blinded)
        except ValueError as e:
            return self._send(400, json.dumps({"error": str(e)}).encode())
        with State.lock:
            State.n_eval += 1
        tag = f"{RED}(using UNCOMMITTED key){RESET}" if cheat else ""
        print(f"{GREEN}[voprf] received blinded element {blinded.hex()[:32]}... {tag}{RESET}")
        self._send(200, json.dumps({"evaluated": ev.hex(), "proof": proof.hex()}).encode())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default="corpus")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--evil", type=float, default=0.0,
                    help="fraction of queries answered with a different key")
    a = ap.parse_args()
    State.sk = open(os.path.join(a.corpus, "server_key.bin"), "rb").read()
    State.pk = bytes.fromhex(open(os.path.join(a.corpus, "pk.hex")).read())
    State.filter_blob = open(os.path.join(a.corpus, "filter.gcs"), "rb").read()
    State.table = pickle.load(open(os.path.join(a.corpus, "hibp.bin"), "rb"))
    State.evil = a.evil
    State.evil_sk, State.evil_pk = V.generate_key_pair()
    print(f"committed pk = {State.pk.hex()}")
    if a.evil:
        print(f"{RED}EVIL MODE: {a.evil:.0%} of queries use a different key{RESET}")
    print(f"listening on http://127.0.0.1:{a.port}")
    ThreadingHTTPServer(("127.0.0.1", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()

"""
Client for the demo.

  python client.py "password123"              VOPRF check (blind, verify DLEQ, local lookup)
  python client.py "password123" --baseline   HIBP-style hash-prefix check, for comparison
  python client.py --pk <hex> ...             pin the commitment instead of fetching it

The filter is downloaded once and cached in .client_cache/.
"""
import argparse
import getpass
import hashlib
import json
import os
import time
import urllib.request

import sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "core"))
import gcs  # noqa: E402
import voprf as V  # noqa: E402

CACHE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".cache")


def get(url):
    with urllib.request.urlopen(url) as r:
        return r.read()


def post(url, obj):
    req = urllib.request.Request(url, data=json.dumps(obj).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req) as r:
        return r.read()


def load_filter(server, pk_hex):
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, f"filter_{pk_hex[:16]}.gcs")
    if not os.path.exists(path):
        print("  downloading filter (one time) ...")
        open(path, "wb").write(get(server + "/filter"))
    return gcs.Filter(open(path, "rb").read())


def voprf_check(server, pw: bytes, pinned_pk=None):
    pk_hex = pinned_pk or json.loads(get(server + "/pk"))["pk"]
    pk = bytes.fromhex(pk_hex)
    flt = load_filter(server, pk_hex)
    print(f"  committed public key  {pk_hex[:32]}...")

    t0 = time.perf_counter()
    b, blinded = V.blind(pw)
    t1 = time.perf_counter()
    print(f"  1. blind     -> sending {blinded.hex()[:32]}... ({len(blinded)} bytes)")
    resp = json.loads(post(server + "/evaluate", {"blinded": blinded.hex()}))
    t2 = time.perf_counter()
    ev, proof = bytes.fromhex(resp["evaluated"]), bytes.fromhex(resp["proof"])
    print(f"  2. server    <- evaluated element ({len(ev)} B) + DLEQ proof ({len(proof)} B)")
    try:
        out = V.finalize(pw, b, ev, blinded, proof, pk)
    except ValueError as e:
        print(f"  3. verify    REJECTED: {e}")
        print("     the server did not use its committed key. Result discarded.")
        return None
    t3 = time.perf_counter()
    print("  3. verify    DLEQ proof OK, unblinded and hashed")
    hit = flt.contains(out)
    t4 = time.perf_counter()
    print(f"  4. lookup    local filter ({len(flt):,} entries, {flt.size_bytes:,} B cached)")
    print(f"  client CPU   {((t1 - t0) + (t3 - t2) + (t4 - t3)) * 1e3:.2f} ms, "
          f"round trip {(t2 - t1) * 1e3:.2f} ms")
    return hit


def baseline_check(server, pw: bytes):
    h = hashlib.sha1(pw).hexdigest().upper()
    print(f"  SHA-1        {h}")
    print(f"  sending prefix {h[:5]}  (20 bits of the hash leave the device)")
    body = get(f"{server}/range/{h[:5]}").decode()
    lines = [l for l in body.split("\r\n") if l]
    print(f"  received {len(lines)} suffixes ({len(body):,} bytes)")
    for l in lines:
        suf, _, cnt = l.partition(":")
        if suf == h[5:]:
            print(f"  seen {cnt} times in the corpus")
            return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("password", nargs="?")
    ap.add_argument("--server", default="http://127.0.0.1:8000")
    ap.add_argument("--baseline", action="store_true")
    ap.add_argument("--pk", help="pinned public key (hex)")
    a = ap.parse_args()
    pw = (a.password or getpass.getpass("password: ")).encode()
    if a.baseline:
        print("[hash-prefix / k-anonymity check]")
        hit = baseline_check(a.server, pw)
    else:
        print("[VOPRF check]")
        hit = voprf_check(a.server, pw, a.pk)
    if hit is None:
        return
    print("RESULT: " + ("COMPROMISED - found in breach corpus" if hit else "not found"))


if __name__ == "__main__":
    main()

"""
Builds the server-side data from a "count password" list (rockyou-withcount format).

  corpus/server_key.bin   VOPRF secret key (keep private)
  corpus/pk.hex           public key commitment
  corpus/filter.gcs       Golomb-coded set of fp(F(k, b)) for every b in the corpus
  corpus/hibp.bin         SHA-1 table for the hash-prefix baseline

usage: python build_corpus.py rockyou-withcount.txt --top 1000000 --fbits 40
"""
import os as _os, sys as _sys
ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_sys.path.insert(0, _os.path.join(ROOT, "core"))

import argparse
import gzip
import hashlib
import os
import pickle
import time
from multiprocessing import Pool

import numpy as np

import gcs
import voprf as V

_SK = None


def _init(sk):
    global _SK
    _SK = sk


def _fp_chunk(args):
    words, f = args
    return [gcs.fingerprint(V.evaluate(_SK, w), f) for w in words]


def read_counts(path, top=None):
    out = []
    with (gzip.open(path, "rb") if path.endswith(".gz") else open(path, "rb")) as fh:
        for line in fh:
            line = line.rstrip(b"\n").lstrip()
            if not line:
                continue
            c, _, w = line.partition(b" ")
            if not w:
                continue
            out.append((w, int(c)))
            if top and len(out) >= top:
                break
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("counts")
    ap.add_argument("--top", type=int, default=1_000_000)
    ap.add_argument("--fbits", type=int, default=None,
                    help="fingerprint bits (default: ceil(log2 N) + 20)")
    ap.add_argument("--out", default=_os.path.join(ROOT, "corpus"))
    ap.add_argument("--workers", type=int, default=os.cpu_count())
    ap.add_argument("--seed", default=os.environ.get("SERVER_SEED", ""),
                    help="secret seed: derive the key deterministically (RFC 9497 DeriveKeyPair) so a rebuild "
                         "gives the same key and filter. Default: a fresh random key.")
    a = ap.parse_args()

    os.makedirs(a.out, exist_ok=True)
    rows = read_counts(a.counts, a.top or None)
    words = [w for w, _ in rows]
    n = len(words)
    f = a.fbits or int(np.ceil(np.log2(n))) + 20
    print(f"corpus: {n:,} passwords, fingerprint bits f={f}")

    if a.seed:
        sk, pk = V.derive_key_pair(a.seed.encode(), b"BlindCheck-VOPRF server key")
        print("key: derived from SERVER_SEED (same key on every rebuild)")
    else:
        sk, pk = V.generate_key_pair()
        print("key: fresh random key")
    open(os.path.join(a.out, "server_key.bin"), "wb").write(sk)
    open(os.path.join(a.out, "pk.hex"), "w").write(pk.hex())

    t = time.time()
    chunks = [(words[i:i + 20000], f) for i in range(0, n, 20000)]
    fps = []
    with Pool(a.workers, initializer=_init, initargs=(sk,)) as pool:
        for part in pool.imap(_fp_chunk, chunks):
            fps.extend(part)
    t_eval = time.time() - t
    blob = gcs.encode(np.array(fps, dtype=np.uint64), f)
    open(os.path.join(a.out, "filter.gcs"), "wb").write(blob)
    print(f"VOPRF evaluations: {t_eval:.1f}s with {a.workers} workers "
          f"({t_eval / n * 1e6 * a.workers:.1f} us per password per core)")
    print(f"filter: {len(blob):,} bytes ({len(blob) * 8 / n:.2f} bits/entry, "
          f"expected FP rate {n / 2 ** f:.2e})")

    # hash-prefix baseline table: prefix(5 hex) -> list of "SUFFIX:COUNT"
    t = time.time()
    table = {}
    for w, c in rows:
        hx = hashlib.sha1(w).hexdigest().upper()
        table.setdefault(hx[:5], []).append(f"{hx[5:]}:{c}")
    pickle.dump(table, open(os.path.join(a.out, "hibp.bin"), "wb"))
    print(f"hash-prefix table: {len(table):,} buckets, built in {time.time() - t:.1f}s")
    meta = dict(n=n, f=f, filter_bytes=len(blob), eval_seconds=t_eval, workers=a.workers,
                dataset=_os.path.basename(a.counts), top=a.top, selftest=words[0].decode("utf-8", "replace"))
    open(os.path.join(a.out, "meta.txt"), "w").write(repr(meta))


if __name__ == "__main__":
    main()

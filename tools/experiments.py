"""
Runs the five Phase-1 research questions on the prototype and writes results/.

RQ1/RQ2  leakage + dictionary attack: RockYou split into an attacker half and a
         victim half (each account assigned at random). The attacker guesses in
         frequency order, optionally filtering to the observed SHA-1 prefix.
RQ3      bytes per query (measured from the protocol + corpus sizes, modelled
         for larger corpora).
RQ4      CPU cost per operation (median of repeated runs) and local HTTP latency.
RQ5      DLEQ detection of misbehaving servers (10,000 trials per behaviour).

usage: python experiments.py /path/rockyou-withcount.txt
"""
import os as _os, sys as _sys
ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_sys.path.insert(0, _os.path.join(ROOT, "core"))

import hashlib
import json
import os
import statistics
import subprocess
import sys
import time
import urllib.request

import numpy as np

import gcs
import voprf as V

OUT = _os.path.join(ROOT, "results")
os.makedirs(OUT, exist_ok=True)
RNG = np.random.default_rng(20261130)
R = {}


def save():
    json.dump(R, open(os.path.join(OUT, "results.json"), "w"), indent=2)


# ------------------------------------------------------------------ data
def load(path):
    words, counts = [], []
    with open(path, "rb") as fh:
        for line in fh:
            line = line.rstrip(b"\n").lstrip()
            c, _, w = line.partition(b" ")
            if w:
                words.append(w)
                counts.append(int(c))
    return words, np.array(counts, dtype=np.int64)


def rq1_rq2(words, counts):
    print("RQ1/RQ2: splitting accounts and computing SHA-1 prefixes ...")
    a = RNG.binomial(counts, 0.5)
    b = counts - a
    total_b = int(b.sum())
    # attacker dictionary = passwords seen in half A, most frequent first
    in_a = np.flatnonzero(a > 0)
    order = in_a[np.argsort(-a[in_a], kind="stable")]
    dict_size = len(order)
    rank = np.full(len(words), -1, dtype=np.int64)
    rank[order] = np.arange(dict_size)

    pref32 = np.empty(len(words), dtype=np.uint32)
    for i, w in enumerate(words):
        pref32[i] = int.from_bytes(hashlib.sha1(w).digest()[:4], "big")

    guesses = [1, 10, 100, 1000, 10_000, 100_000, 1_000_000]
    curves = {}
    bucket_stats = {}
    victims = np.flatnonzero((b > 0) & (rank >= 0))   # victim passwords the dictionary knows
    for ell in [0, 12, 16, 20, 24]:
        if ell == 0:
            brank = rank.copy()
        else:
            p = (pref32[order] >> (32 - ell)).astype(np.int64)
            idx = np.lexsort((np.arange(dict_size), p))   # sort by prefix, then by dictionary rank
            sp = p[idx]
            starts = np.r_[0, np.flatnonzero(np.diff(sp)) + 1]
            sizes = np.diff(np.r_[starts, len(sp)])
            pos_in_bucket = np.arange(len(sp)) - np.repeat(starts, sizes)
            brank = np.full(len(words), -1, dtype=np.int64)
            brank[order[idx]] = pos_in_bucket
            bucket_stats[ell] = dict(buckets=int(len(starts)),
                                     mean_bucket=float(dict_size / 2 ** ell))
        vr = brank[victims]
        vb = b[victims]
        curves[ell] = [float(vb[vr < q].sum() / total_b) for q in guesses]
        print(f"  prefix {ell:2d} bits: " +
              "  ".join(f"q={q}:{s:.3f}" for q, s in zip(guesses, curves[ell])))

    # coverage of a top-N filter (fraction of all accounts whose password is in the top N)
    srt = np.sort(counts)[::-1]
    cum = np.cumsum(srt) / counts.sum()
    coverage = {str(n): float(cum[min(n, len(cum)) - 1])
                for n in [10_000, 100_000, 1_000_000, 10_000_000, len(cum)]}

    R["rq1_rq2"] = dict(
        unique_passwords=len(words), accounts=int(counts.sum()),
        attacker_dictionary=int(dict_size), victim_accounts=total_b,
        guesses=guesses, success={str(k): v for k, v in curves.items()},
        bucket_stats={str(k): v for k, v in bucket_stats.items()},
        top_n_coverage=coverage)
    save()


# -------------------------------------------------------------- RQ3 bytes
def rq3(words, counts):
    print("RQ3: communication ...")
    # HIBP response line: 35 hex suffix + ':' + count + CRLF
    def bucket_bytes(n_entries, mean_count_digits):
        per_line = 35 + 1 + mean_count_digits + 2
        return n_entries / 2 ** 20 * per_line

    digits = float(np.mean([len(str(c)) for c in counts[:: max(1, len(counts) // 200000)]]))
    rows = []
    for n in [1_000_000, len(words), 1_000_000_000, 2_000_000_000]:
        f = int(np.ceil(np.log2(n))) + 20
        p = gcs.rice_parameter(n, f)
        bits_per = p + 1 + 1 / (1 - 2 ** -1)  # rough; replaced by measured where we have it
        est_filter = n * (f - np.log2(n) + 1.5) / 8
        rows.append(dict(n=n, f=f,
                         hp_request=5, hp_response=bucket_bytes(n, digits),
                         hp_response_padded=max(bucket_bytes(n, digits), 800 * (35 + 1 + digits + 2)),
                         voprf_request=32, voprf_response=96,
                         filter_bytes_est=est_filter))
    # measured filters
    meas = {}
    for d in ["corpus", "corpus_full"]:
        m = os.path.join(d, "meta.txt")
        if os.path.exists(m):
            meta = eval(open(m).read())
            meas[str(meta["n"])] = meta
    # sharded download for a 1e9 corpus: s bits of leakage vs per-query download
    shard = []
    n = 1_000_000_000
    f = int(np.ceil(np.log2(n))) + 20
    full = n * (f - np.log2(n) + 1.5) / 8
    for s in [0, 4, 8, 10, 12, 16, 20]:
        shard.append(dict(s=s, download=full / 2 ** s))
    R["rq3"] = dict(rows=rows, measured=meas, shard_1e9=shard, mean_count_digits=digits)
    save()


# -------------------------------------------------------------- RQ4 time
def timeit(fn, n):
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t)
    return statistics.median(ts) * 1e3   # ms


def rq4(words):
    print("RQ4: computation ...")
    sk, pk = V.generate_key_pair()
    pw = b"correct horse battery staple"
    b, M = V.blind(pw)
    ev, proof = V.blind_evaluate(sk, pk, M)
    blob = open(_os.path.join(ROOT, "corpus", "filter.gcs"), "rb").read()
    flt = gcs.Filter(blob)
    out = V.finalize(pw, b, ev, M, proof, pk)
    n = 2000
    t = dict(
        client_blind=timeit(lambda: V.blind(pw), n),
        server_eval_only=timeit(lambda: V.mul(sk, M), n),
        server_eval_and_proof=timeit(lambda: V.blind_evaluate(sk, pk, M), n),
        client_verify_unblind_finalize=timeit(lambda: V.finalize(pw, b, ev, M, proof, pk), n),
        client_verify_only=timeit(lambda: V.verify_proof(V.GENERATOR, pk, [M], [ev], proof), n),
        client_filter_lookup=timeit(lambda: flt.contains(out), n),
        client_filter_load_1M=timeit(lambda: gcs.Filter(blob), 20),
        hp_client_sha1=timeit(lambda: hashlib.sha1(pw).hexdigest(), n),
    )
    # baseline lookup on a bucket of realistic size (~1,600 lines for a 1.7e9 corpus)
    bucket = "\r\n".join(f"{os.urandom(18).hex()[:35].upper()}:{i}" for i in range(1600))
    target = bucket.split("\r\n")[-1].split(":")[0]
    t["hp_client_parse_bucket_1600"] = timeit(
        lambda: any(l.split(":")[0] == target for l in bucket.split("\r\n")), n)
    t["server_throughput_per_core"] = 1000 / t["server_eval_and_proof"]
    t["client_total_voprf"] = (t["client_blind"] + t["client_verify_unblind_finalize"]
                               + t["client_filter_lookup"])
    t["client_total_hp"] = t["hp_client_sha1"] + t["hp_client_parse_bucket_1600"]

    # end-to-end over HTTP on localhost
    srv = subprocess.Popen([sys.executable, _os.path.join(ROOT, "backend", "server.py"), "--port", "8010"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2.5)
    try:
        url = "http://127.0.0.1:8010"
        pkh = bytes.fromhex(open(_os.path.join(ROOT, "corpus", "pk.hex")).read())
        lat_v, lat_h = [], []
        for i in range(300):
            w = words[RNG.integers(0, 1_000_000)]
            t0 = time.perf_counter()
            bb, MM = V.blind(w)
            req = urllib.request.Request(url + "/evaluate",
                                         data=json.dumps({"blinded": MM.hex()}).encode())
            r = json.loads(urllib.request.urlopen(req).read())
            o = V.finalize(w, bb, bytes.fromhex(r["evaluated"]), MM,
                           bytes.fromhex(r["proof"]), pkh)
            flt.contains(o)
            lat_v.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            h = hashlib.sha1(w).hexdigest().upper()
            urllib.request.urlopen(f"{url}/range/{h[:5]}").read()
            lat_h.append(time.perf_counter() - t0)
        t["e2e_localhost_voprf_ms"] = statistics.median(lat_v) * 1e3
        t["e2e_localhost_hp_ms"] = statistics.median(lat_h) * 1e3
    finally:
        srv.terminate()
    for k, v in t.items():
        print(f"  {k:34s} {v:10.4f}")
    R["rq4"] = t
    save()


# -------------------------------------------------------------- RQ5 DLEQ
def rq5():
    print("RQ5: accountability ...")
    sk, pk = V.generate_key_pair()           # committed key
    sk2, pk2 = V.generate_key_pair()         # key the server should not use
    trials = 10_000
    res = {}

    def run(name, respond, client_pk=pk):
        detected = 0
        for i in range(trials):
            pw = b"pw%d" % i
            b, M = V.blind(pw)
            ev, proof = respond(M)
            try:
                V.finalize(pw, b, ev, M, proof, client_pk)
            except ValueError:
                detected += 1
        res[name] = dict(trials=trials, rejected=detected)
        print(f"  {name:42s} rejected {detected}/{trials}")

    saved = V.blind_evaluate(sk, pk, V.blind(b"earlier")[1])
    run("honest server", lambda M: V.blind_evaluate(sk, pk, M))
    run("other key, valid proof for other key", lambda M: V.blind_evaluate(sk2, pk2, M))
    run("other key, proof replayed from earlier",
        lambda M: (V.mul(sk2, M), saved[1]))
    run("random evaluated element", lambda M: (V.mul_base(V.scalar_random()),
                                               V.blind_evaluate(sk, pk, M)[1]))
    run("honest element, random proof bytes",
        lambda M: (V.mul(sk, M), V.scalar_random() + V.scalar_random()))
    run("split view: other key + client given other pk",
        lambda M: V.blind_evaluate(sk2, pk2, M), client_pk=pk2)

    # partial cheating: 1% of queries
    cheat = RNG.random(trials) < 0.01
    det = 0
    for i in range(trials):
        pw = b"q%d" % i
        b, M = V.blind(pw)
        ev, proof = (V.blind_evaluate(sk2, pk2, M) if cheat[i] else V.blind_evaluate(sk, pk, M))
        try:
            V.finalize(pw, b, ev, M, proof, pk)
        except ValueError:
            det += 1
    res["cheat on 1% of queries"] = dict(trials=trials, cheated=int(cheat.sum()), rejected=det)
    print(f"  cheat on 1%: cheated {int(cheat.sum())}, rejected {det}")
    R["rq5"] = res
    save()


def correctness(words):
    print("Correctness: membership + false positives on the 1M demo filter ...")
    sk = open(_os.path.join(ROOT, "corpus", "server_key.bin"), "rb").read()
    flt = gcs.Filter(open(_os.path.join(ROOT, "corpus", "filter.gcs"), "rb").read())
    idx = RNG.integers(0, 1_000_000, 20_000)
    tp = sum(flt.contains(V.evaluate(sk, words[i])) for i in idx)
    outside = RNG.integers(1_000_000, len(words), 20_000)
    fp_known = sum(flt.contains(V.evaluate(sk, words[i])) for i in outside)
    rnd = sum(flt.contains(V.evaluate(sk, os.urandom(12).hex().encode())) for _ in range(200_000))
    R["correctness"] = dict(members_tested=20_000, members_found=int(tp),
                            nonmembers_tested=20_000, nonmembers_flagged=int(fp_known),
                            random_tested=200_000, random_flagged=int(rnd),
                            expected_fp=1_000_000 / 2 ** 40)
    print("  ", R["correctness"])
    save()


if __name__ == "__main__":
    if os.path.exists(os.path.join(OUT, "results.json")):
        R.update(json.load(open(os.path.join(OUT, "results.json"))))
    words, counts = load(sys.argv[1])
    steps = sys.argv[2:] or ["rq1", "rq3", "rq4", "rq5", "correct"]
    if "rq1" in steps: rq1_rq2(words, counts)
    if "rq3" in steps: rq3(words, counts)
    if "rq4" in steps: rq4(words)
    if "rq5" in steps: rq5()
    if "correct" in steps: correctness(words)
    print("done ->", os.path.join(OUT, "results.json"))

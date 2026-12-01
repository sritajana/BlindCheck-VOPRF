"""Golomb–Rice filter: known positives must be found; false positives must be rare."""
import numpy as np
import gcs
import voprf as V


def build(sk, words, f):
    fps = sorted(gcs.fingerprint(V.evaluate(sk, w), f) for w in words)
    return gcs.Filter(gcs.encode(np.array(fps, dtype=np.uint64), f))


def test_filter_positives_and_negatives():
    sk, _ = V.generate_key_pair()
    words = [f"breached{i}".encode() for i in range(3000)]
    f = (len(words) - 1).bit_length() + 20           # same rule as tools/build_corpus.py
    flt = build(sk, words, f)
    assert all(flt.contains(V.evaluate(sk, w)) for w in words)            # no false negatives
    false_pos = sum(flt.contains(V.evaluate(sk, f"clean{i}".encode())) for i in range(3000))
    assert false_pos <= 1                                                  # expected ~1 in a million


def test_filter_is_keyed():
    """With a different server key, breached passwords are NOT found – the filter is useless without k."""
    sk, _ = V.generate_key_pair()
    sk2, _ = V.generate_key_pair()
    words = [f"breached{i}".encode() for i in range(500)]
    flt = build(sk, words, 29)
    assert sum(flt.contains(V.evaluate(sk2, w)) for w in words) <= 1

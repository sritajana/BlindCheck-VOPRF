"""Cryptographic tests: RFC 9497 test vectors, proof checks and tampering."""
import pytest
import voprf as V
from test_voprf import VECTORS, SEED, KEYINFO, SK, PK, BLIND, R   # official RFC values (tools/test_voprf.py)


def test_rfc_key_derivation():
    assert V.derive_key_pair(SEED, KEYINFO) == (SK, PK)


@pytest.mark.parametrize("i", range(len(VECTORS)))
def test_rfc_vectors(i):
    t = VECTORS[i]
    _, blinded = V.blind(t["inp"], BLIND)
    assert blinded == t["blinded"]
    ev, proof = V.blind_evaluate(SK, PK, blinded, R)
    assert ev == t["ev"] and proof == t["proof"]
    assert V.finalize(t["inp"], BLIND, ev, blinded, proof, PK) == t["out"]


def test_full_round_trip_matches_direct_evaluation():
    sk, pk = V.generate_key_pair()
    r, M = V.blind(b"iloveyou")
    Z, proof = V.blind_evaluate(sk, pk, M)
    assert V.finalize(b"iloveyou", r, Z, M, proof, pk) == V.evaluate(sk, b"iloveyou")


def test_blinded_value_changes_every_time():
    assert len({V.blind(b"iloveyou")[1] for _ in range(20)}) == 20


def _session():
    sk, pk = V.generate_key_pair()
    r, M = V.blind(b"password123")
    Z, proof = V.blind_evaluate(sk, pk, M)
    return sk, pk, r, M, Z, proof


def test_valid_proof_accepted():
    sk, pk, r, M, Z, proof = _session()
    assert V.finalize(b"password123", r, Z, M, proof, pk)


def test_tampered_proof_rejected():
    sk, pk, r, M, Z, proof = _session()
    bad = bytearray(proof); bad[3] ^= 1
    with pytest.raises(ValueError):
        V.finalize(b"password123", r, Z, M, bytes(bad), pk)


def test_tampered_response_rejected():
    sk, pk, r, M, Z, proof = _session()
    with pytest.raises(ValueError):
        V.finalize(b"password123", r, V.mul_base(V.scalar_random()), M, proof, pk)


def test_wrong_server_key_rejected():
    sk, pk, r, M, Z, proof = _session()
    sk2, pk2 = V.generate_key_pair()
    Z2, proof2 = V.blind_evaluate(sk2, pk2, M)          # server secretly uses another key
    with pytest.raises(ValueError):
        V.finalize(b"password123", r, Z2, M, proof2, pk)   # client still pins the original pk


def test_replayed_proof_rejected():
    sk, pk, r, M, Z, proof = _session()
    r2, M2 = V.blind(b"other")
    with pytest.raises(ValueError):
        V.finalize(b"other", r2, V.mul(sk, M2), M2, proof, pk)   # right key, old proof


def test_invalid_point_rejected():
    sk, pk = V.generate_key_pair()
    with pytest.raises(ValueError):
        V.blind_evaluate(sk, pk, b"\x00" * 32)          # identity element is not allowed

"""Checks voprf.py against RFC 9497 Appendix A.1.2 (ristretto255-SHA512, VOPRF)."""
import os as _os, sys as _sys
ROOT = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_sys.path.insert(0, _os.path.join(ROOT, "core"))

import voprf as V

h = bytes.fromhex
SEED = h("a3" * 32)
KEYINFO = h("74657374206b6579")
SK = h("e6f73f344b79b379f1a0dd37e07ff62e38d9f71345ce62ae3a9bc60b04ccd909")
PK = h("c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e")
BLIND = h("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706")
R = h("222a5e897cf59db8145db8d16e597e8facb80ae7d4e26d9881aa6f61d645fc0e")

VECTORS = [
    dict(inp=h("00"),
         blinded=h("863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945"),
         ev=h("aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e"),
         proof=h("ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd06"
                 "6d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d"),
         out=h("b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7d"
               "a4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c")),
    dict(inp=h("5a" * 17),
         blinded=h("cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c"),
         ev=h("60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468"),
         proof=h("401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a"
                 "67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02"),
         out=h("8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60"
               "356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6")),
]


def test_keygen():
    sk, pk = V.derive_key_pair(SEED, KEYINFO)
    assert sk == SK, sk.hex()
    assert pk == PK, pk.hex()


def test_vectors():
    for i, t in enumerate(VECTORS, 1):
        _, blinded = V.blind(t["inp"], BLIND)
        assert blinded == t["blinded"], f"vector {i}: blinded"
        ev, proof = V.blind_evaluate(SK, PK, blinded, R)
        assert ev == t["ev"], f"vector {i}: evaluated"
        assert proof == t["proof"], f"vector {i}: proof"
        out = V.finalize(t["inp"], BLIND, ev, blinded, proof, PK)
        assert out == t["out"], f"vector {i}: output"
        assert V.evaluate(SK, t["inp"]) == t["out"], f"vector {i}: direct eval"


def test_bad_proof_rejected():
    t = VECTORS[0]
    bad = bytearray(t["proof"]); bad[5] ^= 1
    try:
        V.finalize(t["inp"], BLIND, t["ev"], t["blinded"], bytes(bad), PK)
    except ValueError:
        return
    raise AssertionError("tampered proof was accepted")


if __name__ == "__main__":
    test_keygen(); test_vectors(); test_bad_proof_rejected()
    print("RFC 9497 A.1.2 test vectors: all passed")

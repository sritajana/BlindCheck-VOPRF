"""
VOPRF (RFC 9497), suite ristretto255-SHA512, mode 0x01.

Group operations come from libsodium (loaded with ctypes). Everything else
(hash-to-group, hash-to-scalar, DLEQ proof, finalize) follows the RFC text.
Checked against the RFC 9497 Appendix A.1.2 test vectors (see test_voprf.py).
"""
import ctypes
import ctypes.util
import hashlib
import os

# ---------------------------------------------------------------- libsodium
def _load_sodium():
    cands = [ctypes.util.find_library("sodium"), "libsodium.so.23", "libsodium.so",
             "/opt/homebrew/lib/libsodium.dylib", "/usr/local/lib/libsodium.dylib", "libsodium.dylib"]
    for c in cands:
        if not c:
            continue
        try:
            return ctypes.CDLL(c)
        except OSError:
            pass
    raise OSError("libsodium not found. Install it: Mac 'brew install libsodium', "
                  "Ubuntu/WSL 'sudo apt install libsodium23'")


_s = _load_sodium()
if _s.sodium_init() < 0:
    raise RuntimeError("libsodium failed to initialise")

ELEM = 32      # bytes in a serialized ristretto255 element
SCALAR = 32    # bytes in a serialized scalar
HASH_LEN = 64  # SHA-512 output, also Nh in the RFC


def _buf(n):
    return ctypes.create_string_buffer(n)


def scalar_reduce64(b64: bytes) -> bytes:
    out = _buf(SCALAR)
    _s.crypto_core_ristretto255_scalar_reduce(out, b64)
    return out.raw


def scalar_mul(a: bytes, b: bytes) -> bytes:
    out = _buf(SCALAR)
    _s.crypto_core_ristretto255_scalar_mul(out, a, b)
    return out.raw


def scalar_sub(a: bytes, b: bytes) -> bytes:
    out = _buf(SCALAR)
    _s.crypto_core_ristretto255_scalar_sub(out, a, b)
    return out.raw


def scalar_invert(a: bytes) -> bytes:
    out = _buf(SCALAR)
    if _s.crypto_core_ristretto255_scalar_invert(out, a) != 0:
        raise ValueError("scalar is zero")
    return out.raw


def scalar_random() -> bytes:
    out = _buf(SCALAR)
    _s.crypto_core_ristretto255_scalar_random(out)
    return out.raw


def mul(k: bytes, P: bytes) -> bytes:
    out = _buf(ELEM)
    if _s.crypto_scalarmult_ristretto255(out, k, P) != 0:
        raise ValueError("scalar multiplication gave the identity / bad point")
    return out.raw


def mul_base(k: bytes) -> bytes:
    out = _buf(ELEM)
    if _s.crypto_scalarmult_ristretto255_base(out, k) != 0:
        raise ValueError("bad scalar")
    return out.raw


def add(P: bytes, Q: bytes) -> bytes:
    out = _buf(ELEM)
    if _s.crypto_core_ristretto255_add(out, P, Q) != 0:
        raise ValueError("bad point")
    return out.raw


def is_valid_point(P: bytes) -> bool:
    return len(P) == ELEM and _s.crypto_core_ristretto255_is_valid_point(P) == 1


def from_hash(b64: bytes) -> bytes:
    out = _buf(ELEM)
    _s.crypto_core_ristretto255_from_hash(out, b64)
    return out.raw


# ristretto255 generator (RFC 9496)
GENERATOR = bytes.fromhex(
    "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76")

# ------------------------------------------------------------ hash helpers


def i2osp(x: int, n: int) -> bytes:
    return x.to_bytes(n, "big")


def expand_message_xmd(msg: bytes, dst: bytes, length: int) -> bytes:
    """RFC 9380 section 5.3.1 with SHA-512."""
    b_in_bytes, r_in_bytes = 64, 128
    ell = -(-length // b_in_bytes)
    if ell > 255 or len(dst) > 255:
        raise ValueError("expand_message_xmd: bad length")
    dst_prime = dst + i2osp(len(dst), 1)
    z_pad = bytes(r_in_bytes)
    b0 = hashlib.sha512(z_pad + msg + i2osp(length, 2) + b"\x00" + dst_prime).digest()
    b1 = hashlib.sha512(b0 + b"\x01" + dst_prime).digest()
    out = [b1]
    for i in range(2, ell + 1):
        prev = bytes(x ^ y for x, y in zip(b0, out[-1]))
        out.append(hashlib.sha512(prev + i2osp(i, 1) + dst_prime).digest())
    return b"".join(out)[:length]


def lp(x: bytes) -> bytes:
    """length-prefixed: I2OSP(len(x), 2) || x"""
    return i2osp(len(x), 2) + x


# ------------------------------------------------------------- the suite
MODE_VOPRF = 0x01
IDENTIFIER = b"ristretto255-SHA512"
CONTEXT = b"OPRFV1-" + i2osp(MODE_VOPRF, 1) + b"-" + IDENTIFIER


def hash_to_group(x: bytes) -> bytes:
    return from_hash(expand_message_xmd(x, b"HashToGroup-" + CONTEXT, 64))


def hash_to_scalar(x: bytes, dst: bytes = None) -> bytes:
    dst = dst if dst is not None else b"HashToScalar-" + CONTEXT
    return scalar_reduce64(expand_message_xmd(x, dst, 64))


def derive_key_pair(seed: bytes, info: bytes):
    derive_input = seed + lp(info)
    for counter in range(256):
        sk = hash_to_scalar(derive_input + i2osp(counter, 1),
                            b"DeriveKeyPair" + CONTEXT)
        if sk != bytes(32):
            return sk, mul_base(sk)
    raise ValueError("DeriveKeyPairError")


def generate_key_pair():
    sk = scalar_random()
    return sk, mul_base(sk)


# ------------------------------------------------------------- DLEQ proof

def _composites_fast(k, B, C, D):
    """ComputeCompositesFast for the server (knows k)."""
    seed = hashlib.sha512(lp(B) + lp(b"Seed-" + CONTEXT)).digest()
    M = None
    for i, (Ci, Di) in enumerate(zip(C, D)):
        di = hash_to_scalar(lp(seed) + i2osp(i, 2) + lp(Ci) + lp(Di) + b"Composite")
        t = mul(di, Ci)
        M = t if M is None else add(M, t)
    Z = mul(k, M)
    return M, Z


def _composites(B, C, D):
    """ComputeComposites for the client (no k)."""
    seed = hashlib.sha512(lp(B) + lp(b"Seed-" + CONTEXT)).digest()
    M = Z = None
    for i, (Ci, Di) in enumerate(zip(C, D)):
        di = hash_to_scalar(lp(seed) + i2osp(i, 2) + lp(Ci) + lp(Di) + b"Composite")
        tM, tZ = mul(di, Ci), mul(di, Di)
        M = tM if M is None else add(M, tM)
        Z = tZ if Z is None else add(Z, tZ)
    return M, Z


def _challenge(B, M, Z, t2, t3):
    return hash_to_scalar(lp(B) + lp(M) + lp(Z) + lp(t2) + lp(t3) + b"Challenge")


def generate_proof(k, A, B, C, D, r=None):
    M, Z = _composites_fast(k, B, C, D)
    r = r if r is not None else scalar_random()
    t2, t3 = mul(r, A), mul(r, M)
    c = _challenge(B, M, Z, t2, t3)
    s = scalar_sub(r, scalar_mul(c, k))
    return c + s


def verify_proof(A, B, C, D, proof) -> bool:
    if len(proof) != 2 * SCALAR:
        return False
    c, s = proof[:SCALAR], proof[SCALAR:]
    try:
        M, Z = _composites(B, C, D)
        t2 = add(mul(s, A), mul(c, B))
        t3 = add(mul(s, M), mul(c, Z))
    except ValueError:
        return False
    return _challenge(B, M, Z, t2, t3) == c


# ------------------------------------------------------- protocol functions

def blind(inp: bytes, b=None):
    """Client: returns (blind scalar, blinded element)."""
    b = b if b is not None else scalar_random()
    P = hash_to_group(inp)
    return b, mul(b, P)


def blind_evaluate(sk, pk, blinded, r=None):
    """Server: returns (evaluated element, proof)."""
    if not is_valid_point(blinded):
        raise ValueError("invalid blinded element")
    ev = mul(sk, blinded)
    proof = generate_proof(sk, GENERATOR, pk, [blinded], [ev], r)
    return ev, proof


def finalize(inp: bytes, b, ev, blinded, proof, pk) -> bytes:
    """Client: verify the proof, unblind, hash. Raises on a bad proof."""
    if not is_valid_point(ev):
        raise ValueError("invalid evaluated element")
    if not verify_proof(GENERATOR, pk, [blinded], [ev], proof):
        raise ValueError("VerifyError: DLEQ proof did not verify")
    N = mul(scalar_invert(b), ev)
    return hashlib.sha512(lp(inp) + lp(N) + b"Finalize").digest()


def evaluate(sk, inp: bytes) -> bytes:
    """Server-side direct evaluation F(k, x), used to build the lookup filter."""
    N = mul(sk, hash_to_group(inp))
    return hashlib.sha512(lp(inp) + lp(N) + b"Finalize").digest()

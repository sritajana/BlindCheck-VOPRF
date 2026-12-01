"""
Golomb-Rice coded set of truncated VOPRF outputs.

The server publishes fingerprints fp(b) = first f bits of F(k, b) for every b
in the breach corpus, sorted, delta-encoded and Rice coded. The client
downloads this once and checks fp(F(k, x)) locally, so per-query traffic never
contains anything derived from x except the blinded element.

Layout: header | unary quotients (bit stream) | p-bit remainders (bit stream).
Keeping the two streams apart makes decoding a few numpy calls.

Size is about (f - log2 N + 1.5) bits per entry; false-positive rate per
query is about N / 2^f.
"""
import struct
import numpy as np

MAGIC = b"GCS2"
HDR = ">BBQQ"           # f, p, n, number of unary bits
HDR_LEN = 4 + struct.calcsize(HDR)


def fingerprint(out: bytes, f: int) -> int:
    return int.from_bytes(out[:8], "big") >> (64 - f)


def rice_parameter(n: int, f: int) -> int:
    mean_gap = (2.0 ** f) / n
    return max(0, int(np.floor(np.log2(mean_gap * np.log(2)))))


def encode(fps, f: int) -> bytes:
    fps = np.unique(np.asarray(fps, dtype=np.uint64))
    n = len(fps)
    p = rice_parameter(n, f)
    deltas = np.diff(fps, prepend=np.uint64(0))
    q = (deltas >> np.uint64(p)).astype(np.int64)
    r = deltas & np.uint64((1 << p) - 1)
    # unary: q ones then a zero -> zero positions are cumsum(q+1)-1
    ulen = int((q + 1).sum())
    ubits = np.ones(ulen, dtype=np.uint8)
    ubits[np.cumsum(q + 1) - 1] = 0
    # remainders, p bits each, MSB first
    shifts = np.arange(p - 1, -1, -1, dtype=np.uint64)
    rbits = ((r[:, None] >> shifts[None, :]) & np.uint64(1)).astype(np.uint8).ravel()
    return (MAGIC + struct.pack(HDR, f, p, n, ulen)
            + np.packbits(ubits).tobytes() + np.packbits(rbits).tobytes())


def decode(blob: bytes):
    if blob[:4] != MAGIC:
        raise ValueError("not a GCS2 file")
    f, p, n, ulen = struct.unpack(HDR, blob[4:HDR_LEN])
    ubytes = (ulen + 7) // 8
    ubits = np.unpackbits(np.frombuffer(blob[HDR_LEN:HDR_LEN + ubytes], np.uint8))[:ulen]
    zeros = np.flatnonzero(ubits == 0).astype(np.int64)
    q = np.diff(zeros, prepend=-1) - 1
    rbits = np.unpackbits(np.frombuffer(blob[HDR_LEN + ubytes:], np.uint8))[:n * p]
    if p:
        weights = (np.uint64(1) << np.arange(p - 1, -1, -1, dtype=np.uint64))
        r = (rbits.reshape(n, p).astype(np.uint64) * weights).sum(axis=1, dtype=np.uint64)
    else:
        r = np.zeros(n, np.uint64)
    deltas = (q.astype(np.uint64) << np.uint64(p)) | r
    return f, np.cumsum(deltas, dtype=np.uint64)


class Filter:
    def __init__(self, blob: bytes):
        self.f, self.fps = decode(blob)
        self.size_bytes = len(blob)

    def __len__(self):
        return len(self.fps)

    def contains(self, out: bytes) -> bool:
        x = np.uint64(fingerprint(out, self.f))
        i = np.searchsorted(self.fps, x)
        return bool(i < len(self.fps) and self.fps[i] == x)

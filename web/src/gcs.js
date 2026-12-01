// Golomb–Rice coded set reader — browser port of core/gcs.py (format "GCS2").
// Layout: "GCS2" | f(u8) p(u8) n(u64) ulen(u64) | unary quotients | p-bit remainders.
export class Filter {
  constructor(buf) {
    const b = new Uint8Array(buf), dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    if (String.fromCharCode(...b.slice(0, 4)) !== "GCS2") throw new Error("not a GCS2 filter");
    this.f = b[4]; const p = b[5];
    const n = Number(dv.getBigUint64(6)), ulen = Number(dv.getBigUint64(14));
    if (this.f > 52) throw new Error("fingerprints wider than 52 bits are not supported in the browser");
    const H = 22, ubytes = Math.ceil(ulen / 8);
    const fps = new Float64Array(n);
    let ui = 0, ri = (H + ubytes) * 8, acc = 0;
    const bit = (pos) => (b[pos >> 3] >> (7 - (pos & 7))) & 1;
    const ustart = H * 8;
    for (let i = 0; i < n; i++) {
      let q = 0; while (bit(ustart + ui) === 1) { q++; ui++; } ui++;
      let r = 0; for (let j = 0; j < p; j++) r = r * 2 + bit(ri++);
      acc += q * 2 ** p + r; fps[i] = acc;
    }
    this.fps = fps; this.n = n; this.p = p; this.bytes = b.length;
  }
  fingerprint(out) { // first f bits of the 64-byte VOPRF output
    let x = 0; for (let i = 0; i < 7; i++) x = x * 256 + out[i];   // 56 bits, exact in a double
    return Math.floor(x / 2 ** (56 - this.f));
  }
  contains(out) {
    const x = this.fingerprint(out); let lo = 0, hi = this.n;
    while (lo < hi) { const m = (lo + hi) >> 1; if (this.fps[m] < x) lo = m + 1; else hi = m; }
    return lo < this.n && this.fps[lo] === x;
  }
}

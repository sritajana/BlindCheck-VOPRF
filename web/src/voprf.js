// RFC 9497 VOPRF client, suite ristretto255-SHA512 (mode 0x01) — runs in the browser.
// A line-by-line port of core/voprf.py (client side only). Group maths from @noble/curves;
// the protocol steps (HashToGroup, Blind, DLEQ verification, Finalize) follow the RFC text.
import { ristretto255, ristretto255_hasher } from "@noble/curves/ed25519.js";
import { expand_message_xmd } from "@noble/curves/abstract/hash-to-curve.js";
import { sha512 } from "@noble/hashes/sha2.js";

const P = ristretto255.Point;
const Fn = P.Fn;
const enc = new TextEncoder();
const u8 = (s) => enc.encode(s);
export const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const i2osp = (x, n) => { const o = new Uint8Array(n); for (let i = n - 1; i >= 0; i--) { o[i] = x & 0xff; x >>= 8; } return o; };
const lp = (x) => cat(i2osp(x.length, 2), x);
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (h) => { if (h.length % 2) throw new Error("bad hex"); const o = new Uint8Array(h.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(2 * i, 2), 16); return o; };
const le2n = (b) => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };
const n2le = (n) => { const o = new Uint8Array(32); for (let i = 0; i < 32; i++) { o[i] = Number(n & 0xffn); n >>= 8n; } return o; };

const CONTEXT = cat(u8("OPRFV1-"), i2osp(1, 1), u8("-ristretto255-SHA512"));
const GENERATOR = P.BASE;

export function hashToGroup(x) {
  return ristretto255_hasher.deriveToCurve(expand_message_xmd(x, cat(u8("HashToGroup-"), CONTEXT), 64, sha512));
}
export function hashToScalar(x, dst = cat(u8("HashToScalar-"), CONTEXT)) {
  return Fn.create(le2n(expand_message_xmd(x, dst, 64, sha512)));
}
export function randomScalar() {
  for (;;) { const b = crypto.getRandomValues(new Uint8Array(64)); const s = Fn.create(le2n(b)); if (s !== 0n) return s; }
}
const scalarFromBytes = (b) => { const s = le2n(b); if (s >= Fn.ORDER) throw new Error("non-canonical scalar"); return s; };
const point = (b) => { const Q = P.fromBytes(b); if (Q.equals(P.ZERO)) throw new Error("identity element"); return Q; };

/** Client step 1–2: map the password to the curve and hide it with a random r. */
export function blind(input, r = randomScalar()) {
  const Hx = hashToGroup(input);
  return { r, Hx: Hx.toBytes(), blinded: Hx.multiply(r).toBytes() };
}

function composites(B, C, D) {
  const seed = sha512(cat(lp(B), lp(cat(u8("Seed-"), CONTEXT))));
  const di = hashToScalar(cat(lp(seed), i2osp(0, 2), lp(C), lp(D), u8("Composite")));
  return [point(C).multiply(di), point(D).multiply(di)];
}

/** DLEQ verification: proves log_G(pk) == log_M(Z) without revealing k. */
export function verifyProof(pk, blinded, evaluated, proof) {
  if (proof.length !== 64) return false;
  try {
    const c = scalarFromBytes(proof.slice(0, 32)), s = scalarFromBytes(proof.slice(32));
    const B = point(pk);
    const [M, Z] = composites(pk, blinded, evaluated);
    const t2 = (s === 0n ? P.ZERO : GENERATOR.multiply(s)).add(c === 0n ? P.ZERO : B.multiply(c));
    const t3 = (s === 0n ? P.ZERO : M.multiply(s)).add(c === 0n ? P.ZERO : Z.multiply(c));
    const expected = hashToScalar(cat(lp(pk), lp(M.toBytes()), lp(Z.toBytes()), lp(t2.toBytes()), lp(t3.toBytes()), u8("Challenge")));
    return expected === c;
  } catch { return false; }
}

/** Client steps 9–10: check the proof, remove r, hash → F(k, x). Throws if the proof is bad. */
export function finalize(input, r, blinded, evaluated, proof, pk) {
  const Z = point(evaluated);
  if (!verifyProof(pk, blinded, evaluated, proof)) throw new Error("VerifyError: DLEQ proof did not verify");
  const N = Z.multiply(Fn.inv(r)).toBytes();
  return sha512(cat(lp(input), lp(N), u8("Finalize")));
}

export const scalarToBytes = n2le;
export { sha512 };

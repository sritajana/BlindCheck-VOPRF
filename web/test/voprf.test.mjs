// Browser crypto checked against RFC 9497 A.1.2 and against the original Python implementation.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import * as V from "../src/voprf.js";
import { Filter } from "../src/gcs.js";

const h = V.unhex;
const PK = h("c803e2cc6b05fc15064549b5920659ca4a77b2cca6f04f6b357009335476ad4e");
const BLIND = h("64d37aed22a27f5191de1c1d69fadb899d8862b58eb4220029e036ec4c1f6706");
const le = (b) => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };
const RFC = [
  { inp: "00", blinded: "863f330cc1a1259ed5a5998a23acfd37fb4351a793a5b3c090b642ddc439b945",
    ev: "aa8fa048764d5623868679402ff6108d2521884fa138cd7f9c7669a9a014267e",
    proof: "ddef93772692e535d1a53903db24367355cc2cc78de93b3be5a8ffcc6985dd066d4346421d17bf5117a2a1ff0fcb2a759f58a539dfbe857a40bce4cf49ec600d",
    out: "b58cfbe118e0cb94d79b5fd6a6dafb98764dff49c14e1770b566e42402da1a7da4d8527693914139caee5bd03903af43a491351d23b430948dd50cde10d32b3c" },
  { inp: "5a".repeat(17), blinded: "cc0b2a350101881d8a4cba4c80241d74fb7dcbfde4a61fde2f91443c2bf9ef0c",
    ev: "60a59a57208d48aca71e9e850d22674b611f752bed48b36f7a91b372bd7ad468",
    proof: "401a0da6264f8cf45bb2f5264bc31e109155600babb3cd4e5af7d181a2c9dc0a67154fabf031fd936051dec80b0b6ae29c9503493dde7393b722eafdf5a50b02",
    out: "8a9a2f3c7f085b65933594309041fc1898d42d0858e59f90814ae90571a6df60356f4610bf816f27afdd84f47719e480906d27ecd994985890e5f539e7ea74b6" },
];

for (const [i, t] of RFC.entries()) {
  test(`RFC 9497 A.1.2 vector ${i + 1}: blind, verify, finalize`, () => {
    const { blinded } = V.blind(h(t.inp), le(BLIND));
    assert.equal(V.hex(blinded), t.blinded);
    assert.equal(V.verifyProof(PK, blinded, h(t.ev), h(t.proof)), true);
    assert.equal(V.hex(V.finalize(h(t.inp), le(BLIND), blinded, h(t.ev), h(t.proof), PK)), t.out);
  });
}

test("tampered proof is rejected", () => {
  const t = RFC[0]; const bad = h(t.proof); bad[5] ^= 1;
  assert.throws(() => V.finalize(h(t.inp), le(BLIND), h(t.blinded), h(t.ev), bad, PK), /VerifyError/);
});
test("tampered evaluated element is rejected", () => {
  const t = RFC[0]; assert.equal(V.verifyProof(PK, h(t.blinded), h(RFC[1].ev), h(t.proof)), false);
});
test("wrong public key is rejected", () => {
  const t = RFC[0]; const other = V.hex(V.blind(new Uint8Array([1])).blinded);
  assert.equal(V.verifyProof(h(other), h(t.blinded), h(t.ev), h(t.proof)), false);
});
test("identity / invalid group elements are rejected", () => {
  const t = RFC[0];
  assert.equal(V.verifyProof(PK, h(t.blinded), new Uint8Array(32), h(t.proof)), false);
  assert.equal(V.verifyProof(PK, h(t.blinded), new Uint8Array(32).fill(255), h(t.proof)), false);
});
test("blinded value is fresh every time", () => {
  const s = new Set(Array.from({ length: 10 }, () => V.hex(V.blind(V.cat(new TextEncoder().encode("iloveyou"))).blinded)));
  assert.equal(s.size, 10);
});

const fx = JSON.parse(readFileSync(new URL("./fixture_python.json", import.meta.url)));
test("matches the Python implementation on 8 random sessions", () => {
  for (const s of fx.sessions) {
    const r = le(h(s.r));
    assert.equal(V.hex(V.blind(h(s.inp), r).blinded), s.M);
    assert.equal(V.hex(V.finalize(h(s.inp), r, h(s.M), h(s.Z), h(s.proof), h(s.pk))), s.out);
  }
});
test("GCS filter decoded in JS gives the same answers as Python", () => {
  const flt = new Filter(readFileSync(new URL("./fixture_filter.gcs", import.meta.url)));
  assert.equal(flt.n, 5000);
  for (const m of fx.filter.members) assert.equal(flt.contains(h(m)), true);
  assert.ok(fx.filter.nonmembers.filter((m) => flt.contains(h(m))).length <= 1);
});

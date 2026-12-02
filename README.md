# BlindCheck — private compromised-password checking with a verifiable OPRF

**BITS F463 Cryptography · Innovation and Implementation Exercise · BITS Pilani, Dubai Campus · First Semester 2026–27**
Team: Ruuthvik (2024A7PS0265U) · Tanush (2024A7PS0305U) · Neil (2024A7PS0485U) · Sritajana (2024A7PS0245U) — supervised by Prof Raja Muthalagu

> Check whether a password appears in a data breach **without revealing the password to the checking server.**
> Academic research prototype — not a production password service. Use test passwords only.

[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/sritajana/BlindCheck-VOPRF/blob/main/notebooks/BlindCheck_Colab.ipynb) — run the tests, the protocol step by step, the backend, the website and the APIs in Google Colab

**Live website:** https://blindcheck-voprf.onrender.com  (free hosting: the first load after 15 min idle takes about a minute)

**Server public key (pinned in [`web/pinned_pk.txt`](web/pinned_pk.txt)):** `9a31851c8cb88e9244449eb4a54d497b5e7e72ecc41dbd1cf7cfe543599d533e`

![BlindCheck home page](docs/screenshots/page-home.png)

## The problem
Breach checkers such as Have I Been Pwned use **hash-prefix (k-anonymity)** checking: the client sends the first 5 hex characters (20 bits) of the password's SHA-1 hash. Password popularity is so skewed that this prefix gives a dictionary attacker a strong hint. In our RockYou experiment (32,603,048 accounts, 14,344,390 distinct passwords, random attacker/victim split) it raised one-guess success from **0.9% to 47.9%** (58.1% within 10 guesses).

## Our solution
A **Verifiable Oblivious Pseudorandom Function** (RFC 9497, suite `ristretto255-SHA512`):

1. The browser maps the password to a curve point `H(x)` and blinds it with a fresh random `r`: `M = r·H(x)`. Only these **32 bytes** are sent.
2. The server returns `Z = k·M` and a 64-byte **DLEQ proof** that it used the same key `k` as in its public key `pk = k·G`.
3. The browser verifies the proof (rejecting any answer made with another key), unblinds `r⁻¹·Z = k·H(x)` and computes `F(k, x)`.
4. The browser looks `F(k, x)` up in a keyed **Golomb–Rice filter** of all breached passwords that it downloaded once — so the final lookup sends nothing.

In the website, **steps 1, 3 and 4 run in your browser** (`web/src/voprf.js`, `web/src/gcs.js`). The hosted server never receives the password. The SHA-1 baseline is implemented alongside so you can compare what each method reveals.

## What's in the repository
| Path | What it is |
|---|---|
| `core/voprf.py`, `core/gcs.py` | Original RFC 9497 VOPRF (libsodium via ctypes) and Golomb–Rice filter — unchanged |
| `backend/server.py` | Checking server: VOPRF API, baseline API, website, health/metrics, rate limiting |
| `web/` | The website. `src/` = browser crypto (built to `assets/blindcheck.js`), `app.js` / `app.css` / `index.html` = UI |
| `frontend/` | The earlier Python client app and command-line client (optional, still tested) |
| `tools/` | Breach-list builder, RFC test vectors, experiments (RQ1–RQ5), chart scripts |
| `tests/` | pytest suites incl. browser end-to-end tests (`tests/e2e`); `web/test` = browser-crypto tests |
| `data/` | `top1m.txt.gz` (1 M most common RockYou passwords with counts, from SecLists) and `demo-counts.txt` (synthetic) |
| `results/` | Measured results (`results.json`) and figures |
| `docs/` | Final report, presentation, screenshots |
| `notebooks/BlindCheck_Colab.ipynb` | Google Colab walkthrough: tests, protocol, backend, website, APIs, source code |
| `Dockerfile`, `render.yaml`, `.github/workflows/ci.yml` | Deployment and CI |

## Architecture
```
 Browser (web/)                                         Checking server (backend/server.py)
 ───────────────                                        ───────────────────────────────────
 password x  (never sent, never stored)                 secret key k, pk = k·G
 HashToGroup → M = r·H(x)        ── POST /evaluate {M} 32 B ──►  Z = k·M + DLEQ proof π
 verify π with pinned pk         ◄── Z + π, 96 B ───────────
 F(k,x) = Finalize(x, r⁻¹·Z)
 lookup in GCS filter            ◄── GET /pk, GET /filter (once)
 baseline only:                   ── GET /range/EE8D8 (20-bit SHA-1 prefix) ──►  matching suffixes
```

### API
| Endpoint | Request | Response |
|---|---|---|
| `GET /pk` | — | `{"suite","mode","pk"}` |
| `POST /evaluate` | `{"blinded": "<64 hex>"}` | `{"evaluated": "<64 hex>", "proof": "<128 hex>", "server_ms"}` |
| `GET /filter` | — | GCS2 binary filter |
| `GET /range/<5 hex>` | — | `SUFFIX:COUNT` lines (**baseline, reveals the prefix**) |
| `GET /health` | — | status + key/filter self-test |
| `GET /api/config`, `/api/metrics`, `/api/results` | — | public config, counters, research results |
| `GET /log?sid=…`, `/console` | — | what the server received for one browser session |

Inputs are validated (32-byte valid group elements only, 4 KB body limit, 5-hex prefixes), requests are rate-limited per IP (`RATE_PER_MIN`, default 60), and logs never contain passwords, keys or unblinded outputs.

## Results (from the final report, Chapter 7)
| | Hash-prefix (HIBP) | BlindCheck VOPRF |
|---|---|---|
| Accounts cracked with 1 guess (RockYou) | 47.9% | 0.9% |
| … with 10 guesses | 58.1% | 2.0% |
| … after 1,000,000 guesses | 58.1% | 50.6% |
| Bytes per check | 42 B – 74 KB (grows with the list) | 128 B fixed |
| Client CPU per check | 0.18 ms | 0.41 ms |
| Server throughput | — | ≈ 4,660 checks/s per core |
| One-time download | none | 2.7 MB (1 M) · 39 MB (14.3 M) · ≈ 2.7 GB (1 B, estimated) |
| Key switch detected | — | 10,000 / 10,000 (split view: not detected) |

The website's **Results** page shows these as interactive charts.

## Run it locally
1. **Install once**
   - macOS: `brew install libsodium` then `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt`
   - Ubuntu / WSL: `sudo apt install -y python3-venv libsodium23` then the same venv commands
2. **Start:** `python run.py` → builds the breach list on first run (~1 min) and opens **http://127.0.0.1:8000**
3. **Server console:** http://127.0.0.1:8000/console

## Tests
```
python -m pytest tests               # 47 Python tests incl. website end-to-end (needs: pip install playwright && python -m playwright install chromium)
cd web && npm ci && npm test         # 9 browser-crypto tests: RFC 9497 vectors + agreement with the Python code
```
Results: [TEST_REPORT.md](TEST_REPORT.md) — 56 passed, 0 failed. GitHub Actions runs them on every push.

## Deploy (Render)
1. Sign in at **render.com** with GitHub.
2. **New → Blueprint →** pick this repository **→ Apply.** `render.yaml` creates a free Docker web service, generates the secret `SERVER_SEED` for you (nobody types it), and redeploys on every push to `main`.
3. Wait for the build (~5–10 min), open `https://<service>.onrender.com/health` → `"status": "ok"`.
4. **Pin the key:** open `/pk`, copy the 64-hex `pk` into `web/pinned_pk.txt` and commit. From then on every browser compares the server's key with this published copy (and refuses a mismatch). Until then the site uses trust-on-first-use.

Notes: the free plan sleeps after 15 min idle (first load ≈ 1 min) and has no persistent disk — the key is derived from `SERVER_SEED`, so every rebuild and restart gets the same key and filter. Environment variables: see `.env.example`.

**Update the site:** commit to `main` → Render redeploys automatically. **Restart:** Render dashboard → *Manual Deploy → Deploy latest commit*.

## Security and limitations
See [SECURITY.md](SECURITY.md). In short: query privacy (G1) and key consistency (G2, given one authenticated public key) are demonstrated; bounded corpus exposure (G3) is **not** — per-IP rate limiting slows abuse but does not stop enumeration. The DLEQ proof does not detect a split-view attack; there is no key-transparency log; the filter grows with the breach list; ristretto255 is not post-quantum; RockYou is old and single-site; timings are Python, not phones.

## References
RFC 9497 (OPRFs using prime-order groups) · RFC 9380 (hashing to curves) · RFC 9496 (ristretto255) · Li et al., *Protocols for Checking Compromised Credentials*, CCS 2019 · Thomas et al., *Password breach alerting*, USENIX Security 2019 · Chaum & Pedersen, CRYPTO 1992 · Have I Been Pwned · SecLists. Full list in `docs/Final_Report_Phase1_2_3.pdf`.

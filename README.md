# BlindCheck — Private Compromised-Password Checking with VOPRF

BlindCheck is an academic prototype comparing a Verifiable Oblivious Pseudorandom Function (VOPRF) password-checking flow with a SHA-1 hash-prefix baseline. It uses the original project implementation of RFC 9497 VOPRF with the `ristretto255-SHA512` suite, DLEQ proofs, and a local Golomb–Rice coded set (GCS).

## What is included

- `voprf.py` — RFC 9497 VOPRF primitives, blinding, evaluation, DLEQ proof generation/verification, and finalization.
- `server.py` — HTTP checking server: `GET /pk`, `POST /evaluate`, `GET /filter`, and `GET /range/<5-hex-prefix>`.
- `client.py` — CLI client implementing VOPRF verification and the SHA-1 prefix baseline.
- `gcs.py` — Golomb–Rice coded set encoding, decoding, and membership checks.
- `build_corpus.py` — creates the server key, public-key commitment, GCS filter, and baseline lookup table from a `count password` text file.
- `app.py` — browser UI wrapping the original client and server implementations. It starts a local backend and a Gradio interface.
- `test_voprf.py` — RFC 9497 Appendix A.1.2 test-vector checks, including tampered-proof rejection.
- `experiments.py`, `charts.py`, and `results/results.json` — research experiment tooling and supplied aggregate results.

## Quick start (Mac/Linux)

1. Install libsodium. On macOS: `brew install libsodium`. On Ubuntu: `sudo apt-get install libsodium23`.
2. Create an environment and install Python dependencies:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   ```

3. Run the RFC test vectors:

   ```bash
   python test_voprf.py
   ```

   Expected output: `RFC 9497 A.1.2 test vectors: all passed`.

4. Run the full-stack demo with the included **synthetic** corpus:

   ```bash
   python app.py
   ```

   Open the local Gradio URL printed by the application (normally `http://127.0.0.1:7860`). To create a temporary public Gradio share link, run `python app.py --share`.

The included `data/demo-counts.txt` intentionally contains only synthetic demonstration entries, not a leaked-password dump. For experiments, supply a legally obtained and authorized count-password dataset through `--counts PATH`; do not commit it to this repository.

## Command-line workflow

Build a corpus manually:

```bash
python build_corpus.py data/demo-counts.txt --top 0 --workers 2 --out corpus
```

Start the backend in one terminal:

```bash
python server.py --corpus corpus --port 8000
```

Run a VOPRF check in another terminal:

```bash
python client.py password --server http://127.0.0.1:8000
```

Run the SHA-1 hash-prefix baseline:

```bash
python client.py password --baseline --server http://127.0.0.1:8000
```

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/pk` | Returns the suite and public-key commitment. |
| `POST` | `/evaluate` | Accepts `{"blinded": "<hex>"}` and returns the evaluated element and DLEQ proof. |
| `GET` | `/filter` | Downloads the GCS filter; the client caches it locally. |
| `GET` | `/range/<5 hex>` | Returns matching SHA-1 suffix records for the baseline. |

## Security and research limitations

- Use synthetic test strings only. Never enter personal, reused, or production passwords into this academic demo.
- A “not found” result means only that the password was not found in the configured demo corpus; it does not prove that it has never appeared in a breach.
- A GCS is probabilistic and may produce false positives.
- `corpus/server_key.bin` is the server's VOPRF secret key. The generated `corpus/` directory is ignored by Git and must never be committed.
- The included demo corpus is synthetic and is not suitable for broad breach-coverage claims. Research measurements in `results/results.json` are supplied project artifacts; rerun the experiment pipeline on your authorized dataset before making fresh empirical claims.
- This is not production-ready password infrastructure. Rate limiting, abuse prevention, key transparency, deployment hardening, monitoring, and independent security review remain out of scope.

## Re-running experiments

`experiments.py` expects a count-password dataset supplied by the researcher. See its module docstring for usage. Results are written under `results/`; charts can be regenerated with `python charts.py`.

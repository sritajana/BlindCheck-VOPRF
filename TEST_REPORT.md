# Test report

Run on 2026-12-01: **56 passed, 0 failed** (56 tests). Every row was actually executed.

Commands: `python -m pytest tests` (Python + browser end-to-end) and `cd web && npm test` (browser crypto).

| Area | Test | Result |
|---|---|---|
| Website (headless Chromium) | known member found and password never sent | PASS |
| Website (headless Chromium) | non member not found | PASS |
| Website (headless Chromium) | cheating server rejected in browser[wrongkey] | PASS |
| Website (headless Chromium) | cheating server rejected in browser[replay] | PASS |
| Website (headless Chromium) | cheating server rejected in browser[random] | PASS |
| Website (headless Chromium) | split view flagged as limitation | PASS |
| Website (headless Chromium) | form validation | PASS |
| Website (headless Chromium) | all pages render without errors | PASS |
| Website (headless Chromium) | mobile layout | PASS |
| API (Python client) | health and public key | PASS |
| API (Python client) | breached password found | PASS |
| API (Python client) | clean password not found | PASS |
| API (Python client) | only 32 bytes sent | PASS |
| API (Python client) | cheating server rejected[wrongkey] | PASS |
| API (Python client) | cheating server rejected[replay] | PASS |
| API (Python client) | cheating server rejected[random] | PASS |
| API (Python client) | split view not detected documented limitation | PASS |
| API (Python client) | backend rejects bad input | PASS |
| API (Python client) | frontend rejects bad input | PASS |
| API (Python client) | server never sees plaintext | PASS |
| API (Python client) | console reachable through frontend | PASS |
| Backend API | health selfpasses | PASS |
| Backend API | seed gives same key on rebuild | PASS |
| Backend API | pk and config have no secrets | PASS |
| Backend API | filter download | PASS |
| Backend API | range baseline and validation | PASS |
| Backend API | evaluate validation | PASS |
| Backend API | evaluate response shape | PASS |
| Backend API | log is per session | PASS |
| Backend API | website and security headers | PASS |
| Backend API | no path traversal | PASS |
| Backend API | cors preflight | PASS |
| Backend API | rate limit | PASS |
| Python crypto | rfc key derivation | PASS |
| Python crypto | rfc vectors[0] | PASS |
| Python crypto | rfc vectors[1] | PASS |
| Python crypto | full round trip matches direct evaluation | PASS |
| Python crypto | blinded value changes every time | PASS |
| Python crypto | valid proof accepted | PASS |
| Python crypto | tampered proof rejected | PASS |
| Python crypto | tampered response rejected | PASS |
| Python crypto | wrong server key rejected | PASS |
| Python crypto | replayed proof rejected | PASS |
| Python crypto | invalid point rejected | PASS |
| Python filter | filter positives and negatives | PASS |
| Python filter | filter is keyed | PASS |
| Rate limit | rate limit blocks after limit | PASS |
| Browser crypto (Node) | RFC 9497 A.1.2 vector 1: blind, verify, finalize | PASS |
| Browser crypto (Node) | RFC 9497 A.1.2 vector 2: blind, verify, finalize | PASS |
| Browser crypto (Node) | tampered proof is rejected | PASS |
| Browser crypto (Node) | tampered evaluated element is rejected | PASS |
| Browser crypto (Node) | wrong public key is rejected | PASS |
| Browser crypto (Node) | identity / invalid group elements are rejected | PASS |
| Browser crypto (Node) | blinded value is fresh every time | PASS |
| Browser crypto (Node) | matches the Python implementation on 8 random sessions | PASS |
| Browser crypto (Node) | GCS filter decoded in JS gives the same answers as Python | PASS |

Notes
- *split view …* tests pass because they confirm a **known limitation**: a client handed a fake public key from the start cannot detect it with the DLEQ proof alone.
- *known member found and password never sent* records every network request the browser makes and checks that none contains the password.
- The Docker image build is checked by the `docker` job in `.github/workflows/ci.yml` (Docker Hub was not reachable from the environment these tests ran in).

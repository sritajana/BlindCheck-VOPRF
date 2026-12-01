# Security notes

- Never commit `corpus/server_key.bin`, generated `corpus/` contents, private data dumps, real user passwords, API keys, or credentials.
- The included data file is synthetic and intended only for functional demos.
- Do not expose the HTTP backend directly to the public internet without authentication, transport security, rate limiting, and a security review.
- A VOPRF proof verifies consistency with the client's pinned public key; it does not establish that the server's corpus is complete, current, or honestly curated.
- A negative GCS lookup is subject to corpus coverage; a positive filter match may be a false positive.

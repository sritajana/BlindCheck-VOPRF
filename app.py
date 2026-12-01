"""BlindCheck browser demo wrapping the original VOPRF client and server.

Run from this directory: python app.py [--share] [--port 7860]
Uses a small synthetic corpus by default; never uses real passwords.
"""
from __future__ import annotations
import argparse
import contextlib
import io
import json
import os
import pickle
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from http.server import ThreadingHTTPServer

import gradio as gr
import requests

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))

import gcs  # noqa: E402
import voprf as V  # noqa: E402
import server  # noqa: E402
import client  # noqa: E402


def free_port(preferred: int = 8000) -> int:
    """Return preferred port if available, otherwise let OS allocate one."""
    try:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", preferred))
        return preferred
    except OSError:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]


def prepare_corpus(corpus_dir: Path, counts_file: Path, top: int, workers: int) -> None:
    required = ["server_key.bin", "pk.hex", "filter.gcs", "hibp.bin"]
    if all((corpus_dir / name).is_file() for name in required):
        print(f"[app] Reusing existing corpus at {corpus_dir}")
        return
    if not counts_file.is_file():
        raise FileNotFoundError(
            f"Counts file not found: {counts_file}. Supply a count-password file "
            "or use the included data/demo-counts.txt."
        )
    corpus_dir.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, str(ROOT / "build_corpus.py"), str(counts_file),
           "--top", str(top), "--workers", str(workers), "--out", str(corpus_dir)]
    print("[app] Building local corpus:", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)


def initialize_backend(corpus_dir: Path, preferred_port: int):
    # Load the state required by the original checking server.
    server.State.sk = (corpus_dir / "server_key.bin").read_bytes()
    server.State.pk = bytes.fromhex((corpus_dir / "pk.hex").read_text().strip())
    server.State.filter_blob = (corpus_dir / "filter.gcs").read_bytes()
    with (corpus_dir / "hibp.bin").open("rb") as fh:
        server.State.table = pickle.load(fh)
    server.State.evil = 0.0
    server.State.evil_sk, server.State.evil_pk = V.generate_key_pair()
    server.State.n_eval = 0

    # Health route is additive; all original API routes remain unchanged.
    original_do_get = server.Handler.do_GET
    def do_get_with_health(self):
        if self.path == "/health":
            payload = json.dumps({
                "status": "online",
                "suite": "ristretto255-SHA512",
                "mode": "VOPRF",
                "evaluations": server.State.n_eval,
            }).encode("utf-8")
            return self._send(200, payload)
        return original_do_get(self)
    server.Handler.do_GET = do_get_with_health

    port = free_port(preferred_port)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), server.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base_url = f"http://127.0.0.1:{port}"
    for _ in range(30):
        try:
            response = requests.get(base_url + "/pk", timeout=2)
            response.raise_for_status()
            break
        except requests.RequestException:
            time.sleep(0.25)
    else:
        httpd.shutdown()
        raise RuntimeError("Backend did not become ready.")
    return httpd, base_url


def run_check(password: str, method: str, server_url: str):
    if not password:
        return "Enter a synthetic test password.", "No request was made."
    if len(password) > 1024:
        return "Input rejected.", "Demo limit: 1024 UTF-8 characters."
    output = io.StringIO()
    try:
        raw = password.encode("utf-8")
        with contextlib.redirect_stdout(output):
            if method == "voprf":
                hit = client.voprf_check(server_url, raw)
                if hit is None:
                    return "REJECTED — proof verification failed", output.getvalue()
                label = "COMPROMISED — found in the local demo corpus" if hit else "NOT FOUND in the local demo corpus"
            else:
                hit = client.baseline_check(server_url, raw)
                label = "COMPROMISED — found in the local demo corpus" if hit else "NOT FOUND in the local demo corpus"
        return label, output.getvalue() or "Check completed."
    except Exception as exc:
        return f"CHECK FAILED: {type(exc).__name__}", output.getvalue() + str(exc)


def build_ui(server_url: str, demo_entries: int):
    def voprf_fn(password):
        return run_check(password, "voprf", server_url)
    def baseline_fn(password):
        return run_check(password, "baseline", server_url)
    def status_fn():
        try:
            data = requests.get(server_url + "/health", timeout=5).json()
            return (f"🟢 Backend online · {data['suite']} · {data['mode']} · "
                    f"{demo_entries:,} synthetic demo entries")
        except Exception as exc:
            return f"🔴 Backend unavailable: {exc}"

    with gr.Blocks(title="BlindCheck — VOPRF Password Checker", theme=gr.themes.Soft()) as demo:
        gr.Markdown(
            "# 🔐 BlindCheck\n"
            "### Privacy-preserving compromised-password check using RFC 9497 VOPRF\n\n"
            "**Research demo only. Use the included synthetic test strings; do not enter real or reused passwords.**"
        )
        status = gr.Markdown(status_fn())
        with gr.Tabs():
            with gr.Tab("VOPRF protection"):
                gr.Markdown(
                    "The client blinds the password-derived input; the server evaluates only the blinded element; "
                    "the client verifies the DLEQ proof, finalizes, and checks its local GCS filter."
                )
                vpw = gr.Textbox(label="Synthetic test password", type="password", placeholder="Try: password or not-in-list-demo")
                vbtn = gr.Button("Check using VOPRF", variant="primary")
                vresult = gr.Textbox(label="Result")
                vdetail = gr.Textbox(label="Client protocol trace", lines=12)
                vbtn.click(voprf_fn, inputs=vpw, outputs=[vresult, vdetail])
            with gr.Tab("Hash-prefix baseline"):
                gr.Markdown(
                    "The baseline sends the first five hexadecimal characters of the SHA-1 digest to the server. "
                    "This is intentionally a leakage comparison, not the privacy-preserving method."
                )
                hpw = gr.Textbox(label="Synthetic test password", type="password", placeholder="Try: password or not-in-list-demo")
                hbtn = gr.Button("Check using hash-prefix baseline", variant="primary")
                hresult = gr.Textbox(label="Result")
                hdetail = gr.Textbox(label="Baseline trace", lines=10)
                hbtn.click(baseline_fn, inputs=hpw, outputs=[hresult, hdetail])
            with gr.Tab("System information"):
                gr.Markdown(
                    f"""### Active configuration
- Backend: `{server_url}`
- Suite: `ristretto255-SHA512`
- Protocol: RFC 9497 VOPRF
- Proof: DLEQ
- Local data structure: Golomb–Rice coded set
- Dataset: **{demo_entries:,} synthetic demo entries**

### Limitations
- A negative result means absent from this small synthetic demo corpus only.
- The GCS is probabilistic and can produce false positives.
- This is not production password infrastructure; no rate limiting, key transparency, persistence hardening, or service-level security review is provided.
- The baseline intentionally reveals a SHA-1 prefix to illustrate the comparison.
"""
                )
                refresh = gr.Button("Refresh backend status")
                refresh.click(status_fn, outputs=status)
        gr.Markdown("---\nBlindCheck academic prototype · Do not use real passwords or secrets.")
    return demo


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--counts", default=str(ROOT / "data" / "demo-counts.txt"))
    parser.add_argument("--corpus", default=str(ROOT / "corpus"))
    parser.add_argument("--top", type=int, default=0, help="0 means use all entries in counts file")
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--backend-port", type=int, default=8000)
    parser.add_argument("--port", type=int, default=7860)
    parser.add_argument("--share", action="store_true", help="Create a temporary public Gradio link")
    args = parser.parse_args()

    corpus_dir = Path(args.corpus).resolve()
    prepare_corpus(corpus_dir, Path(args.counts).resolve(), args.top, args.workers)
    httpd, server_url = initialize_backend(corpus_dir, args.backend_port)
    demo_entries = len(gcs.Filter((corpus_dir / "filter.gcs").read_bytes()))
    print(f"[app] backend: {server_url}")
    print(f"[app] corpus entries: {demo_entries:,}")
    print("[app] RFC 9497 test vectors should be run separately with: python test_voprf.py")
    ui = build_ui(server_url, demo_entries)
    try:
        ui.launch(server_name="0.0.0.0", server_port=args.port, share=args.share, show_error=True)
    finally:
        httpd.shutdown()

if __name__ == "__main__":
    main()

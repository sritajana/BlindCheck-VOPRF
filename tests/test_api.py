"""End-to-end tests: real backend + frontend processes talking over HTTP."""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def call(url, body=None, raw=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    corpus = str(tmp_path_factory.mktemp("corpus"))
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_corpus.py"),
                    os.path.join(ROOT, "data", "top1m.txt.gz"), "--top", "20000", "--out", corpus,
                    "--workers", "2"], check=True, capture_output=True)
    bp, fp = free_port(), free_port()
    env = dict(os.environ, DICT_TOP="20000", RATE_PER_MIN="1000")
    be = subprocess.Popen([sys.executable, os.path.join(ROOT, "backend", "server.py"), "--corpus", corpus,
                           "--port", str(bp)], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    fe = subprocess.Popen([sys.executable, os.path.join(ROOT, "frontend", "client_app.py"),
                           "--backend", f"http://127.0.0.1:{bp}", "--port", str(fp)], env=env,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            if call(f"http://127.0.0.1:{fp}/healthz")[0] == 200:
                break
        except OSError:
            time.sleep(0.5)
    yield {"back": f"http://127.0.0.1:{bp}", "front": f"http://127.0.0.1:{fp}", "be": be}
    fe.terminate(); be.terminate()


def check(app, pw, mode="honest"):
    code, body = call(app["front"] + "/check", {"pw": pw, "mode": mode})
    assert code == 200, body
    return json.loads(body)


def test_health_and_public_key(app):
    code, body = call(app["back"] + "/pk")
    assert code == 200 and len(json.loads(body)["pk"]) == 64


def test_breached_password_found(app):
    r = check(app, "iloveyou")["voprf"]
    assert r["verified"] is True and r["found"] is True


def test_clean_password_not_found(app):
    r = check(app, "Xk9#mq2!vLp-unique-test")["voprf"]
    assert r["verified"] is True and r["found"] is False


def test_only_32_bytes_sent(app):
    assert len(bytes.fromhex(check(app, "iloveyou")["voprf"]["sent"])) == 32


@pytest.mark.parametrize("mode", ["wrongkey", "replay", "random"])
def test_cheating_server_rejected(app, mode):
    r = check(app, "iloveyou", mode)["voprf"]
    assert r["verified"] is False and r["found"] is None


def test_split_view_not_detected_documented_limitation(app):
    """Known limitation: a fake public key given to the client from the start passes verification."""
    assert check(app, "iloveyou", "splitview")["voprf"]["verified"] is True


def test_backend_rejects_bad_input(app):
    assert call(app["back"] + "/evaluate", {"blinded": "zz"})[0] == 400
    assert call(app["back"] + "/evaluate", {"blinded": "00" * 32})[0] == 400
    assert call(app["back"] + "/evaluate", {"blinded": "ab" * 16})[0] == 400
    assert call(app["back"] + "/evaluate", raw=b"x" * 5000)[0] == 413


def test_frontend_rejects_bad_input(app):
    assert call(app["front"] + "/check", {"pw": ""})[0] == 400
    assert call(app["front"] + "/check", {"pw": "a" * 300})[0] == 400
    assert call(app["front"] + "/check", raw=b"x" * 5000)[0] == 413


def test_server_never_sees_plaintext(app):
    check(app, "iloveyou")
    code, body = call(app["back"] + "/log")
    log = body.decode()
    voprf_entries = [e for e in json.loads(log) if e["kind"] == "voprf"]
    assert voprf_entries and all("iloveyou" not in json.dumps(e) for e in voprf_entries)


def test_console_reachable_through_frontend(app):
    code, body = call(app["front"] + "/server")
    assert code == 200 and b"Checking Server" in body

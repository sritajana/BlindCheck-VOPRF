"""Backend API: every endpoint, input validation, rate limiting, session isolation, static-file safety."""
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


def req(url, body=None, raw=None, headers=None, method=None):
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    r = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            return resp.status, resp.read(), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


@pytest.fixture(scope="module")
def srv(tmp_path_factory):
    corpus = str(tmp_path_factory.mktemp("corpus"))
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_corpus.py"), os.path.join(ROOT, "data", "top1m.txt.gz"),
                    "--top", "5000", "--out", corpus, "--workers", "2", "--seed", "backend-test"], check=True, capture_output=True)
    port = free_port()
    env = dict(os.environ, HOSTED="1", DICT_TOP="5000", RATE_PER_MIN="40")
    p = subprocess.Popen([sys.executable, os.path.join(ROOT, "backend", "server.py"), "--corpus", corpus, "--port", str(port)],
                         env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(80):
        try:
            urllib.request.urlopen(url + "/health", timeout=1); break
        except OSError:
            time.sleep(0.25)
    yield url, corpus
    p.terminate()


def test_health_selftest_passes(srv):
    code, body, _ = req(srv[0] + "/health")
    assert code == 200 and json.loads(body)["selftest"] == "passed"


def test_seed_gives_same_key_on_rebuild(srv, tmp_path):
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_corpus.py"), os.path.join(ROOT, "data", "top1m.txt.gz"),
                    "--top", "100", "--out", str(tmp_path), "--workers", "1", "--seed", "backend-test"], check=True, capture_output=True)
    assert open(tmp_path / "pk.hex").read() == open(os.path.join(srv[1], "pk.hex")).read()


def test_pk_and_config_have_no_secrets(srv):
    code, body, _ = req(srv[0] + "/api/config")
    cfg = json.loads(body)
    assert code == 200 and len(cfg["pk"]) == 64
    sk = open(os.path.join(srv[1], "server_key.bin"), "rb").read().hex()
    for path in ("/api/config", "/pk", "/health", "/api/metrics"):
        assert sk not in req(srv[0] + path)[1].decode()


def test_filter_download(srv):
    code, body, _ = req(srv[0] + "/filter")
    assert code == 200 and body[:4] == b"GCS2"


def test_range_baseline_and_validation(srv):
    code, body, _ = req(srv[0] + "/range/EE8D8")
    assert code == 200 and b":" in body
    assert req(srv[0] + "/range/XYZ12")[0] == 400
    assert req(srv[0] + "/range/EE8D8AA")[0] == 400


def test_evaluate_validation(srv):
    u = srv[0] + "/evaluate"
    assert req(u, {"blinded": "zz"})[0] == 400
    assert req(u, {"nothing": 1})[0] == 400
    assert req(u, {"blinded": "00" * 32})[0] == 400        # identity element
    assert req(u, {"blinded": "ab" * 16})[0] == 400        # wrong length
    assert req(u, raw=b"x" * 5000)[0] == 413


def test_evaluate_response_shape(srv):
    import voprf as V
    _, M = V.blind(b"iloveyou")
    code, body, _ = req(srv[0] + "/evaluate", {"blinded": M.hex()})
    out = json.loads(body)
    assert code == 200 and len(bytes.fromhex(out["evaluated"])) == 32 and len(bytes.fromhex(out["proof"])) == 64


def test_log_is_per_session(srv):
    req(srv[0] + "/range/EE8D8", headers={"X-Demo-Session": "alice1"})
    mine = json.loads(req(srv[0] + "/log?sid=alice1")[1])
    other = json.loads(req(srv[0] + "/log?sid=bob2")[1])
    assert any(e["received"] == "EE8D8" for e in mine) and not other


def test_website_and_security_headers(srv):
    code, body, h = req(srv[0] + "/")
    assert code == 200 and b"BlindCheck" in body
    assert "script-src 'self'" in h["Content-Security-Policy"] and h["X-Content-Type-Options"] == "nosniff"
    assert req(srv[0] + "/assets/blindcheck.js")[0] == 200


def test_no_path_traversal(srv):
    for p in ("/..%2f..%2fcore/voprf.py", "/%2e%2e/corpus/server_key.bin", "/fig/..%2f..%2fcorpus%2fserver_key.bin"):
        assert req(srv[0] + p)[0] == 404


def test_cors_preflight(srv):
    code, _, h = req(srv[0] + "/evaluate", method="OPTIONS")
    assert code == 204 and "POST" in h["Access-Control-Allow-Methods"]


def test_rate_limit(srv):
    codes = [req(srv[0] + "/range/00000", headers={"X-Forwarded-For": "203.0.113.9"})[0] for _ in range(45)]
    assert 429 in codes and codes[0] == 200

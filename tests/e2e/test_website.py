"""Browser end-to-end tests: the real website in headless Chromium against a real backend.
Run:  python -m pytest tests/e2e   (needs: pip install playwright && python -m playwright install chromium)
"""
import os
import re
import subprocess
import sys
import time
import socket
import urllib.request

import pytest

pw = pytest.importorskip("playwright.sync_api")
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SHOTS = os.environ.get("SHOTS")   # set to a folder to save screenshots


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    corpus = str(tmp_path_factory.mktemp("corpus"))
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_corpus.py"), os.path.join(ROOT, "data", "top1m.txt.gz"),
                    "--top", "20000", "--out", corpus, "--workers", "2", "--seed", "e2e-test-seed"], check=True, capture_output=True)
    port = free_port()
    env = dict(os.environ, HOSTED="1", DICT_TOP="20000", RATE_PER_MIN="1000", PINNED_PK_URL="/pinned_pk.txt")
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "backend", "server.py"), "--corpus", corpus, "--port", str(port)],
                            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(80):
        try:
            urllib.request.urlopen(url + "/health", timeout=1); break
        except OSError:
            time.sleep(0.25)
    with pw.sync_playwright() as p:
        browser = p.chromium.launch()
        yield url, browser
        browser.close()
    proc.terminate()


def open_page(site, width=1280, height=900):
    url, browser = site
    page = browser.new_page(viewport={"width": width, "height": height})
    page.errors, page.sent = [], []
    page.on("pageerror", lambda e: page.errors.append(str(e)))
    page.on("console", lambda m: m.type == "error" and "raw.githubusercontent" not in m.text and page.errors.append(m.text))
    page.on("request", lambda r: page.sent.append((r.method, r.url, r.post_data or "")))
    page.goto(url + "/#/demo")
    page.wait_for_selector("#statusPill.ok", timeout=15000)
    return page


def check(page, password, mode="honest"):
    page.fill("#pw", password)
    page.check(f"input[name=mode][value={mode}]")
    page.click("#checkBtn")
    page.wait_for_selector("#resultArea:not([hidden]) .verdict h2", timeout=20000)
    page.wait_for_selector("#serverView .val", state="attached", timeout=10000)
    return page.inner_text("#verdict")


def test_known_member_found_and_password_never_sent(site):
    page = open_page(site)
    text = check(page, "iloveyou")
    assert "Found in the breach list" in text
    assert "valid" in page.inner_text("#voprfStats")
    for method, url, body in page.sent:   # nothing that left the browser contains the password
        assert "iloveyou" not in url and "iloveyou" not in body, (method, url)
    evaluate = [b for m, u, b in page.sent if u.endswith("/evaluate")]
    assert evaluate and re.fullmatch(r'\{"blinded":"[0-9a-f]{64}","mode":"honest"\}', evaluate[-1])
    assert "/range/EE8D8" in " ".join(u for _, u, _ in page.sent)        # baseline sends the prefix, by design
    page.click("#tab-side")
    assert "iloveyou" in page.inner_text("#serverView")                   # ...and the server can guess it
    if SHOTS:
        page.screenshot(path=os.path.join(SHOTS, "demo-found.png"), full_page=True)
    assert not page.errors, page.errors


def test_non_member_not_found(site):
    page = open_page(site)
    assert "Not found in the configured breach list" in check(page, "Zq8#unlikely-test-value-91")
    assert not page.errors


@pytest.mark.parametrize("mode", ["wrongkey", "replay", "random"])
def test_cheating_server_rejected_in_browser(site, mode):
    page = open_page(site)
    assert "Server answer rejected" in check(page, "iloveyou", mode)
    assert "INVALID" in page.inner_text("#voprfStats")
    if SHOTS and mode == "wrongkey":
        page.screenshot(path=os.path.join(SHOTS, "demo-rejected.png"), full_page=False)


def test_split_view_flagged_as_limitation(site):
    page = open_page(site)
    assert "fake key" in check(page, "iloveyou", "splitview")


def test_form_validation(site):
    page = open_page(site)
    page.click("#checkBtn")
    assert "Type a test password" in page.inner_text("#formErr")


def test_all_pages_render_without_errors(site):
    page = open_page(site)
    for route, marker in [("", "Check compromised passwords"), ("results", "RQ1"), ("how", "locked box"),
                          ("architecture", "System architecture"), ("docs", "Key consistency")]:
        page.goto(page.url.split("#")[0] + "#/" + route)
        page.wait_for_timeout(700)
        assert marker in page.inner_text("main")
        if SHOTS:
            page.screenshot(path=os.path.join(SHOTS, f"page-{route or 'home'}.png"), full_page=True)
    assert page.evaluate("document.querySelectorAll('canvas').length") == 3
    assert not page.errors, page.errors


def test_mobile_layout(site):
    page = open_page(site, 390, 844)
    page.goto(page.url.split("#")[0] + "#/")
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
    page.click("#menuBtn")
    assert page.is_visible("nav a[data-route=results]")
    if SHOTS:
        page.click("#menuBtn")
        page.screenshot(path=os.path.join(SHOTS, "mobile-home.png"), full_page=False)

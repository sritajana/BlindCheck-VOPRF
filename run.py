"""
Start BlindCheck locally:

  python run.py            builds the breach list on first run (~1 min), starts the backend,
                           opens the website at http://127.0.0.1:8000

The website does the VOPRF client work in your browser. Optional: the older Python
client app (frontend/client_app.py, port 8080) still works:  python run.py --python-client
"""
import argparse
import os
import subprocess
import sys
import time
import webbrowser

ROOT = os.path.dirname(os.path.abspath(__file__))
ap = argparse.ArgumentParser()
ap.add_argument("--python-client", action="store_true", help="also start the Python client app on port 8080")
ap.add_argument("--no-browser", action="store_true")
args = ap.parse_args()
TOP = os.environ.get("CORPUS_TOP", "0")    # 0 = all 1M passwords

if not os.path.exists(os.path.join(ROOT, "corpus", "filter.gcs")):
    print("First run: building the breach list (about 1 minute) ...")
    subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_corpus.py"),
                    os.path.join(ROOT, "data", "top1m.txt.gz"), "--top", TOP,
                    "--out", os.path.join(ROOT, "corpus")], check=True)

procs = [subprocess.Popen([sys.executable, os.path.join(ROOT, "backend", "server.py")])]
if args.python_client:
    time.sleep(1)
    procs.append(subprocess.Popen([sys.executable, os.path.join(ROOT, "frontend", "client_app.py")]))
time.sleep(5)
print("\n  Website:         http://127.0.0.1:8000")
print("  Server console:  http://127.0.0.1:8000/console")
if args.python_client:
    print("  Python client:   http://127.0.0.1:8080")
print("  Ctrl+C to stop.\n")
if not args.no_browser:
    try:
        webbrowser.open("http://127.0.0.1:8000")
    except Exception:
        pass
try:
    while all(p.poll() is None for p in procs):
        time.sleep(0.5)
except KeyboardInterrupt:
    pass
finally:
    for p in procs:
        p.terminate()
    print("stopped.")

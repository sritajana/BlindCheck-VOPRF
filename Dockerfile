# BlindCheck — one container: Python backend serving the website + VOPRF API.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends libsodium23 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

# Breach list built at image-build time (fast build machine, not on every restart).
# With SERVER_SEED set, the key is derived deterministically (RFC 9497 DeriveKeyPair), so every
# rebuild gives the SAME key and filter. Without it, a random key is baked into this image.
ARG SERVER_SEED=""
ARG CORPUS_TOP=200000
RUN SERVER_SEED="$SERVER_SEED" python tools/build_corpus.py data/top1m.txt.gz --top "$CORPUS_TOP" --out corpus --workers 2

ENV HOST=0.0.0.0 PORT=8000 HOSTED=1 DICT_TOP=200000 RATE_PER_MIN=60 PYTHONUNBUFFERED=1
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s CMD python -c "import urllib.request,os;urllib.request.urlopen('http://127.0.0.1:%s/health'%os.environ.get('PORT','8000'),timeout=4)"
CMD ["python", "backend/server.py"]

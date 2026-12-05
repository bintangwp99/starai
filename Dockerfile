FROM python:3.12-slim

ARG WITH_SEMGREP=1
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# git: clone repo untuk SAST, nmap: modul VA
RUN apt-get update \
 && apt-get install -y --no-install-recommends git nmap ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt \
 && if [ "$WITH_SEMGREP" = "1" ]; then pip install semgrep || echo "semgrep dilewati"; fi

COPY starai ./starai

RUN useradd --create-home --uid 10001 starai && mkdir -p /app/data && chown starai:starai /app/data
USER starai

EXPOSE 8800
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8800/healthz', timeout=4)"

# Port hanya dipublikasikan ke 127.0.0.1 di host (lihat docker-compose.yml), jadi header proxy dari nginx host aman dipercaya
CMD ["uvicorn", "starai.main:app", "--host", "0.0.0.0", "--port", "8800", "--proxy-headers", "--forwarded-allow-ips", "*"]

# ---------- Tahap 1: unduh scanner eksternal (versi dipin + diverifikasi SHA-256) ----------
FROM debian:bookworm-slim AS tools
ARG TARGETARCH
ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.76.2
ARG NUCLEI_VERSION=3.11.1
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip && rm -rf /var/lib/apt/lists/*
WORKDIR /tmp/t
RUN set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
      amd64) gl=x64;   gl_sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; \
             tv=64bit; tv_sha=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf; \
             nu=amd64; nu_sha=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6 ;; \
      arm64) gl=arm64; gl_sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080; \
             tv=ARM64; tv_sha=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3; \
             nu=arm64; nu_sha=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07 ;; \
      *) echo "Arsitektur $arch tidak didukung"; exit 1 ;; \
    esac; \
    curl -fsSLo gitleaks.tgz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gl}.tar.gz"; \
    echo "${gl_sha}  gitleaks.tgz" | sha256sum -c -; \
    tar -xzf gitleaks.tgz gitleaks; \
    curl -fsSLo trivy.tgz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${tv}.tar.gz"; \
    echo "${tv_sha}  trivy.tgz" | sha256sum -c -; \
    tar -xzf trivy.tgz trivy; \
    curl -fsSLo nuclei.zip "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${nu}.zip"; \
    echo "${nu_sha}  nuclei.zip" | sha256sum -c -; \
    unzip -q nuclei.zip nuclei; \
    install -m 755 gitleaks trivy nuclei /usr/local/bin/

# ---------- Tahap 2: aplikasi ----------
FROM python:3.12-slim

ARG WITH_SEMGREP=1
ARG WITH_NUCLEI_TEMPLATES=1
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# git: clone repo untuk SAST, nmap: modul VA
RUN apt-get update \
 && apt-get install -y --no-install-recommends git nmap ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY --from=tools /usr/local/bin/gitleaks /usr/local/bin/trivy /usr/local/bin/nuclei /usr/local/bin/

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt \
 && if [ "$WITH_SEMGREP" = "1" ]; then pip install semgrep || echo "semgrep dilewati"; fi

RUN useradd --create-home --uid 10001 starai \
 && mkdir -p /app/data /home/starai/.cache \
 && chown -R starai:starai /app/data /home/starai
USER starai

# Template nuclei dibundel di image agar scan pertama tidak menunggu unduhan
RUN if [ "$WITH_NUCLEI_TEMPLATES" = "1" ]; then nuclei -update-templates -silent || echo "template nuclei diunduh saat scan pertama"; fi

COPY --chown=starai:starai starai ./starai

EXPOSE 8800
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8800/healthz', timeout=4)"

# Port hanya dipublikasikan ke 127.0.0.1 di host (lihat docker-compose.yml), jadi header proxy dari nginx host aman dipercaya
CMD ["uvicorn", "starai.main:app", "--host", "0.0.0.0", "--port", "8800", "--proxy-headers", "--forwarded-allow-ips", "*"]

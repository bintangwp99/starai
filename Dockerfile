# ---------- Tahap 1: unduh scanner eksternal (versi dipin + diverifikasi SHA-256) ----------
FROM debian:bookworm-slim AS tools
ARG TARGETARCH
ARG GITLEAKS_VERSION=8.30.1
ARG TRIVY_VERSION=0.76.2
ARG NUCLEI_VERSION=3.11.1
ARG OSV_VERSION=2.7.1
ARG DALFOX_VERSION=3.3.0
ARG FFUF_VERSION=2.3.0
ARG KATANA_VERSION=1.9.0
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates unzip && rm -rf /var/lib/apt/lists/*
WORKDIR /tmp/t
RUN set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "$arch" in \
      amd64) gl=x64;   gl_sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; \
             tv=64bit; tv_sha=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf; \
             nu=amd64; nu_sha=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6; \
             osv=amd64; osv_sha=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8; \
             dx=x86_64; dx_sha=26e979d0f681d280fcf5121b7e59396c5c495c161ffddf411e4baec9fae8bcb4; \
             ff=amd64; ff_sha=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb; \
             kt=amd64; kt_sha=143281b738bfc745469447930529c085ac84122cf5c94ed25ed54542f1a8f59f ;; \
      arm64) gl=arm64; gl_sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080; \
             tv=ARM64; tv_sha=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3; \
             nu=arm64; nu_sha=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07; \
             osv=arm64; osv_sha=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81; \
             dx=aarch64; dx_sha=f63b98296b56f0575df5a4539ce1806f07218100d18d87d8db512648b6c5c6cb; \
             ff=arm64; ff_sha=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8; \
             kt=arm64; kt_sha=363fcda8823f246bab8a3ede695dd4432c22dfd2a5a958ce653e28e32e2e13db ;; \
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
    curl -fsSLo osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_${osv}"; \
    echo "${osv_sha}  osv-scanner" | sha256sum -c -; \
    curl -fsSLo dalfox.tgz "https://github.com/hahwul/dalfox/releases/download/v${DALFOX_VERSION}/dalfox-v${DALFOX_VERSION}-linux-${dx}-musl.tar.gz"; \
    echo "${dx_sha}  dalfox.tgz" | sha256sum -c -; \
    tar -xzf dalfox.tgz --strip-components=1 "dalfox-v${DALFOX_VERSION}-linux-${dx}-musl/dalfox"; \
    curl -fsSLo ffuf.tgz "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${ff}.tar.gz"; \
    echo "${ff_sha}  ffuf.tgz" | sha256sum -c -; \
    tar -xzf ffuf.tgz ffuf; \
    curl -fsSLo katana.zip "https://github.com/projectdiscovery/katana/releases/download/v${KATANA_VERSION}/katana_${KATANA_VERSION}_linux_${kt}.zip"; \
    echo "${kt_sha}  katana.zip" | sha256sum -c -; \
    unzip -q katana.zip katana; \
    install -m 755 gitleaks trivy nuclei osv-scanner dalfox ffuf katana /usr/local/bin/

# Nikto dan testssl.sh (skrip, dari tag rilis resmi)
ARG NIKTO_VERSION=2.6.1
ARG TESTSSL_VERSION=v3.2.5
ARG COMMIX_VERSION=v4.1
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
 && git clone --quiet --depth 1 --branch "${NIKTO_VERSION}" https://github.com/sullo/nikto.git /opt/nikto \
 && git clone --quiet --depth 1 --branch "${TESTSSL_VERSION}" https://github.com/testssl/testssl.sh.git /opt/testssl \
 && git clone --quiet --depth 1 --branch "${COMMIX_VERSION}" https://github.com/commixproject/commix.git /opt/commix \
 && rm -rf /opt/nikto/.git /opt/testssl/.git /opt/commix/.git

# ---------- Tahap 2: aplikasi ----------
FROM python:3.12-slim

ARG WITH_SEMGREP=1
ARG WITH_NUCLEI_TEMPLATES=1
ARG WITH_WAPITI=1
ARG WITH_ZAP=1
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# git: clone repo (SAST), nmap: VA, perl + modul SSL/JSON: Nikto, openssl/bsdextrautils/dnsutils/procps: testssl.sh
RUN apt-get update \
 && apt-get install -y --no-install-recommends git nmap ca-certificates perl libnet-ssleay-perl libjson-perl \
      openssl bsdextrautils dnsutils procps \
 && rm -rf /var/lib/apt/lists/*

COPY --from=tools /usr/local/bin/gitleaks /usr/local/bin/trivy /usr/local/bin/nuclei /usr/local/bin/osv-scanner /usr/local/bin/dalfox /usr/local/bin/ffuf /usr/local/bin/katana /usr/local/bin/
COPY --from=tools /opt/nikto /opt/nikto
COPY --from=tools /opt/testssl /opt/testssl
COPY --from=tools /opt/commix /opt/commix
RUN printf '#!/bin/sh\ncd /opt/nikto/program && exec perl ./nikto.pl "$@"\n' > /usr/local/bin/nikto \
 && printf '#!/bin/sh\nexec /opt/testssl/testssl.sh "$@"\n' > /usr/local/bin/testssl \
 && printf '#!/bin/sh\nexec python /opt/commix/commix.py "$@"\n' > /usr/local/bin/commix \
 && chmod 755 /usr/local/bin/nikto /usr/local/bin/testssl /usr/local/bin/commix /opt/testssl/testssl.sh

# Alat Python di virtualenv terpisah agar dependensinya tidak bentrok dengan aplikasi
RUN python -m venv /opt/sectools \
 && /opt/sectools/bin/pip install --no-cache-dir "bandit==1.9.4" "sqlmap==1.10.12" "ssh-audit==3.9.0" "arjun==2.2.7" \
 && ln -s /opt/sectools/bin/bandit /opt/sectools/bin/sqlmap /opt/sectools/bin/ssh-audit /opt/sectools/bin/arjun /usr/local/bin/
RUN if [ "$WITH_WAPITI" = "1" ]; then \
      python -m venv /opt/wapiti && /opt/wapiti/bin/pip install --no-cache-dir "wapiti3==3.3.5" \
      && ln -s /opt/wapiti/bin/wapiti /usr/local/bin/wapiti || echo "wapiti dilewati"; \
    fi

# OWASP ZAP (alternatif Burp Suite) + Java headless. WITH_ZAP=0 untuk melewati dan menghemat ~700 MB.
ARG ZAP_VERSION=2.17.1
RUN if [ "$WITH_ZAP" = "1" ]; then \
      apt-get update && apt-get install -y --no-install-recommends openjdk-17-jre-headless curl \
      && rm -rf /var/lib/apt/lists/* \
      && curl -fsSLo /tmp/zap.tgz "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz" \
      && mkdir -p /opt/zap && tar -xzf /tmp/zap.tgz -C /opt/zap --strip-components=1 && rm /tmp/zap.tgz \
      && printf '#!/bin/sh\nexec /opt/zap/zap.sh "$@"\n' > /usr/local/bin/zap.sh && chmod 755 /usr/local/bin/zap.sh \
      || echo "ZAP dilewati"; \
    fi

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

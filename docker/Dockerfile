# OSINTHound image: the Python app plus the full bridged OSINT toolchain.
# Layers are ordered least to most volatile: system packages,
# pip-installed tools, then the application.

FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# System toolchain from apt: exiftool, jq, sqlite3, downloaders. amass and
# subfinder are not in Debian, so they come from their GitHub releases.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        exiftool \
        jq \
        sqlite3 \
        wget \
        curl \
        ca-certificates \
        git \
        unzip \
        sudo \
        p7zip-full \
        gcc \
        make \
        libssl-dev \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

ARG AMASS_VERSION=4.2.0
ARG SUBFINDER_VERSION=2.6.7
RUN curl -sSL "https://github.com/owasp-amass/amass/releases/download/v${AMASS_VERSION}/amass_linux_amd64.zip" -o /tmp/amass.zip \
    && unzip -j -o /tmp/amass.zip -d /usr/local/bin '*/amass' \
    && rm /tmp/amass.zip \
    && curl -sSL "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip" -o /tmp/subfinder.zip \
    && unzip -j -o /tmp/subfinder.zip -d /usr/local/bin subfinder \
    && rm /tmp/subfinder.zip \
    && amass -version 2>/dev/null | head -1 \
    && subfinder -version 2>/dev/null | head -1

# OSINT CLIs. PyPI name gotchas: the real sherlock ships as
# "sherlock-project" (plain "sherlock" is an unrelated py-sherlock package)
# and theHarvester is not on PyPI at all (the 0.0.1 entry is a 2010-era
# placeholder with no console script), so it comes from GitHub. bbot is
# heavy but is the broad-collection engine behind `osinthound bbot scan`.
RUN pip install --no-cache-dir \
        shodan \
        censys \
        sherlock-project \
        maigret \
        holehe \
        bbot \
    && pip install --no-cache-dir \
        "theHarvester @ git+https://github.com/laramies/theHarvester@4.11.1"
# (pinned: master requires Python >=3.14; 4.11.1 is the newest 3.12-compatible
# release)

# bbot pre-warms its module dependency store at build time; at scan start it
# would otherwise shell out to sudo, which has no business running per scan.
RUN bbot --install-all-deps 2>&1 | tail -2

# Application: copy metadata first so the dependency layer caches, then the
# package source.
COPY pyproject.toml README.md /build/
COPY osinthound/ /build/osinthound/
WORKDIR /build
RUN pip install --no-cache-dir .

# Non-root operator account; OSINTHOUND_HOME matches the compose volume mount.
RUN useradd --create-home --shell /bin/bash osint \
    && mkdir -p /home/osint/.osinthound \
    && chown -R osint:osint /home/osint/.osinthound
USER osint

ENV OSINTHOUND_HOME=/home/osint/.osinthound

WORKDIR /work
ENTRYPOINT ["osinthound"]
CMD ["--help"]

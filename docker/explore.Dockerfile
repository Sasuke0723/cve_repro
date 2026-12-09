# syntax=docker/dockerfile:1
# Stage 1 disposable exploration container for Claude Code (headless).
# Network is enabled during exploration so Claude Code can consult advisories,
# upstream docs, and install project build dependencies (recorded into
# candidate.json -> environment.apt_packages for Stage 2 offline verification).
FROM silkeh/clang:19-bookworm@sha256:f5ce959d91f059acf5a4b3f1c19f46713c4b2881c7d7cd1d5143ca1d1412277f

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        git \
        gdb \
        ripgrep \
        pkg-config \
        libtool \
        ninja-build \
        meson \
        python3 \
        python3-pip \
        sudo \
        nodejs \
        npm \
    && npm install -g @anthropic-ai/claude-code \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -s /bin/bash explorer \
    && echo "explorer ALL=(ALL) NOPASSWD: /usr/bin/apt-get, /usr/bin/apt" > /etc/sudoers.d/explorer-apt \
    && chmod 0440 /etc/sudoers.d/explorer-apt

USER explorer
WORKDIR /work

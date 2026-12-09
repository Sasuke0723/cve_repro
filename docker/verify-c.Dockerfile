# syntax=docker/dockerfile:1
# Stage 2 deterministic C/C++ verification toolchain image (offline execution).
FROM silkeh/clang:19-bookworm@sha256:f5ce959d91f059acf5a4b3f1c19f46713c4b2881c7d7cd1d5143ca1d1412277f

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        pkg-config \
        libtool \
        ninja-build \
        meson \
        python3 \
    && rm -rf /var/lib/apt/lists/*

USER 65534:65534
WORKDIR /work

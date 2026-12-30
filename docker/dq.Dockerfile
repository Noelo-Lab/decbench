# Build from the repository root:
#   docker build -f docker/dq.Dockerfile -t decbench/dq:0.1.0-d3259b3-r2_7e24b61 docker/
#   # or simply:  decbench decompiler-build dq
#
# Bundle the TypeScript inside the build so the host needs neither Node
# nor r2frida-compile. Only the JavaScript goes into the runtime stage.

FROM node:22-bookworm-slim AS plugin

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

ARG DQ_REF=d3259b3ca70f8b04bd97c4a5a4705b1cf2c8a8a8
ARG ESBUILD_VERSION=0.25.0
RUN git init -q /opt/dq \
    && cd /opt/dq \
    && git fetch -q --depth=1 https://github.com/radareorg/dq "${DQ_REF}" \
    && git checkout -q FETCH_HEAD \
    && npx --yes "esbuild@${ESBUILD_VERSION}" src/main.ts \
        --bundle --format=iife --target=es2020 --outfile=/opt/dq.r2.js

FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        git \
        build-essential \
        pkg-config \
        python3 \
        python3-pip \
    && rm -rf /var/lib/apt/lists/*

ARG R2_REF=7e24b613b9b2e77d96edd915bfa1564c5f020c85
RUN git init -q /opt/radare2 \
    && cd /opt/radare2 \
    && git fetch -q --depth=1 https://github.com/radareorg/radare2 "${R2_REF}" \
    && git checkout -q FETCH_HEAD \
    && sys/install.sh --without-pull

RUN pip3 install --no-cache-dir r2pipe==2.1.0

COPY --from=plugin /opt/dq.r2.js /tmp/dq.r2.js
RUN plugdir="$(r2 -H R2_LIBR_PLUGINS)" \
    && mkdir -p "${plugdir}" \
    && mv /tmp/dq.r2.js "${plugdir}/dq.r2.js"

COPY dq-decompile.py /opt/dq-decompile.py
RUN echo 'int main(int argc, char **argv) { return argc + 1; }' | gcc -x c - -o /tmp/example \
    && python3 /opt/dq-decompile.py /tmp/example /tmp/out.json \
    && python3 -c 'import json; assert any(f.get("identifier") == "main" for f in json.load(open("/tmp/out.json"))["functions"])' \
    && rm /tmp/example /tmp/out.json

WORKDIR /work

ENTRYPOINT ["python3", "/opt/dq-decompile.py"]

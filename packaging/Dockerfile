# syntax=docker/dockerfile:1
# Multi-arch OCI image (linux/amd64 + linux/arm64) using debian:bookworm-slim + ca-certificates + git + non-root (`B15_Q097`).
FROM debian:bookworm-slim

ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 assay \
    && useradd --uid 10001 --gid 10001 --home-dir /home/assay --create-home --shell /usr/sbin/nologin assay

COPY dist/${TARGETARCH}/assay /usr/local/bin/assay
RUN chmod 0755 /usr/local/bin/assay

USER assay:assay
WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/assay"]
CMD ["--help"]

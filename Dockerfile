# syntax=docker/dockerfile:1.7

# Multi-stage build → distroless runtime. Final image ~20-25 MiB.
# CMake is used only to compile jsonwebtoken's vendored AWS-LC cryptography backend.

ARG RUST_VERSION=1.93
# Digest pinned to rust:1.93-bookworm (OCI index).
FROM rust:${RUST_VERSION}-bookworm@sha256:7c4ae649a84014c467d79319bbf17ce2632ae8b8be123ac2fb2ea5be46823f31 AS builder

WORKDIR /build

RUN apt-get update && \
    apt-get install -y --no-install-recommends cmake && \
    rm -rf /var/lib/apt/lists/*

# Cache dependencies separately from source: copy manifest first, build a
# stub, then copy real source. `cargo build` only re-runs the slow dependency
# compile if Cargo.toml / Cargo.lock change.
COPY Cargo.toml Cargo.lock* ./
RUN mkdir src && \
    echo 'fn main() { println!("dep stub"); }' > src/main.rs && \
    cargo build --release --locked && \
    rm -rf src target/release/deps/jmap_mcp* target/release/jmap-mcp*

COPY src ./src
COPY ui ./ui
RUN cargo build --release --locked

# Distroless runtime: no shell, no apt. The `cc` variant supplies glibc and
# libgcc for the Rust binary. TLS roots for Logto (JWKS) and Stalwart (JMAP)
# are compiled in via webpki-roots (reqwest `rustls-tls`), not read from the
# image's CA store.
# Debian 13 carries the patched OpenSSL package; the current Debian 12
# distroless tag still contains CVE-2026-84782. Keep the final image scan gate.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

# Release workflows always pass the tag's version. This default is a
# deliberate placeholder: a stale real version would silently mislabel
# locally built and CI-scanned images.
ARG APP_VERSION=0.0.0-dev
ARG VCS_REF=unknown

LABEL org.opencontainers.image.title="jmap-mcp" \
      org.opencontainers.image.description="Remote MCP server exposing a Stalwart JMAP mailbox" \
      org.opencontainers.image.source="https://github.com/take-back-control/jmap-mcp" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}"

WORKDIR /app
COPY --from=builder /build/target/release/jmap-mcp /app/jmap-mcp

# Non-root by default (distroless `nonroot`, UID 65532).
# With a memory pool per thread, glibc keeps several times what a large answer needed.
ENV MALLOC_ARENA_MAX=1

USER nonroot:nonroot

EXPOSE 3000
ENTRYPOINT ["/app/jmap-mcp"]

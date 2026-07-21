# Multi-stage build for the Exavian Veritate `verit` CLI.
# Stage 1 builds the workspace; stage 2 is a minimal runtime image.

# ---- builder -----------------------------------------------------------------
# Matches the pinned toolchain in rust-toolchain.toml (channel 1.97), so the
# image builds the same compiler the repo does rather than downloading another.
FROM rust:1.97-slim AS builder
WORKDIR /build

# The library is pure Rust with zero dependencies and no `unsafe`; no system
# toolchain (assembler, C compiler) is needed to build it or the CLI.
# (`.dockerignore` keeps target/, the dev workspace/, and .git out of the context.)
COPY . .
RUN cargo build --release -p verit-cli --locked

# ---- runtime -----------------------------------------------------------------
FROM debian:bookworm-slim AS runtime
WORKDIR /app

# The `verit` binary (dump / id / verify / gen / build). Static enough for a slim base.
COPY --from=builder /build/target/release/verit /usr/local/bin/verit

ENTRYPOINT ["verit"]
CMD ["--help"]

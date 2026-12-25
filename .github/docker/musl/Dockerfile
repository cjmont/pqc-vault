# Build and test image for the musl (Alpine) prebuilds.
#
# The base is the official Node image, so the addon is linked against and tested
# with the same musl libc and Node build that Alpine users run. The base is
# pinned by digest; Dependabot (docker ecosystem) proposes the updates.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400

RUN apk add --no-cache build-base curl

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH

# The build is native (Alpine on the target architecture). Without this the
# napi CLI asks for the cross linker aarch64-linux-musl-gcc on arm64.
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=gcc \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=gcc

RUN curl --proto '=https' --tlsv1.2 --retry 5 --silent --show-error --fail \
      https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain stable \
 && rustc --version && cargo --version && node --version

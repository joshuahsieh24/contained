# Toolchain image for local checks, so nothing has to be installed on the host.
FROM rust:1-bookworm
RUN rustup component add rustfmt clippy
ENV CARGO_HOME=/cargo HOME=/tmp
WORKDIR /src

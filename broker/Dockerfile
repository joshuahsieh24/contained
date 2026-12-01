FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/broker /broker

FROM debian:bookworm-slim
RUN useradd --system --no-create-home broker \
    && mkdir -p /var/log/broker && chown broker /var/log/broker
COPY --from=build /broker /usr/local/bin/broker
USER broker
EXPOSE 3128
# The broker shuts down on SIGINT.
STOPSIGNAL SIGINT
ENTRYPOINT ["broker"]

# The relay (voicechat-server) as a small container image.
#
#   docker build -t voicechat-relay .
#   docker run --rm --init -p 4433:4433/udp voicechat-relay
#
# QUIC runs over UDP, so publish the port with /udp.

# ---- build ----
FROM rust:1-slim-bookworm AS build
# voicechat-core links ALSA (cpal) and libopus (audiopus), even though the
# relay never touches audio.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libasound2-dev libopus-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p voicechat-server

# ---- run ----
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends libasound2 libopus0 \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --create-home --home-dir /relay relay
COPY --from=build /src/target/release/voicechat-server /usr/local/bin/voicechat-server
USER relay
WORKDIR /relay
ENV VOICECHAT_BIND=0.0.0.0:4433 RUST_LOG=info
EXPOSE 4433/udp
ENTRYPOINT ["voicechat-server"]

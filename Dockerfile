ARG RUST_VERSION=1.94

FROM rust:${RUST_VERSION}-alpine AS builder

WORKDIR /app
COPY ./ /app

# cmake/make/g++/linux-headers: protobuf-src builds protoc (abseil) from source; git: commit hash in the version string
RUN apk add --no-cache musl-dev linux-headers git cmake make g++
RUN cargo build --release --bin stat_server
RUN strip /app/target/release/stat_server

FROM scratch AS production
LABEL description="A simple server monitoring tool"

COPY --from=builder /app/config.toml /config.toml
COPY --from=builder /app/target/release/stat_server /stat_server

WORKDIR /
EXPOSE 8080 9394

CMD ["/stat_server", "-c", "/config.toml"]

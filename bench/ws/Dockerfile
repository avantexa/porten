# The load and the echo of the WebSocket benchmark (src/main.rs), made once
# by bench/run.sh and kept under a tag that names what it was made from.
FROM rust:1-bookworm AS build
WORKDIR /ws
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
COPY --from=build /ws/target/release/ws /usr/local/bin/ws
ENTRYPOINT ["/usr/local/bin/ws"]

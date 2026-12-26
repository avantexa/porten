# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS build
# zlib-ng, which the proxy compresses with, is built with cmake.
RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY tests ./tests
COPY tools ./tools
# The HTTP stack, the proxy's own crates (FORK.md), and the two crates of
# others with a patch, which Cargo.toml points at.
COPY crates ./crates
COPY vendor ./vendor
# Built twice, the second time for the traffic that the first was seen to
# get: a fifth to a quarter less CPU per request, for three times the build.
# `--build-arg OPTIMISED=no` builds once.
ARG OPTIMISED=yes
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    if [ "$OPTIMISED" = yes ]; then \
        tools/optimised-build.sh /porten; \
    else \
        cargo build --release --locked && cp target/release/porten /porten; \
    fi
# Two directories for the image below, which has no shell to make them.
RUN mkdir -p /owned/run/porten /owned/data
# The licences of Rust's standard library, which is in the binary.
RUN cp "$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html" /THIRD-PARTY-LICENSES-RUST.html

# glibc, CA certificates and a non-root user; no shell.
FROM gcr.io/distroless/cc-debian12:nonroot
# The licence, and those of what is built into the binary.
COPY LICENSE THIRD-PARTY-LICENSES /usr/share/doc/porten/
COPY --from=build /THIRD-PARTY-LICENSES-RUST.html /usr/share/doc/porten/
COPY --from=build /porten /usr/local/bin/porten
# The proxy user's alone, and so is a volume that Docker or Podman makes
# there, which starts as the directory of the image is. In /run/porten two
# containers meet when one replaces the other, see "Docker" in the README.
# Under /data/porten are the certificates and the ACME account: mount a
# volume there to keep them across restarts.
COPY --from=build --chown=61443:61443 --chmod=700 /owned/run/porten /run/porten
COPY --from=build --chown=61443:61443 --chmod=700 /owned/data /data
# A user of the proxy's own, not the base image's 65532, which every
# "nonroot" image runs as: a process of the same user may listen on the
# proxy's ports beside it (SO_REUSEPORT), and reach its sockets.
USER 61443:61443
ENV XDG_DATA_HOME=/data
WORKDIR /etc/porten
# Non-root users cannot bind 80/443: set http_port and https_port in the
# Proxyfile to match.
EXPOSE 8080 8443
ENTRYPOINT ["/usr/local/bin/porten"]
CMD ["run", "--config", "/etc/porten/Proxyfile", "--watch"]
# Asks the proxy in this container whether it serves: yes once it does, and
# has taken over if there was one to take over from. Every second for the
# first minute (Docker 25 and later), so that what waits for a new container
# to be healthy waits no longer than that takes, and then every 30 seconds.
# Kubernetes takes no notice of it: its manifests have a probe of their own.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=1s --retries=3 \
    CMD ["/usr/local/bin/porten", "ready", "--config", "/etc/porten/Proxyfile"]

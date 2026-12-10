FROM repo.vreckanproject.com/vreckan/vreckan-base-build@sha256:07ae64d64b8f15386c0777cf0995c26ec1f4fabffc33bf606c6aae58dc7964c9 AS build
WORKDIR /app
ENV RUSTC_WRAPPER=sccache
ENV SCCACHE_DIR=/sccache
COPY Cargo.toml Cargo.lock ./
COPY crates/vreckan-core/Cargo.toml crates/vreckan-core/Cargo.toml
COPY crates/vreckan-acme/Cargo.toml crates/vreckan-acme/Cargo.toml
COPY crates/vreckan-auth/Cargo.toml crates/vreckan-auth/Cargo.toml
COPY crates/vreckan-collab/Cargo.toml crates/vreckan-collab/Cargo.toml
COPY crates/vreckan-sessions/Cargo.toml crates/vreckan-sessions/Cargo.toml
COPY crates/vreckan-catalog/Cargo.toml crates/vreckan-catalog/Cargo.toml
COPY crates/vreckan-files/Cargo.toml crates/vreckan-files/Cargo.toml
COPY crates/vreckan-admin/Cargo.toml crates/vreckan-admin/Cargo.toml
COPY crates/vreckan-test-support/Cargo.toml crates/vreckan-test-support/Cargo.toml
RUN cargo fetch
COPY src ./src
COPY crates ./crates
RUN --mount=type=cache,id=sccache,target=/sccache \
    cargo build --release

FROM build AS test
# The integration suite lives in the per-crate tests/ directories (ANT-810),
# which the build stage's `COPY crates ./crates` already brought in; only the
# runtime resources under `server/` are added here.
COPY server ./server
RUN --mount=type=cache,id=sccache,target=/sccache \
    CORES=$(nproc); \
    JOBS=$(awk '/^MemAvailable:/{print int($2/1048576/4)}' /proc/meminfo); \
    [ "$JOBS" -lt 1 ] && JOBS=1; [ "$JOBS" -gt "$CORES" ] && JOBS=$CORES; \
    # --workspace: after the Candidate C split (ANT-770) the module unit tests
    # live in the member crates, and after the test-suite split (ANT-810) the
    # integration suite does too — a plain `cargo test` in a non-virtual
    # workspace only selects the root package (which has no test targets).
    CARGO_BUILD_JOBS="$JOBS" cargo test --workspace --profile test-release --no-run

# The runtime base is digest-pinned (ANT-277 convention): the bare
# trixie-slim tag sat on the 2026-10-27 manifest (apt 3.0.3) through the
# 2026-11-05 nightly, so Trivy's fixed CVE-2026-109518 (apt, HIGH) held
# the nightly push (run 727) until Debian flipped the tag; pinning the
# 2026-11-04 manifest (apt 3.0.4) makes the rebuild reproducible and
# clears the trip.
FROM debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2
# zlib1g is installed explicitly (not left as a transitive dep) so the
# runtime tracks the Debian security fix for CVE-2026-76844 + CVE-2026-85091
# (zlib heap-buffer overflow, published 2026-11-07), fixed in
# 1:1.3.dfsg+really1.3.1-1+deb13u1. The digest-pinned trixie-slim base above
# predates that update, so apt resolves the patch from trixie-security at
# build time (ANT-849 unblock; base-image security track).
# libzstd1 is already present in the slim base, so a plain install would
# be a no-op: it carries the CVE-2026-124851 fix (zstd Information
# Disclosure via Uninitialized Buffer, published 2026-11-24, fixed in
# 1.5.7+dfsg-1+deb13u1) only via an explicit upgrade. The digest-pinned
# base above (2026-11-04 manifest) predates the trixie-security upload,
# and the current Docker Hub trixie-slim tag still ships the unpatched
# 1.5.7+dfsg-1, so re-pinning the manifest would not clear it either —
# apt resolves the patch from trixie-security at build time, same
# mechanism as the zlib1g line (ANT-1426 unblock: v0.12.25 gate, scan
# runs 1686/1687).
# The openssl packages join the explicit-upgrade line (ANT-1603). The
# digest-pinned trixie-slim base above ships the openssl family
# pre-fix (libssl3t64/openssl 3.5.9-1~deb13u1, openssl-provider-legacy
# 3.5.7-1~deb13u3); Debian's fix — 3.5.10-1~deb13u1 for all three
# (DSA-6682-1, published 2026-12-04, clearing CVE-2026-107494 +
# CVE-2026-124709, the QUIC-frame-queue OOM and QUIC-stream-leak DoS
# pair) — postdates the pin and only lands if this layer actually
# re-runs against trixie-security. It never did: BuildKit caches this
# RUN under its unchanged command string, and gitea-worker03's cache
# held a pre-fix layer (~Nov), so every rebuild was `#12 CACHED` and
# shipped the vulnerable packages — `VRECKAN: Scan (Rust)` red on
# every build since 2026-12-04 (runs 2253/2256/2257/2260), blocking
# all PR merges under strict main-protection. Changing the command
# string forces the cache miss; the explicit upgrade is the second
# resolution path, the libzstd1 line's precedent. Verified locally on
# the pinned base: this layer resolves all three to 3.5.10-1~deb13u1
# (trixie's apt-get upgrade treats package args as advisory, so it
# also sweeps other pending point updates — libc6 et al.). The
# "future Debian security update" residual this block carried is
# closed (ANT-1703): the RUNTIME_CACHEBUST arg below is echoed into
# this RUN, pinning the per-build value into the layer's cache key,
# and the nightly (vreckan-workflow scan-rust.yml) rebuilds on a
# weekly window even with no source movement — the layer re-resolves
# against trixie-security on every build and, at worst, weekly,
# with no manual cache intervention.
# The libc packages join the explicit-upgrade line (CVE-2026-136270,
# ANT-1675) — the "future Debian security update" residual above,
# recurring: glibc's unsanitized OUTPUT_CHARSET handling (HIGH,
# published 2026-12-09) is fixed in 2.41-12+deb13u6
# (trixie-security). The digest-pinned trixie-slim base above ships
# 2.41-12+deb13u4 and the BuildKit-cached layer the release builds
# kept reusing held ...u5, so when the advisory reached the Trivy DB
# the image scan went red and held the per-push bump PR — and with it
# the nightly release cycle — behind the strict scan gate. Same
# resolution as every prior case in this block: a changed command
# string (forced cache miss) + the explicit upgrade. Verified locally
# on the pinned base: the layer resolves libc6/libc-bin to
# 2.41-12+deb13u6 from trixie-security, with no dep conflicts.
# ANT-1703: per-build runtime cache-bust. CI passes a unique value
# per build (build-test: <sha>, nightly: nightly-<TS>, release:
# release-<TAG>); the echo pins it into this RUN's cache key, so
# every build re-resolves the runtime packages against
# trixie-security instead of riding a stale BuildKit-cached layer
# (the 12-04/12-09 class). BuildKit's forward invalidation cascades
# the bust into the second runtime RUN below (verified on the
# pinned base, docker 29: same-value rebuilds stay fully CACHED and
# produce the identical image; a changed value re-runs both RUNs),
# so the whole runtime apt surface refreshes per build. Local
# builds without --build-arg keep the stable default: no cache
# churn.
ARG RUNTIME_CACHEBUST=none
RUN echo "runtime-cachebust=${RUNTIME_CACHEBUST}" && \
    apt-get update -y && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates \
      libssl3t64 \
      zlib1g && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y \
      libzstd1 \
      libssl3t64 \
      openssl \
      openssl-provider-legacy \
      libc6 \
      libc-bin && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=build /app/target/release/vreckan /app/vreckan
COPY server/ /app/server/

RUN groupadd --gid 1000 vreckan && \
    useradd --uid 1000 --gid vreckan --home-dir /app --shell /usr/sbin/nologin vreckan && \
    mkdir -p /data /config && \
    chown -R vreckan:vreckan /data /config && \
    apt-get update -y && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      libcap2-bin \
      nftables && \
    setcap 'cap_net_bind_service=+ep' /app/vreckan && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*
# nftables provides /usr/sbin/nft, which the BYOVPN kill-switch (ANT-1648)
# executes *inside* the vreckan-fw-helper sidecar (host network namespace +
# NET_ADMIN — the only vantage point where a session container's forwarded
# egress can be filtered). It ships in the server image so the sidecar shares
# one image (no second build/scan track); the server process itself never
# invokes nft — only the helper container (user: root in docker-compose.yml)
# does.

USER vreckan

EXPOSE 443

ENTRYPOINT ["/app/vreckan"]

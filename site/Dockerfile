# Vreckan site container — multi-stage build.
# Build context: repository root.
#   docker build -f site/Dockerfile .
# Stage 1 builds the Jekyll site; stage 2 is a minimal nginx runtime
# with no Ruby or build tools.

# syntax=docker/dockerfile:1

# Stage 1 — build the Jekyll site
FROM jekyll/jekyll:4 AS site-build
WORKDIR /src
COPY site/ ./
RUN bundle install --quiet && jekyll build --quiet

# Stage 2 — minimal nginx runtime (official nginx:1.31.9-alpine,
# nginx 1.31.9). The official image compiles nginx from the upstream
# source tarball, so it carries the 2026-11-18 1.31.9 release with all
# five nginx2root CVE fixes, independent of the Alpine repo's own nginx
# package.
#
# Base pinning (ANT-277 digest convention, re-based 2026-11-20 by
# ANT-1284/ANT-1285): the runtime base is pinned by the tag-level
# (multi-arch index) digest in `.base-image-digest` (this directory)
# instead of the floating `nginx:1.31.9-alpine` tag, so a Docker Hub
# re-publish of the tag cannot swap the image underneath without a
# visible diff. The 2026-11-20 nginx2root decision (board/user, on
# ANT-1283/ANT-1284) moves the run stage to the official alpine image —
# the Jekyll build stage (`jekyll/jekyll:4`) is unchanged, and the
# retired ubuntu/nginx:1.26.3 (plucky) base and its in-image apt-pin
# path go away (plucky was excluded from Ubuntu USN-9159-1's nginx2root
# backport; no apt pinning is needed on this base).
#
# This alpine base ships libexpat and libx11 (the latter family pulled
# in by nginx-module-image-filter), but the pinned alpine 3.24.4 packages
# (expat-2.10.0-r0, libx11-1.8.14-r0) postdate CVE-2026-77214 (libexpat)
# and CVE-2026-88806 (libx11), so the nightly Trivy scan does not flag
# them. CVE-2026-86144 (libxml2 2.13.9-r2, pulled in via
# nginx-module-xslt) was allowlisted in vreckan-workflow's
# `.trivy/site-trivyignore`; ANT-1526 bumps libxml2 in-image below. The
# base's libcrypto3/libssl3 3.5.9-r0 is likewise bumped below (3.5.10-r0)
# for the 2026-12-01 OpenSSL QUIC-path DoS CVEs, and the busybox family
# 1.37.0-r31 is bumped below (1.37.0-r35) for CVEs that landed in the
# alpine repo after that scan (ANT-1556, ANT-1971).
FROM nginx:1.31.9-alpine@sha256:fb4658584bd9a916ffb6f6e365f97c25cfdb2923801f551ea08356e695f14ff7
# alpine 3.24.4 ships libxml2 2.13.9-r2; bump to r5 for the libxml2 CVEs
# fixed upstream (CVE-2026-86138, 86139, 86140, 86142, 86143, 11979, and the
# already-allowlisted 86144). The base digest is the newest upstream
# 1.31.9-alpine bake (2026-11-19) and has no re-bake carrying r5, so the
# bump lives here. Revisit at the next base re-pin. (ANT-1524/ANT-1526)
RUN apk add --no-cache libxml2=2.13.9-r5
# The base (newest upstream 1.31.9-alpine bake, 2026-11-19, alpine 3.24.4)
# ships libcrypto3/libssl3 3.5.9-r0; bump both to 3.5.10-r0 for the OpenSSL
# QUIC-path DoS CVEs the nightly scan-rust flagged on vreckan-site:latest
# (Gitea run 2096, 2026-12-01): CVE-2026-107494 (fixed in 3.5.10-r0) and
# CVE-2026-124709 (fixed in 3.5.9-r2). The served image runs HTTP/80 with
# TLS termination and no QUIC listener, so real-world exposure is limited,
# but per the house pattern (ANT-1525 stopgap -> ANT-1526 durable) we fix
# in-image rather than allowlist when a fixed package exists. Pin both
# packages so Trivy sees the fixed version for each. No re-bake of the
# pinned base carries 3.5.10, so the bump lives here. Revisit at the next
# base re-pin. (ANT-1556, from ANT-1548/ANT-1549)
RUN apk add --no-cache libcrypto3=3.5.10-r0 libssl3=3.5.10-r0
# The base ships busybox 1.37.0-r31; ANT-1556 bumped it to 1.37.0-r32 for
# CVE-2026-140044 (HIGH, information disclosure via busybox httpd's
# unconfigured document root). Alpine 3.24 has since drifted the whole
# busybox family to 1.37.0-r35, and the 2026-12-17 nightly scan-rust
# (Gitea run 3076) flagged two new HIGH CVEs against the r32 packages:
# CVE-2026-124747 (heap buffer overflow in wget FTP resume, fixed in r35)
# and CVE-2026-38754 (DoS via heap overflow in ifsbreakup(), fixed in r33).
# Pin the whole family (busybox, busybox-binsh, ssl_client) explicitly so
# the upgrade mechanism does not matter. The served image runs nginx, not
# busybox httpd, and has no wget-FTP-resume path, so exposure is
# version-range only — same in-image fix pattern as above, no allowlist
# entry. Revisit at the next base re-pin. (ANT-1971, from ANT-1969)
RUN apk add --no-cache busybox=1.37.0-r35 busybox-binsh=1.37.0-r35 ssl_client=1.37.0-r35
# The alpine base's conf.d default is overwritten by our COPY below
# (the Ubuntu base needed a separate sites-enabled rm; alpine uses
# conf.d only).
COPY site/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=site-build /src/_site/ /usr/share/nginx/html/
# Run as the unprivileged nginx user (uid/gid 101 in nginx:alpine) instead
# of root (ANT-2200). The base ships its log, cache, and pid directories
# root-owned, so hand them to nginx first: nginx creates its temp dirs under
# /var/cache/nginx, opens /var/log/nginx/{access,error}.log, and writes its
# pid to /run/nginx.pid. The served content under /usr/share/nginx/html is
# world-readable, so it needs no ownership change. Binding port 80 as a
# non-root process works under Docker's default capability set
# (NET_BIND_SERVICE); the entrypoint scripts degrade gracefully when run
# unprivileged (they skip config rewrites they cannot write). The main
# nginx.conf `user nginx;` directive is then a no-op warning, as the master
# process already runs as nginx.
RUN chown -R nginx:nginx /var/cache/nginx /var/log/nginx /run \
    && touch /var/log/nginx/access.log /var/log/nginx/error.log \
    && chown nginx:nginx /var/log/nginx/access.log /var/log/nginx/error.log
USER nginx
EXPOSE 80

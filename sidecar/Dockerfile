# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# geophone-sidecar: detectors and vulnerability enrichment that run next
# to Geophone and raise their findings as ZAP alerts. One static Go
# binary on a Wolfi base layout with CA certificates. No shell, no package
# manager, non-root.
#
# Build (context is this directory):
#   docker buildx build -t geophone-sidecar sidecar
# Behind a TLS-inspecting proxy, add:  --secret id=ca,src=/path/to/corp-ca.pem
#
# Only the build stages run commands, on the build platform, so an arm64
# image builds on amd64 (and the reverse) without emulation.

# CI passes both images by the digest it resolved and verified with cosign
# (ci/resolve-bases.sh), the same ones the Geophone image is built from.
ARG GO_IMAGE=cgr.dev/chainguard/go:latest
ARG WOLFI_BASE=cgr.dev/chainguard/wolfi-base:latest
ARG GOVULNCHECK=1
ARG GOVULNCHECK_VERSION=v1.11.0
ARG SIDECAR_VERSION=dev

# ------------------------------------------------------------------------------
# Data files from data.lock, each checked against its SHA-256, plus the
# clean-room technology fingerprints kept in this repository. fetch retries
# for about five minutes, as in the main Dockerfile (GitHub rate limits).
FROM --platform=$BUILDPLATFORM ${WOLFI_BASE} AS data
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
COPY data.lock NOTICE /tmp/
COPY fingerprints/technologies.json /out/usr/share/zap-sidecar/technologies.json
# The Tephra library itself is compiled into the binary.
COPY internal/tephra/LICENSE /out/usr/share/zap-sidecar/licenses/tephra-LICENSE
# hadolint ignore=DL3018
RUN --mount=type=secret,id=ca,required=false \
    set -eu; \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi; \
    apk add --no-cache curl jq; \
    fetch() { n=1; s=20; \
      until curl -fsSL --retry 3 -o "$1" "$2"; do \
        if [ "$n" -ge 5 ]; then echo "giving up after $n attempts: $2" >&2; return 1; fi; \
        echo "download failed (attempt $n), retrying in ${s}s: $2" >&2; \
        sleep "$s"; n=$((n + 1)); s=$((s * 2)); \
      done; }; \
    d=/out/usr/share/zap-sidecar; mkdir -p "$d/licenses"; \
    while read -r name sha url; do \
      case "$name" in ''|\#*) continue ;; esac; \
      case "$url" in https://raw.githubusercontent.com/*) ;; \
        *) echo "data.lock: unexpected URL for $name: $url" >&2; exit 1 ;; esac; \
      fetch "$d/$name" "$url" || exit 1; \
      echo "$sha  $d/$name" | sha256sum -c - || exit 1; \
    done < /tmp/data.lock; \
    jq -e '.["_meta"].provenance' "$d/technologies.json" >/dev/null; \
    cp /tmp/NOTICE "$d/NOTICE"; \
    chmod -R u=rwX,go=rX /out; \
    ls -l "$d" "$d/licenses"

# ------------------------------------------------------------------------------
# zap-sidecar (static Go, no cgo), tested against the pinned data files.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS TARGETARCH GOVULNCHECK GOVULNCHECK_VERSION SIDECAR_VERSION
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
COPY . /src/sidecar/
COPY --from=data /out/usr/share/zap-sidecar /testdata
WORKDIR /src/sidecar
# govulncheck is pinned through GOVULNCHECK_VERSION.
# hadolint ignore=DL3062
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi \
 && go vet ./... && SIDECAR_TESTDATA=/testdata go test ./... \
 && GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
      go build -ldflags="-s -w -buildid= -X main.version=${SIDECAR_VERSION}" -o /out/zap-sidecar ./cmd/zap-sidecar \
 && if [ "${GOVULNCHECK}" = 1 ]; then \
      GOBIN=/tools go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}" && /tools/govulncheck ./...; \
    else echo "WARNING: govulncheck gate disabled"; fi \
 && install -d -m 0700 /out/dataroot/data /out/shareroot/share

# ------------------------------------------------------------------------------
# Root filesystem: Wolfi base layout and CA certificates for the target
# architecture (apk checks the package signatures; --no-scripts runs nothing
# from the target architecture).
FROM --platform=$BUILDPLATFORM ${WOLFI_BASE} AS runtime
ARG TARGETARCH
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
# hadolint ignore=DL3018
RUN --mount=type=secret,id=ca,required=false \
    set -eu; \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi; \
    case "${TARGETARCH}" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; esac; \
    apk add --root /rootfs --initdb --arch "$arch" --no-scripts --no-cache \
      --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories \
      wolfi-baselayout ca-certificates-bundle; \
    grep -q '^nonroot:' /rootfs/etc/passwd || \
      echo 'nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin' >> /rootfs/etc/passwd; \
    grep -q '^nonroot:' /rootfs/etc/group || echo 'nonroot:x:65532:' >> /rootfs/etc/group; \
    test -s /rootfs/etc/ssl/certs/ca-certificates.crt; \
    rm -rf /rootfs/etc/apk/keys /rootfs/var/cache/apk; \
    awk '/^P:/ {p=$0} /^V:/ {print substr(p,3) " " substr($0,3)}' /rootfs/lib/apk/db/installed

# ------------------------------------------------------------------------------
FROM scratch
ARG GO_IMAGE WOLFI_BASE SIDECAR_VERSION
COPY --link --from=runtime /rootfs/ /
COPY --link --from=data /out/usr/share/zap-sidecar /usr/share/zap-sidecar
COPY --link --from=build /out/zap-sidecar /usr/bin/zap-sidecar
# Copied from their parents so the directories keep their modes (0700).
# /share matches the ZAP image's, so the shared volume gets the same owner
# whichever container mounts it first.
COPY --link --from=build --chown=65532:65532 /out/dataroot/ /
COPY --link --from=build --chown=65532:65532 /out/shareroot/ /

ENV PATH=/usr/bin:/bin \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

LABEL org.opencontainers.image.title="geophone-sidecar" \
      org.opencontainers.image.description="Detectors and vulnerability enrichment for Geophone (non-root, no shell)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      dev.geophone.build.wolfi-base="${WOLFI_BASE}" \
      dev.geophone.build.go="${GO_IMAGE}"

USER 65532:65532
WORKDIR /data
# Findings log, enrichment cache, dedupe state and the key secrets are
# fingerprinted with. /share is ZAP's share volume, mounted read-only.
VOLUME ["/data"]
HEALTHCHECK --interval=1m --timeout=10s --start-period=2m --start-interval=10s --retries=3 \
  CMD ["/usr/bin/zap-sidecar", "healthcheck"]
ENTRYPOINT ["/usr/bin/zap-sidecar"]
CMD ["run"]

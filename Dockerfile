# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# OWASP ZAP as a passive-scanning HTTP(S) proxy (daemon mode, no UI) on a
# headless LTS OpenJDK from Wolfi packages. No shell, no package manager,
# non-root. The only
# add-ons are the ones pinned in addons.lock: proxy, passive scan rules
# (release, beta, alpha), Retire.js, Technology Detection, the image location
# and privacy scanner, reports, alert filters and WebSockets. No browsers,
# webdrivers, active scan rules, spiders, fuzzers or HUD.
#
# Build:  docker buildx build -t geophone .
# Behind a TLS-inspecting proxy, add:  --secret id=ca,src=/path/to/corp-ca.pem
# Version bumps:  scripts/bump-versions.sh [--apply]
#
# Only the build stages run commands, and they run on the build platform, so
# an arm64 image builds on amd64 (and the reverse) without emulation.

# CI passes both images by the digest it resolved and verified with cosign
# (ci/resolve-bases.sh). The runtime is not an image: it is assembled from
# signed Wolfi packages in the "runtime" stage, on an LTS JDK.
ARG GO_IMAGE=cgr.dev/chainguard/go:latest
ARG WOLFI_BASE=cgr.dev/chainguard/wolfi-base:latest
ARG JDK_MAJOR=25

# ZAP release; the SHA-256 is the one published in ZapVersions.xml.
ARG ZAP_VERSION=2.17.1
ARG ZAP_SHA256=422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58
# Where the Netty jars in netty.lock come from. A mirror (Artifactory, Nexus)
# works too: every jar is checked against its pinned SHA-256.
ARG MAVEN_REPO=https://repo1.maven.org/maven2
# Tried on each attempt after MAVEN_REPO fails: Maven Central rate-limits
# GitHub's runners (HTTP 429) for longer than fetch's retries last. Google's
# copy of Central; the pinned SHA-256 still decides. Empty turns it off.
ARG MAVEN_MIRROR=https://maven-central.storage-download.googleapis.com/maven2
# Fail the build if govulncheck finds reachable vulnerabilities in the
# launcher. Override only deliberately: --build-arg GOVULNCHECK=0
ARG GOVULNCHECK=1
ARG GOVULNCHECK_VERSION=v1.11.0

# ------------------------------------------------------------------------------
# ZAP: release archive and pinned add-ons, each checked against its SHA-256.
FROM --platform=$BUILDPLATFORM ${WOLFI_BASE} AS zap
ARG ZAP_VERSION ZAP_SHA256 MAVEN_REPO MAVEN_MIRROR
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
COPY addons.lock netty.lock /tmp/
# Netty: see netty.lock. The shaded copy in the network add-on is replaced
# with the pinned modules and the add-on's own SBOM is corrected to match.
# Each add-on carries a CycloneDX SBOM of the libraries packed inside it.
# Scanners don't open .zap archives, so those SBOMs are copied to /zap/sbom.
# curl, unzip, zip and jq are build-stage only and never reach the final image.
# The add-on is re-zipped from inside its unpacked directory.
# fetch FILE URL... tries each URL in turn and retries for about five minutes:
# main-branch builds skip the cache and download everything, and GitHub and
# Maven Central rate-limit downloads now and then (HTTP 429), which outlasts
# curl's own few seconds of retries.
# hadolint ignore=DL3018,DL3003
RUN --mount=type=secret,id=ca,required=false \
    set -eu; \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi; \
    apk add --no-cache curl unzip zip jq; \
    fetch() { out=$1; shift; n=1; s=20; \
      while :; do \
        for u in "$@"; do curl -fsSL --retry 3 -o "$out" "$u" && return 0; done; \
        if [ "$n" -ge 5 ]; then echo "giving up after $n attempts: $*" >&2; return 1; fi; \
        echo "download failed (attempt $n), retrying in ${s}s: $*" >&2; \
        sleep "$s"; n=$((n + 1)); s=$((s * 2)); \
      done; }; \
    fetch /tmp/zap.tgz \
      "https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz"; \
    echo "${ZAP_SHA256}  /tmp/zap.tgz" | sha256sum -c -; \
    mkdir -p /out; \
    tar -xzf /tmp/zap.tgz -C /tmp; \
    mv "/tmp/ZAP_${ZAP_VERSION}" /out/zap; \
    rm -f /out/zap/plugin/*.zap /out/zap/zap.sh /out/zap/zap.bat /out/zap/zap.ico; \
    want=0; \
    while read -r id ver sha url; do \
      case "$id" in ''|\#*) continue ;; esac; \
      case "$url" in "https://github.com/zaproxy/zap-extensions/releases/download/${id}-v${ver}/"*) ;; \
        *) echo "addons.lock: unexpected URL for $id $ver: $url" >&2; exit 1 ;; esac; \
      want=$((want + 1)); \
      f="/out/zap/plugin/${url##*/}"; \
      fetch "$f" "$url" || exit 1; \
      echo "$sha  $f" | sha256sum -c - || exit 1; \
    done < /tmp/addons.lock; \
    got=$(find /out/zap/plugin -name '*.zap' | wc -l); \
    if [ "$got" -ne "$want" ]; then echo "expected $want add-ons, found $got" >&2; exit 1; fi; \
    if grep -q '^netty' /tmp/netty.lock; then \
      z=$(find /out/zap/plugin -name 'network-*.zap'); w=/tmp/network; mkdir "$w"; \
      unzip -q "$z" -d "$w"; \
      jq -r '.components[] | select(.group == "io.netty") | .name' "$w/bom.json" | sort > /tmp/netty-bom; \
      awk '/^netty/ {print $1}' /tmp/netty.lock | sort > /tmp/netty-lock; \
      if ! cmp -s /tmp/netty-bom /tmp/netty-lock; then \
        echo "netty.lock must list exactly the Netty modules in the network add-on:" >&2; \
        diff /tmp/netty-bom /tmp/netty-lock >&2; exit 1; fi; \
      old=$(jq -r '[.components[] | select(.group == "io.netty") | .version] | unique | join(",")' "$w/bom.json"); \
      rm -rf "$w/io/netty" "$w/META-INF/maven/io.netty" "$w/META-INF/native-image/io.netty" \
             "$w/META-INF/io.netty.versions.properties" "$w/META-INF/INDEX.LIST"; \
      while read -r mod ver sha; do \
        case "$mod" in netty*) ;; *) continue ;; esac; \
        jar="/tmp/$mod-$ver.jar"; \
        p="io/netty/$mod/$ver/$mod-$ver.jar"; \
        fetch "$jar" "${MAVEN_REPO}/$p" ${MAVEN_MIRROR:+"${MAVEN_MIRROR}/$p"} || exit 1; \
        echo "$sha  $jar" | sha256sum -c - || exit 1; \
        unzip -q -o "$jar" -x 'META-INF/MANIFEST.MF' -d "$w" || exit 1; \
        jq --arg n "$mod" --arg v "$ver" \
          '(.components[] | select(.group == "io.netty" and .name == $n)) |= (.version = $v | .purl = "pkg:maven/io.netty/\($n)@\($v)?type=jar")' \
          "$w/bom.json" > "$w/bom.json.new" && mv "$w/bom.json.new" "$w/bom.json" || exit 1; \
      done < /tmp/netty.lock; \
      rm -f "$z"; (cd "$w" && zip -q -r -X "$z" .); \
      echo "network add-on: Netty $old replaced with $(awk '/^netty/ {print $2}' /tmp/netty.lock | sort -u)"; \
    fi; \
    mkdir -p /out/zap/sbom; \
    for f in /out/zap/plugin/*.zap; do \
      n=$(basename "$f" .zap); \
      if unzip -l "$f" bom.json >/dev/null 2>&1; then unzip -p "$f" bom.json > "/out/zap/sbom/$n.cdx.json"; fi; \
    done; \
    ln -s "zap-${ZAP_VERSION}.jar" /out/zap/zap.jar; \
    echo "geophone" > /out/zap/container; \
    chmod -R u=rwX,go=rX /out/zap; \
    install -d -m 0700 /out/home/zap /out/home/zap/.ZAP /out/home/zap/ca /out/home/zap/session /out/shareroot/share; \
    ls -l /out/zap/plugin /out/zap/sbom

# ------------------------------------------------------------------------------
# zap-launcher: the entrypoint (static Go, no cgo), cross-compiled.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS launcher
ARG TARGETOS TARGETARCH ZAP_VERSION GOVULNCHECK GOVULNCHECK_VERSION
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
COPY launcher/ /src/launcher/
WORKDIR /src/launcher
# govulncheck is pinned through GOVULNCHECK_VERSION.
# hadolint ignore=DL3062
RUN --mount=type=secret,id=ca,required=false \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi \
 && go vet ./... && go test ./... \
 && GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
      go build -ldflags="-s -w -buildid= -X main.version=${ZAP_VERSION}" -o /out/zap-launcher . \
 && if [ "${GOVULNCHECK}" = 1 ]; then \
      GOBIN=/tools go install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}" && /tools/govulncheck ./...; \
    else echo "WARNING: govulncheck gate disabled"; fi

# ------------------------------------------------------------------------------
# Runtime root filesystem: Wolfi packages for the target architecture, on an
# LTS JDK (headless). apk checks every package signature against the Wolfi
# keys shipped in wolfi-base; --no-scripts means nothing from the target
# architecture runs here, so this stage works without emulation too.
FROM --platform=$BUILDPLATFORM ${WOLFI_BASE} AS runtime
ARG TARGETARCH JDK_MAJOR
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
# hadolint ignore=DL3018
RUN --mount=type=secret,id=ca,required=false \
    set -eu; \
    if [ -s /run/secrets/ca ]; then cat /run/secrets/ca >> /etc/ssl/certs/ca-certificates.crt; fi; \
    case "${TARGETARCH}" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; \
      *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; esac; \
    apk add --root /rootfs --initdb --arch "$arch" --no-scripts --no-cache \
      --keys-dir /etc/apk/keys --repositories-file /etc/apk/repositories \
      wolfi-baselayout ca-certificates-bundle java-cacerts \
      "openjdk-${JDK_MAJOR}-jre-headless" "openjdk-${JDK_MAJOR}-default-jvm-headless"; \
    grep -q '^nonroot:' /rootfs/etc/passwd || \
      echo 'nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin' >> /rootfs/etc/passwd; \
    grep -q '^nonroot:' /rootfs/etc/group || echo 'nonroot:x:65532:' >> /rootfs/etc/group; \
    test -x /rootfs/usr/lib/jvm/default-jvm/bin/java; \
    test -s /rootfs/etc/ssl/certs/ca-certificates.crt; \
    ln -sf ../lib/jvm/default-jvm/bin/java /rootfs/usr/bin/java; \
    rm -rf /rootfs/etc/apk/keys /rootfs/var/cache/apk; \
    awk '/^P:/ {p=$0} /^V:/ {print substr(p,3) " " substr($0,3)}' /rootfs/lib/apk/db/installed | \
      grep -E '^(openjdk|java-cacerts|ca-certificates|glibc )'

# ------------------------------------------------------------------------------
FROM scratch
ARG ZAP_VERSION JDK_MAJOR GO_IMAGE WOLFI_BASE
COPY --link --from=runtime /rootfs/ /
COPY --link --from=zap /out/zap /zap
COPY --link --from=zap --chown=65532:65532 /out/home/ /home/
# ZAP_SHARE_DIR target for geophone-sidecar (API key, public root CA,
# origins log). A named volume mounted here starts with this owner.
COPY --link --from=zap --chown=65532:65532 /out/shareroot/ /
COPY --link --from=launcher /out/zap-launcher /usr/bin/zap-launcher

ENV HOME=/home/zap \
    PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    JAVA_HOME=/usr/lib/jvm/default-jvm \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    ZAP_VERSION=${ZAP_VERSION} \
    IS_CONTAINERIZED=true \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

# The build images are recorded by the digest CI resolved and verified.
LABEL org.opencontainers.image.title="geophone" \
      org.opencontainers.image.description="OWASP ZAP passive-scanning proxy (daemon mode) on Wolfi OpenJDK ${JDK_MAJOR} (non-root, no shell)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      dev.geophone.zap.version="${ZAP_VERSION}" \
      dev.geophone.jdk.major="${JDK_MAJOR}" \
      dev.geophone.build.wolfi-base="${WOLFI_BASE}" \
      dev.geophone.build.go="${GO_IMAGE}"

USER 65532:65532
WORKDIR /home/zap
EXPOSE 8090/tcp
# Root CA, API key, ZAP's settings and the session database (captured
# traffic and alerts) all live here. Treat it as sensitive.
VOLUME ["/home/zap"]
# The launcher turns SIGTERM into ZAP's API shutdown, which saves state and
# closes the session database cleanly. Give it time: stop_grace_period 60s.
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=1m --timeout=20s --start-period=3m --start-interval=10s --retries=3 \
  CMD ["/usr/bin/zap-launcher", "healthcheck"]
ENTRYPOINT ["/usr/bin/zap-launcher"]
CMD ["run"]

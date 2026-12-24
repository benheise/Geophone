#!/usr/bin/env bash
# Report (and optionally apply) newer ZAP, add-on and Netty versions, and
# report drift in the build and CI tool pins.
#
#   scripts/bump-versions.sh           show pinned vs latest
#   scripts/bump-versions.sh --apply   rewrite ZAP_VERSION/ZAP_SHA256 in the
#                                      Dockerfile, addons.lock and netty.lock
#                                      (tool pins are report-only)
#
# ZAP and add-on versions and SHA-256 hashes come from the ZAP marketplace
# index (zaproxy/zap-admin ZapVersions*.xml), the same source ZAP itself uses.
# Netty jars come from Maven Central; each is checked against Central's .sha1
# before its SHA-256 is pinned. After --apply: rebuild, smoke-test, re-scan.
#
# Needs: curl, jq, git, python3, unzip, sha1sum/sha256sum.
set -euo pipefail

cd "$(dirname "$0")/.."
apply=0
[[ "${1:-}" == "--apply" ]] && apply=1
maven=${MAVEN_REPO:-https://repo1.maven.org/maven2}
admin=https://raw.githubusercontent.com/zaproxy/zap-admin/master

for tool in curl jq git python3 unzip sha1sum sha256sum; do
  command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 1; }
done
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Maven Central and GitHub rate-limit CI runners now and then
get() { curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors "$@"; }
current() { sed -n "s/^ARG $1=//p" Dockerfile; }
zap_cur=$(current ZAP_VERSION)

# --- ZAP core -----------------------------------------------------------------
get "$admin/ZapVersions.xml" -o "$tmp/core.xml"
read -r zap_new zap_sha < <(python3 - "$tmp/core.xml" <<'PY'
import sys, xml.etree.ElementTree as ET
core = ET.parse(sys.argv[1]).getroot().find("core")
print(core.findtext("version"), core.find("linux").findtext("hash").split(":", 1)[1])
PY
)
printf '%-22s %-16s %s\n' component pinned latest
mark() { [[ "$1" != "$2" ]] && echo "  <- update available"; true; }
printf '%-22s %-16s %s%s\n' "ZAP" "$zap_cur" "$zap_new" "$(mark "$zap_cur" "$zap_new")"

# --- add-ons (index for the ZAP major.minor that will be pinned) ---------------
series=$(cut -d. -f1-2 <<<"$zap_new")
get "$admin/ZapVersions-$series.xml" -o "$tmp/addons.xml"
python3 - "$tmp/addons.xml" addons.lock > "$tmp/addons.new" <<'PY'
import sys, xml.etree.ElementTree as ET
root = ET.parse(sys.argv[1]).getroot()
for line in open(sys.argv[2]):
    if not line.strip() or line.startswith("#"):
        print(line, end="")
        continue
    aid = line.split()[0]
    el = root.find("addon_" + aid)
    if el is None:
        sys.exit(f"add-on {aid} is not in the marketplace index for this ZAP version")
    print(aid, el.findtext("version"), el.findtext("hash").split(":", 1)[1], el.findtext("url"))
PY
while read -r id ver _ _; do
  [[ -z "$id" || "$id" == \#* ]] && continue
  new=$(awk -v i="$id" '$1 == i {print $2}' "$tmp/addons.new")
  printf '%-22s %-16s %s%s\n' "add-on $id" "$ver" "$new" "$(mark "$ver" "$new")"
done < addons.lock

# --- Netty --------------------------------------------------------------------
netty_cur=$(awk '/^netty/ {print $2; exit}' netty.lock)
netty_new=$(get "$maven/io/netty/netty-handler/maven-metadata.xml" \
  | sed -n 's#.*<version>\(4\.1\.[0-9]*\.Final\)</version>.*#\1#p' | sort -V | tail -1)
read -r net_sha net_url < <(awk '$1 == "network" {print $3, $4}' "$tmp/addons.new")
get "$net_url" -o "$tmp/network.zap"
echo "$net_sha  $tmp/network.zap" | sha256sum -c --quiet - || { echo "the network add-on does not match the marketplace's SHA-256" >&2; exit 1; }
shaded=$(unzip -p "$tmp/network.zap" bom.json | jq -r '[.components[] | select(.group == "io.netty") | .version] | unique | join(",")')
printf '%-22s %-16s %s%s\n' "Netty (netty.lock)" "${netty_cur:-none}" "$netty_new" "$(mark "${netty_cur:-none}" "$netty_new")"
echo "network ${net_url##*/} shades Netty $shaded"
if [[ -n "$netty_cur" ]] && [[ "$(printf '%s\n%s\n' "$shaded" "$netty_cur" | sort -V | tail -1)" == "$shaded" ]]; then
  echo "  -> the network add-on's own Netty is at least as new as netty.lock: empty netty.lock and re-scan"
fi

# --- tool pins (report only) ----------------------------------------------------
gh_latest() { # owner/repo [tag prefix, default v] -> newest X.Y.Z it has a tag for
  git ls-remote --tags "https://github.com/$1" 2>/dev/null \
    | sed -n "s#.*refs/tags/${2:-v}\([0-9]*\.[0-9]*\.[0-9]*\)\$#\1#p" | sort -V | tail -1
}
pin() { sed -n "$2" "$1" | sed -n 1p; }  # not head: SIGPIPE under pipefail
workflow=.github/workflows/build.yml
tools=(
  "trivy|$(pin ci/scan.sh 's/.*trivy:\([0-9.]*\)@.*/\1/p')|$(gh_latest aquasecurity/trivy)"
  "grype|$(pin ci/scan.sh 's/.*grype:v\([0-9.]*\)@.*/\1/p')|$(gh_latest anchore/grype)"
  "syft|$(pin ci/scan.sh 's/.*syft:v\([0-9.]*\)@.*/\1/p')|$(gh_latest anchore/syft)"
  "hadolint|$(pin "$workflow" 's/.*hadolint:v\([0-9.]*\)@.*/\1/p')|$(gh_latest hadolint/hadolint)"
  "shellcheck|$(pin "$workflow" 's/.*shellcheck:v\([0-9.]*\)@.*/\1/p')|$(gh_latest koalaman/shellcheck)"
  "BuildKit|$(pin "$workflow" 's/.*buildkit:v\([0-9.]*\)@.*/\1/p')|$(gh_latest moby/buildkit)"
  "Dockerfile syntax|$(pin Dockerfile 's/^# syntax=.*dockerfile:\([0-9.]*\)@.*/\1/p')|$(gh_latest moby/buildkit dockerfile/)"
  "actionlint|$(pin "$workflow" 's/.*ACTIONLINT_VERSION: v\([0-9.]*\).*/\1/p')|$(gh_latest rhysd/actionlint)"
  "cosign|$(pin "$workflow" 's/.*cosign-release: v\([0-9.]*\).*/\1/p')|$(gh_latest sigstore/cosign)"
  "zizmor|$(pin "$workflow" 's/.*ZIZMOR_VERSION: \([0-9.]*\).*/\1/p')|$(get https://pypi.org/pypi/zizmor/json | jq -r .info.version)"
  "govulncheck|$(current GOVULNCHECK_VERSION | tr -d v)|$(get https://proxy.golang.org/golang.org/x/vuln/@latest | jq -r .Version | tr -d v)"
  # Sidecar data files (sidecar/data.lock). Updating one means a new URL and
  # SHA-256 there, then the sidecar's tests and smoke test.
  "gitleaks rules|$(pin sidecar/data.lock 's#.*gitleaks/v\([0-9.]*\)/config/.*#\1#p')|$(gh_latest gitleaks/gitleaks)"
  "cdncheck data|$(pin sidecar/data.lock 's#.*cdncheck/v\([0-9.]*\)/sources_data.*#\1#p')|$(gh_latest projectdiscovery/cdncheck)"
  "takeover data|$(pin sidecar/data.lock 's#.*can-i-take-over-xyz/\([0-9a-f]\{12\}\).*/fingerprints.json#\1#p')|$(git ls-remote https://github.com/EdOverflow/can-i-take-over-xyz HEAD 2>/dev/null | cut -c1-12)"
)
echo
printf '%-22s %-16s %s\n' tool pinned latest
for t in "${tools[@]}"; do
  IFS='|' read -r name have want <<<"$t"
  printf '%-22s %-16s %s%s\n' "$name" "${have:-?}" "${want:-?}" "$( [[ -n "$want" ]] && mark "$have" "$want")"
done

(( apply )) || exit 0

# --- apply ----------------------------------------------------------------------
sed -i -e "s/^ARG ZAP_VERSION=.*/ARG ZAP_VERSION=${zap_new}/" -e "s/^ARG ZAP_SHA256=.*/ARG ZAP_SHA256=${zap_sha}/" Dockerfile
sed -i "s/ZapVersions-[0-9]*\.[0-9]*\.xml/ZapVersions-${series}.xml/" "$tmp/addons.new"
cp "$tmp/addons.new" addons.lock
if [[ -n "$netty_cur" && "$netty_cur" != "$netty_new" ]]; then
  : > "$tmp/netty.body"
  while read -r mod _ _; do
    [[ "$mod" == netty* ]] || continue
    url="$maven/io/netty/$mod/$netty_new/$mod-$netty_new.jar"
    get "$url" -o "$tmp/$mod.jar"
    want=$(get "$url.sha1" | cut -c1-40)
    [[ "$(sha1sum "$tmp/$mod.jar" | cut -c1-40)" == "$want" ]] || { echo "$mod: SHA-1 mismatch against Maven Central" >&2; exit 1; }
    echo "$mod $netty_new $(sha256sum "$tmp/$mod.jar" | cut -c1-64)" >> "$tmp/netty.body"
  done < netty.lock
  { grep '^#' netty.lock; cat "$tmp/netty.body"; } > "$tmp/netty.lock"
  cp "$tmp/netty.lock" netty.lock
fi
echo "updated Dockerfile, addons.lock and netty.lock; rebuild, run ci/smoke-test.sh, and re-scan before publishing"

#!/usr/bin/env bash
# Tests for ci/publish.sh with stand-ins for docker, cosign and gh: which
# images may be published, and that no tag moves before both images verified.
# No registry, no network.
#
#   ci/test-publish.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
mkdir "$t/bin"
export PATH="$t/bin:$PATH" SOURCE=https://github.com/benheise/Geophone SHA=0123456789abcdef0123456789abcdef01234567 GH_TOKEN=x
unset GITHUB_OUTPUT GITHUB_TOKEN GITHUB_REPOSITORY

# The registry is a folder: $S/tags/NAME holds a digest, $S/index/DIGEST an
# index. $S/log lists what was done. What goes wrong, as regular expressions:
#   $S/unreadable   tags that the registry gives no answer for
#   $S/stays        tags that don't move
#   $S/other        exists: an index names images that were not tested
cat >"$t/bin/docker" <<'E'
#!/usr/bin/env bash
set -euo pipefail
[ "$1 $2" = "buildx imagetools" ] || { echo "stand-in docker: $*" >&2; exit 97; }
cmd=$3; shift 3
tag() { echo "$S/tags/${1//\//_}"; }
case $cmd in
  create)
    tags=() refs=() notes='{}'
    while [ $# -gt 0 ]; do
      case $1 in
        --annotation) kv=${2#index:}; notes=$(jq -c --arg k "${kv%%=*}" --arg v "${kv#*=}" '.[$k] = $v' <<<"$notes"); shift 2 ;;
        --tag) tags+=("$2"); shift 2 ;;
        *) refs+=("${1#*@}"); shift ;;
      esac
    done
    digest=${refs[0]}
    if [ ! -e "$S/index/$digest" ]; then   # not an index yet: make one of these images
      jq -n --argjson a "$notes" '{annotations: $a, manifests: [$ARGS.positional | to_entries[]
        | {digest: .value, platform: {os: "linux", architecture: (["amd64", "arm64"][.key])}}]}' --args "${refs[@]}" >"$S/new"
      digest=sha256:$(sha256sum "$S/new" | cut -c1-64); mv "$S/new" "$S/index/$digest"
    fi
    for n in "${tags[@]}"; do
      [ -e "$S/stays" ] && [[ "$n" =~ $(cat "$S/stays") ]] || echo "$digest" >"$(tag "$n")"
      echo "tag ${n##*/}" >>"$S/log"
    done ;;
  inspect)
    if [ -e "$S/unreadable" ] && [[ "$1" =~ $(cat "$S/unreadable") ]]; then echo "ERROR: unexpected status 503" >&2; exit 1; fi
    case $1 in *@*) d=${1#*@} ;; *) d=$(cat "$(tag "$1")" 2>/dev/null) || { echo "ERROR: $1: not found" >&2; exit 1; } ;; esac
    case "$*" in *--raw*) if [ -e "$S/other" ]; then sed 's/sha256:0*1"/sha256:9"/' "$S/index/$d"; else cat "$S/index/$d"; fi ;;
      *) echo "{\"digest\":\"$d\"}" ;; esac ;;
esac
E
cat >"$t/bin/cosign" <<'E'
#!/usr/bin/env bash
ref=${*: -1}; ref=${ref##*/}
case "$1" in sign | attest) echo "${*:1:$#-1} $ref" >>"$S/log"; exit 0 ;; esac
if [ -e "$S/unsigned" ] && [[ "$ref" == $(cat "$S/unsigned")@* ]]; then exit 1; fi
case "$*" in
  *slsaprovenance1*) echo "provenance of $ref by cosign" >>"$S/log"
    p='{buildDefinition: {externalParameters: {workflow: {ref: "refs/heads/main", repository: "https://github.com/benheise/Geophone", path: ".github/workflows/build.yml"}},
        internalParameters: {github: {runner_environment: "github-hosted"}}}}' ;;
  *spdxjson*) p='{spdxVersion: "SPDX-2.3", packages: []}' ;;
  *"--type vuln"*) p='{scanner: {}, metadata: {}}' ;;
  *) echo "verify $ref" >>"$S/log"; exit 0 ;;
esac
jq -cn "{predicate: $p}" | jq -cR '{payload: @base64}'
E
cat >"$t/bin/gh" <<'E'
#!/usr/bin/env bash
[ -n "${GH_TOKEN:-}" ] || exit 1
[ "$1" != attestation ] || echo "provenance by gh" >>"$S/log"
E
chmod +x "$t"/bin/*

n=0
fail() { echo "FAIL  $what: $*"; sed 's/^/      /' "$S/out"; exit 1; }
world() { # a registry, and the scans of both images' platforms
  n=$((n + 1)); export S=$t/world$n; mkdir -p "$S/tags" "$S/index"; cd "$S"; : >log
  local p a k=0
  for p in scans/scan sidecar-scans/sidecar-scan; do
    for a in amd64 arm64; do
      k=$((k + 1)); mkdir -p "$p-$a"; echo "$a" >"$p-$a/platform"; printf 'sha256:%064x\n' $k >"$p-$a/digest"
    done
  done
}
run() { # wanted exit code, text wanted in the output, arguments of publish.sh
  local want=$1 text=$2 got=0; shift 2
  "$root/ci/publish.sh" "$@" >out 2>&1 || got=$?
  [ "$got" = "$want" ] || fail "exit $got, wanted $want"
  [ -z "$text" ] || grep -qF -- "$text" out || fail "no \"$text\""
  echo "PASS  $what"
}
tags() { ls tags | sed 's/^ghcr.io_benheise_//' | sort | paste -sd' '; }
IMG=ghcr.io/benheise/geophone
index() { # run number; both indexes
  export RUN=$1
  zap=$IMG@$(IMAGE=$IMG "$root/ci/publish.sh" index | sed -n 's/^digest=//p')
  side=$IMG-sidecar@$(IMAGE=$IMG-sidecar SCANS=sidecar-scans "$root/ci/publish.sh" index | sed -n 's/^digest=//p')
}
export IMAGE=$IMG RUN=7
day=$(date -u +%F)
ver=$(sed -n 's/^ARG ZAP_VERSION=//p' "$root/Dockerfile")

world; what="an index of both tested platforms"
run 0 "digest=sha256:" index
[ "$(tags)" = "geophone:candidate" ] || fail "tags: $(tags)"
world; what="a platform that was not tested"
rm -r scans/scan-arm64
run 1 "no digest of a tested arm64 image" index
[ -z "$(tags)" ] || fail "tags: $(tags)"
world; what="a platform without a digest"
rm scans/scan-amd64/digest
run 1 "no digest of a tested amd64 image" index
[ -z "$(tags)" ] || fail "tags: $(tags)"

world; what="an index with an image that was not tested"; touch other
run 1 "index manifests differ from the scanned digests" index

world; what="signing"; index 7; : >log
run 0 "" sign "${zap#*@}"
{ echo "sign --yes --recursive ${zap##*/}"
  for a in amd64 arm64; do
    echo "attest --yes --type spdxjson --predicate scans/scan-$a/sbom.spdx.json geophone@$(cat "scans/scan-$a/digest")"
    echo "attest --yes --type vuln --predicate scans/scan-$a/trivy.cosign-vuln.json geophone@$(cat "scans/scan-$a/digest")"
  done; } >wanted
diff wanted log >out || fail "what was signed and attested differs"

what="both images get their tags"; : >log
run 0 "tags=latest $day sha-0123456789ab zap-$ver" promote "$zap" "$side"
[ "$(tags)" = "geophone-sidecar:$day geophone-sidecar:candidate geophone-sidecar:latest geophone-sidecar:sha-0123456789ab geophone:$day geophone:candidate geophone:latest geophone:sha-0123456789ab geophone:zap-$ver" ] || fail "tags: $(tags)"
[ "$(sort -u tags/*_geophone:*)" = "${zap#*@}" ] && [ "$(sort -u tags/*_geophone-sidecar:*)" = "${side#*@}" ] || fail "a tag is on another image"
[ -z "$(sed -n '/^tag /,$p' log | grep -v '^tag ')" ] || fail "a tag moved before both images were verified: $(paste -sd, log)"
grep -q "^provenance by gh" log && grep -q "^provenance of geophone-sidecar@.* by cosign" log || fail "the provenance was not checked in both ways"
[ -s verified/sbom-arm64.spdx.json ] && [ -s verified/sidecar/vuln-amd64.json ] || fail "the verified reports are missing"

what="an older run does not take the tags back"; cp -R tags before
index 6; cp before/* tags/; : >log
run 1 "latest is from run 7, which is newer than this one (6)" promote "$zap" "$side"
diff -r before tags >/dev/null || fail "a tag moved"
what="nor if only the sidecar is from a newer one"; rm tags/*_geophone:latest; cp -R tags without
run 1 "geophone-sidecar:latest is from run 7" promote "$zap" "$side"
diff -r without tags >/dev/null || fail "a tag moved"
for tag in geophone:latest geophone-sidecar:latest; do
  what="nor if the registry can't say what $tag is"; echo "/$tag" >unreadable
  run 1 "can't read $IMG${tag#geophone}, so a newer run may have published it: ERROR: unexpected status 503" promote "$zap" "$side"
  diff -r without tags >/dev/null || fail "a tag moved"
done
rm unreadable
what="a newer run does, on the same day"
index 8
run 0 "tags=latest" promote "$zap" "$side"
[ "$(cat tags/*_geophone:latest)" = "${zap#*@}" ] || fail "latest did not move"
what="a tag that didn't move is noticed"; index 9; echo '-sidecar:latest' >stays
run 1 "geophone-sidecar:latest resolves to" promote "$zap" "$side"

for bad in geophone geophone-sidecar; do
  world; what="no tag moves when $bad does not verify"; index 7; echo "$bad" >unsigned
  run 1 "check(s) failed" promote "$zap" "$side"
  [ "$(tags)" = "geophone-sidecar:candidate geophone:candidate" ] || fail "tags: $(tags)"
done
echo "test-publish.sh: all checks passed"

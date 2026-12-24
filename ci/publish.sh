#!/usr/bin/env bash
# Publish steps for the build workflow, kept here so they can be run against
# a test registry with the same code, and tested (ci/test-publish.sh).
#
#   ci/publish.sh index            create the index from the tested amd64 and
#                                  arm64 images ($SCANS/*-<arch>/digest),
#                                  tagged "candidate" only
#   ci/publish.sh sign DIGEST      sign the index and each platform image;
#                                  attest each platform's SBOM and vuln report
#   ci/publish.sh promote REF...   verify every IMAGE@DIGEST as a consumer
#                                  would, and only then move the tags of all
#                                  of them: latest, <YYYY-MM-DD>, sha-<commit>
#                                  and, for the ZAP image, zap-<version>.
#                                  Checks that each tag resolves to its digest
#
# Env: SHA (commit), RUN (number of the workflow run: an older run can't take
#      the tags back from a newer one), VERIFIED_DIR (default: verified; gets
#      the verified SBOMs and reports), GITHUB_OUTPUT (set by Actions; outputs
#      are also printed). For index and sign also IMAGE (registry/name, no
#      tag) and SCANS (default: scans; one directory per platform), and for
#      index SOURCE (repository URL) and DESCRIPTION (annotation).
# Test only: TEST_SIGNING_KEY and TEST_PUBLIC_KEY sign and verify with a key
# pair, without the transparency log, instead of keyless signing.
set -euo pipefail

cmd=${1:?usage: publish.sh index | sign DIGEST | promote IMAGE@DIGEST...}
shift
scans=${SCANS:-scans}
root=$(cd "$(dirname "$0")/.." && pwd)

out() { [[ -z "${GITHUB_OUTPUT:-}" ]] || echo "$1" >> "$GITHUB_OUTPUT"; echo "$1"; }
die() { echo "::error::$*" >&2; exit 1; }
digest_of() { docker buildx imagetools inspect "$1" --format '{{json .Manifest}}' | jq -r '.digest'; }
run_of() { # tag; the number of the workflow run that published it, 0 if there is no such tag yet or it doesn't say
  local index problem
  problem=$(mktemp)
  if index=$(docker buildx imagetools inspect "$1" --raw 2>"$problem"); then
    jq -r '.annotations["dev.geophone.build.run"] // 0 | tonumber' <<<"$index"
  elif grep -q ': not found$' "$problem"; then
    echo 0
  else
    die "can't read $1, so a newer run may have published it: $(<"$problem")"
  fi
}
# Sets dirs and digests: the scans of the images that were tested, one for
# each platform. Not a function that prints them: "die" would end only the
# $( ) or <( ) it runs in, and one platform would be published as if it were all.
tested_images() {
  local arch dir
  dirs=() digests=()
  for arch in amd64 arm64; do
    dir=$(find "$scans" -mindepth 1 -maxdepth 1 -type d -name "*-$arch")
    [[ -s "$dir/digest" && $(<"$dir/digest") =~ ^sha256:[0-9a-f]{64}$ ]] || die "$scans has no digest of a tested $arch image"
    dirs+=("$dir") digests+=("$(<"$dir/digest")")
  done
}

signing=()
if [[ -n "${TEST_SIGNING_KEY:-}" ]]; then
  signing=(--key "$TEST_SIGNING_KEY" --use-signing-config=false --tlog-upload=false)
  echo "publish.sh: TEST MODE, signing with $TEST_SIGNING_KEY and no transparency log" >&2
fi

case $cmd in
  index)
    : "${IMAGE:?IMAGE is required}" "${SHA:?SHA is required}" "${SOURCE:?SOURCE is required}"
    tested_images
    docker buildx imagetools create \
      --annotation "index:org.opencontainers.image.source=$SOURCE" \
      --annotation "index:org.opencontainers.image.revision=$SHA" \
      --annotation "index:org.opencontainers.image.description=${DESCRIPTION:-OWASP ZAP passive-scanning proxy on Wolfi OpenJDK (LTS)}" \
      --annotation "index:dev.geophone.build.run=${RUN:-0}" \
      --tag "$IMAGE:candidate" "${digests[@]/#/$IMAGE@}"
    digest=$(digest_of "$IMAGE:candidate")
    [[ "$digest" == sha256:* ]] || die "could not read the index digest"
    # The index must reference exactly the images that were tested and scanned.
    listed=$(docker buildx imagetools inspect "$IMAGE@$digest" --raw | jq -r '.manifests[].digest' | sort)
    [[ "$listed" == "$(printf '%s\n' "${digests[@]}" | sort)" ]] || die "index manifests differ from the scanned digests"
    out "digest=$digest"
    ;;

  sign)
    : "${IMAGE:?IMAGE is required}"
    digest=${1:?usage: publish.sh sign DIGEST}
    tested_images
    cosign sign --yes "${signing[@]}" --recursive "$IMAGE@$digest"
    for i in "${!digests[@]}"; do
      cosign attest --yes "${signing[@]}" --type spdxjson --predicate "${dirs[i]}/sbom.spdx.json" "$IMAGE@${digests[i]}"
      cosign attest --yes "${signing[@]}" --type vuln --predicate "${dirs[i]}/trivy.cosign-vuln.json" "$IMAGE@${digests[i]}"
    done
    ;;

  promote)
    [[ $# -gt 0 ]] || die "usage: publish.sh promote IMAGE@DIGEST..."
    : "${SHA:?SHA is required}"
    zapver=$(sed -n 's/^ARG ZAP_VERSION=//p' "$root/Dockerfile")
    [[ -n "$zapver" ]] || die "ZAP_VERSION not found in the Dockerfile"
    for ref in "$@"; do
      newest=$(run_of "${ref%@*}:latest")
      [[ "$newest" -le "${RUN:-$newest}" ]] || die "${ref%@*}:latest is from run $newest, which is newer than this one ($RUN); not going back"
      # The sidecar is verified without the GitHub login, as on a machine that
      # runs deploy/update.sh: cosign then checks the build provenance. So each
      # publish tests both ways in which verify-image.sh does that.
      dir=${VERIFIED_DIR:-verified} login=()
      if [[ "$ref" == *-sidecar@* ]]; then dir+=/sidecar login=(-u GH_TOKEN -u GITHUB_TOKEN); fi
      env "${login[@]}" COSIGN_KEY="${TEST_PUBLIC_KEY:-}" COSIGN_IGNORE_TLOG="${TEST_PUBLIC_KEY:+1}" \
        "$root/scripts/verify-image.sh" "$ref" "$dir"
    done
    # From here to the end takes seconds, so that hardly anyone sees one image
    # of this build next to the other of the last. deploy/update.sh waits then.
    tags=(latest "$(date -u +%F)" "sha-${SHA:0:12}")
    for ref in "$@"; do
      args=()
      for t in "${tags[@]}"; do args+=(--tag "${ref%@*}:$t"); done
      [[ "$ref" == *-sidecar@* ]] || args+=(--tag "${ref%@*}:zap-$zapver")
      docker buildx imagetools create "${args[@]}" "$ref"
    done
    for ref in "$@"; do
      check=("${tags[@]}")
      [[ "$ref" == *-sidecar@* ]] || check+=("zap-$zapver")
      for t in "${check[@]}"; do
        got=$(digest_of "${ref%@*}:$t")
        [[ "$got" == "${ref#*@}" ]] || die "${ref%@*}:$t resolves to $got, not the signed digest ${ref#*@}"
        echo "publish.sh: ${ref%@*}:$t -> $got"
      done
    done
    out "tags=${tags[*]} zap-$zapver"
    ;;

  *) die "unknown command $cmd" ;;
esac

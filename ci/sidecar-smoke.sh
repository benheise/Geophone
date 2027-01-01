#!/usr/bin/env bash
# Smoke test for geophone-sidecar next to Geophone, both run with the
# Portainer stack's hardening. Offline (SIDECAR_ONLINE=false): the target
# container (ci/target) serves the fixtures under /sc/, and the KEV and EPSS
# caches are seeded with a few entries, so nothing here needs the internet.
#
#   ci/sidecar-smoke.sh ZAP_IMAGE SIDECAR_IMAGE
#
#   READY_TIMEOUT=240   seconds to wait for ZAP to become healthy
#   GO_IMAGE, WOLFI_BASE  images to build the target with, and with a shell for
#                       the volumes (default: Chainguard's latest; CI passes
#                       the digests that ci/resolve-bases.sh verified)
set -euo pipefail

zap_image=${1:?usage: sidecar-smoke.sh ZAP_IMAGE SIDECAR_IMAGE}
image=${2:?usage: sidecar-smoke.sh ZAP_IMAGE SIDECAR_IMAGE}
ready_timeout=${READY_TIMEOUT:-240}
helper=${WOLFI_BASE:-cgr.dev/chainguard/wolfi-base:latest}
root=$(cd "$(dirname "$0")/.." && pwd)

suffix="$$-$RANDOM"
net="sc-smoke-$suffix"
target_ctr="sc-smoke-target-$suffix"
zap="sc-smoke-zap-$suffix"
side="sc-smoke-side-$suffix"
share="sc-smoke-share-$suffix"
data="sc-smoke-data-$suffix"
tmp=$(mktemp -d)
failures=0

cleanup() {
  docker rm -f "$zap" "$side" "$target_ctr" >/dev/null 2>&1 || true
  docker volume rm "$share" "$data" "$zap-home" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; failures=$((failures + 1)); }
check() { local what=$1; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }
# shellcheck disable=SC2054 # the commas are tmpfs mount options
zap_hardened=(--read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256
  --memory 2g --tmpfs /tmp:rw,nosuid,nodev,size=256m,mode=1777)
side_hardened=(--read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 384m)

port=""
pcurl() { curl -sS --noproxy '' --max-time 30 -x "http://127.0.0.1:$port" "$@"; }
api() { pcurl --cacert "$tmp/ca.crt" -H "X-ZAP-API-Key: $key" "https://zap$1"; }
in_data() { docker run --rm -u 65532 --entrypoint /bin/sh -v "$data:/d" "$helper" -c "$1"; }

wait_healthy() {
  local c=$1 deadline=$((SECONDS + ready_timeout)) s
  while (( SECONDS < deadline )); do
    s=$(docker inspect "$c" --format '{{if .State.Health}}{{.State.Health.Status}}{{end}} {{.State.Status}}' 2>/dev/null || echo "gone")
    case $s in
      "healthy running") return 0 ;;
      *exited*|*dead*|gone) return 1 ;;
    esac
    sleep 1
  done
  return 1
}

# --- image --------------------------------------------------------------------
user=$(docker image inspect "$image" --format '{{.Config.User}}')
check "sidecar image user is 65532:65532 (got '$user')" test "$user" = "65532:65532"
if docker run --rm --entrypoint /bin/sh "$image" -c true >/dev/null 2>&1; then
  fail "sidecar image contains a working /bin/sh"
else
  pass "no shell in the sidecar image"
fi
ver=$(docker run --rm "$image" version 2>&1 || true)
check "version: $ver" grep -q '^zap-sidecar ' <<<"$ver"
files=$(docker create "$image")
docker cp "$files:/usr/share/zap-sidecar" "$tmp/files" >/dev/null
docker rm -v "$files" >/dev/null
for f in technologies.json gitleaks.toml sources_data.json fingerprints.json NOTICE licenses/tephra-LICENSE licenses/can-i-take-over-xyz-LICENSE licenses/gitleaks-LICENSE licenses/cdncheck-LICENSE.md; do
  check "image carries /usr/share/zap-sidecar/$f" test -s "$tmp/files/$f"
done
check "pinned data files match data.lock" bash -c '
  while read -r name sha _; do
    case "$name" in ""|\#*) continue ;; esac
    echo "$sha  $1/$name"
  done < "$2/sidecar/data.lock" | sha256sum -c --quiet -' _ "$tmp/files" "$root"

# Fail closed: no share volume, a bad detector list.
noshare=$(docker run --rm "${side_hardened[@]}" "$image" 2>&1 || true)
check "refuses to start without ZAP's share volume" grep -q 'share volume' <<<"$noshare"
baddet=$(docker run --rm "${side_hardened[@]}" -e SIDECAR_DETECTORS=tech,nope "$image" 2>&1 || true)
check "refuses an unknown detector name" grep -q 'unknown detector "nope"' <<<"$baddet"

# --- network, target, ZAP -----------------------------------------------------
docker network create "$net" >/dev/null
docker build -q ${GO_IMAGE:+--build-arg GO_IMAGE="$GO_IMAGE"} -t zap-smoke-target "$root/ci/target" >/dev/null
docker run -d --name "$target_ctr" --network "$net" --network-alias target --network-alias tracker zap-smoke-target >/dev/null
for _ in $(seq 1 30); do
  docker logs "$target_ctr" > "$tmp/target.log" 2>&1
  grep -q '^planted-password ' "$tmp/target.log" && break
  sleep 1
done
sed -n '/BEGIN CERTIFICATE/,/END CERTIFICATE/p' "$tmp/target.log" > "$tmp/test-ca.pem"
token=$(sed -n 's/^planted-token //p' "$tmp/target.log")
password=$(sed -n 's/^planted-password //p' "$tmp/target.log")
check "target planted a GitHub token and a password" test -n "$token" -a -n "$password"
chmod 755 "$tmp"; chmod 644 "$tmp/test-ca.pem"

# The share volume takes /share's owner (65532) from the ZAP image.
if ! docker run -d --name "$zap" "${zap_hardened[@]}" --network "$net" --network-alias zap -p 127.0.0.1::8090 \
     -e ZAP_SHARE_DIR=/share -e ZAP_TLS_CA_FILE=/etc/zap/test-ca.pem \
     -v "$tmp/test-ca.pem:/etc/zap/test-ca.pem:ro" -v "$zap-home:/home/zap" -v "$share:/share" "$zap_image" >/dev/null; then
  fail "ZAP did not start"; exit 1
fi
if wait_healthy "$zap"; then pass "ZAP healthy"; else fail "ZAP not healthy"; docker logs --tail 40 "$zap"; exit 1; fi
port=$(docker port "$zap" 8090/tcp | sed -n '1s/.*://p')
docker exec "$zap" /usr/bin/zap-launcher ca > "$tmp/ca.crt"
key=$(docker exec "$zap" /usr/bin/zap-launcher api-key)
check "launcher announces the share directory" bash -c 'docker logs "$1" 2>&1 | grep -q "sharing the API key"' _ "$zap"
modes=$(docker run --rm -u 65532 --entrypoint /bin/sh -v "$share:/s:ro" "$helper" -c 'stat -c "%a %u %n" /s /s/api-key /s/zap-root-ca.crt' 2>&1)
check "share: dir 0700, key 0600, public CA 0644, all owned by 65532" bash -c \
  'grep -q "^700 65532 /s$" <<<"$1" && grep -q "^600 65532 /s/api-key$" <<<"$1" && grep -q "^644 65532 /s/zap-root-ca.crt$" <<<"$1"' _ "$modes"
check "share holds only the public CA (no private key)" bash -c \
  '! docker run --rm -u 65532 --entrypoint /bin/sh -v "$1:/s:ro" "$2" -c "grep -l PRIVATE /s/*" >/dev/null 2>&1' _ "$share" "$helper"

# --- seed the enrichment caches (offline) and start the sidecar ----------------
# Initialise the data volume from the image (owner 65532), then write a
# one-entry KEV catalog and a three-score EPSS file.
docker run --rm -v "$data:/data" "$image" version >/dev/null
cat > "$tmp/kev.json" <<'EOF'
{"catalogVersion":"smoke","count":1,"vulnerabilities":[{"cveID":"CVE-2020-11023","vendorProject":"JQuery","product":"JQuery","vulnerabilityName":"JQuery Cross-Site Scripting (XSS) Vulnerability","dateAdded":"2025-01-23","dueDate":"2025-02-13","knownRansomwareCampaignUse":"Unknown","requiredAction":"Apply mitigations per vendor instructions."}]}
EOF
printf '#model_version:smoke,score_date:2026-01-01T00:00:00Z\ncve,epss,percentile\nCVE-2020-11023,0.30,0.98\nCVE-2019-11358,0.05,0.90\n' | gzip -c > "$tmp/epss.csv.gz"
chmod 644 "$tmp/kev.json" "$tmp/epss.csv.gz"
docker run --rm -u 65532 --entrypoint /bin/sh -v "$data:/d" -v "$tmp:/src:ro" "$helper" -c \
  'mkdir -p /d/cache && cp /src/kev.json /src/epss.csv.gz /d/cache/'

start_sidecar() {
  docker run -d --name "$side" "${side_hardened[@]}" --network "$net" \
    -e SIDECAR_ONLINE=false -e SIDECAR_POLL_SECONDS=1 -e SIDECAR_ALERTS_PER_MINUTE=6000 \
    -v "$share:/share:ro" -v "$data:/data" "$image" >/dev/null
}
if ! start_sidecar; then fail "sidecar did not start"; exit 1; fi
for _ in $(seq 1 30); do
  slog=$(docker logs "$side" 2>&1)
  grep -q 'connected to ZAP' <<<"$slog" && break
  sleep 1
done
check "sidecar connected to ZAP over the verified HTTPS API" grep -q 'connected to ZAP' <<<"$slog"
check "sidecar is offline (no lookups)" grep -q 'offline' <<<"$slog"
top=$(docker top "$side" -o pid,user,args)
check "sidecar runs as UID 65532" bash -c '[[ $(awk "NR>1 && \$2 != 65532" <<<"$1" | wc -l) -eq 0 ]]' _ "$top"

# --- traffic ------------------------------------------------------------------
jwt_none=$(printf '%s' '{"alg":"none"}' | base64 | tr '+/' '-_' | tr -d '=\n').$(printf '%s' '{"sub":"x"}' | base64 | tr '+/' '-_' | tr -d '=\n').
for p in / /js/jquery-1.8.1.min.js /sc/ /sc/app.js /sc/app.js.map /sc/.git/config /sc/.env /sc/actuator/env \
         /sc/openapi.json /sc/graphql /sc/console /sc/favicon.ico; do
  pcurl -o /dev/null "http://target:8080$p" || true
done
pcurl -o /dev/null -H 'Origin: https://evil.example' -H "Authorization: Bearer $jwt_none" "http://target:8080/sc/api/me"
pcurl -o /dev/null "http://target:8080/sc/authorize?response_type=token&client_id=web&redirect_uri=https%3A%2F%2Fshop.example%2Fcb"
# What a page of "target" uses, and then sends to another site
secret() { printf '%s%s' "$1" "$(od -An -N20 -tx1 /dev/urandom | tr -d ' \n')"; }
session=$(secret s1) reset=$(secret r1) cookie=$(secret c1)
from_page=(-o /dev/null -H 'Origin: http://target:8080' -H 'Referer: http://target:8080/')
pcurl "${from_page[@]}" -H "Authorization: Bearer $session" -H "Cookie: session=$cookie" "http://target:8080/sc/api/me"
pcurl "${from_page[@]}" -H 'Content-Type: application/json' -d "{\"request\":{\"headers\":{\"authorization\":\"Bearer $session\"}}}" "http://tracker:8080/errors"
pcurl "${from_page[@]}" --data-urlencode "dl=http://target:8080/reset?lang=en&token=$reset" "http://tracker:8080/collect"
pcurl "${from_page[@]}" -G --data-urlencode "d=$(printf '[{"id":"%s"}]' "$cookie" | base64 -w0)" "http://tracker:8080/pixel"
pcurl "${from_page[@]}" -G --data-urlencode 'e={"user":{"password":"correct&hor\"se-9"}}' "http://tracker:8080/event"
pcurl --cacert "$tmp/ca.crt" -o /dev/null "https://target:8443/sc/" || true
pcurl --cacert "$tmp/ca.crt" -o /dev/null "https://target:8446/" 2>/dev/null || true   # expired: the guard refuses it

# Findings to wait for (name substrings in findings.jsonl).
want=(
  "Technology Detected: jQuery" "Technology Detected: WordPress"
  "Product Identified: jQuery" "Product Identified: WordPress"
  "Secret Exposed: GitHub Personal Access Token"
  "Git Repository Exposed" "Environment File Exposed" "Spring Boot Actuator Exposed"
  "API Specification Exposed" "GraphQL Introspection Enabled" "Werkzeug Debugger Exposed"
  "Source Map Exposed" "Source Map Referenced"
  "Cloud Storage Referenced" "Internal Hostname Referenced" "Endpoints Referenced in JavaScript"
  "Favicon Hash" "JWT Accepts No Signature (alg none)" "Internal Address in F5 BIG-IP Cookie"
  "CORS Reflects a Cross-Site Origin With Credentials" "OAuth Implicit Flow"
  "Access Token Sent to Another Site" "Session Cookie Sent to Another Site"
  "Page Address With a Credential Sent to Another Site" "Password Sent to Another Site"
  "Site Certificate Expires Within 7 Days" "Site Certificate Failed Verification"
  "Known Exploited Vulnerability (CISA KEV)"
)
deadline=$((SECONDS + 120))
while (( SECONDS < deadline )); do
  in_data 'cat /d/findings.jsonl 2>/dev/null' > "$tmp/findings.jsonl" || true
  missing=0
  for n in "${want[@]}"; do grep -qF "\"name\":\"$n" "$tmp/findings.jsonl" || missing=$((missing + 1)); done
  (( missing == 0 )) && break
  sleep 3
done
for n in "${want[@]}"; do
  check "finding: $n" grep -qF "\"name\":\"$n" "$tmp/findings.jsonl"
done
f() { jq -c --arg n "$1" 'select(.name | startswith($n))' "$tmp/findings.jsonl" | sed -n 1p; }
check "jQuery has its Tephra ID and version" bash -c 'jq -e ".data.product == \"jquery\" and .data.version == \"1.8.1\"" <<<"$1" >/dev/null' _ "$(f 'Product Identified: jQuery')"
check "BIG-IP cookie decoded to 10.1.1.100:80" bash -c 'jq -e ".data.member == \"10.1.1.100:80\"" <<<"$1" >/dev/null' _ "$(f 'Internal Address in F5')"
check "JS endpoints include the templated path /api/orders/{var}/lines" bash -c 'jq -e ".data.endpoints | index(\"/api/orders/{var}/lines\")" <<<"$1" >/dev/null' _ "$(f 'Endpoints Referenced')"
check "KEV finding names CVE-2020-11023 (from ZAP's Retire.js alert)" bash -c 'jq -e ".evidence | contains(\"CVE-2020-11023\")" <<<"$1" >/dev/null' _ "$(f 'Known Exploited')"
check "TLS finding is for target:8443" bash -c 'jq -e ".host == \"https://target:8443\"" <<<"$1" >/dev/null' _ "$(f 'Site Certificate Expires')"
check "secret finding is High with an HMAC fingerprint" bash -c 'jq -e ".risk == \"High\" and (.data.fingerprint | length) == 16" <<<"$1" >/dev/null' _ "$(f 'Secret Exposed: GitHub')"
check "planted token never written to findings.jsonl" bash -c '! grep -qF "$1" "$2"' _ "$token" "$tmp/findings.jsonl"
check "planted .env password never written to findings.jsonl" bash -c '! grep -qF "$1" "$2"' _ "$password" "$tmp/findings.jsonl"
check "the leaks are about requests to the other site" bash -c '[[ $(jq -r "select(.detector == \"leaks\") | .host + \" \" + .data.page" "$1" | sort -u) == "http://tracker:8080 target" ]]' _ "$tmp/findings.jsonl"
check "nor are the page's token and cookie, the token in its address and the password, not even escaped or in base64" \
  python3 "$root/ci/reveals.py" "$tmp/findings.jsonl" "$session" "$cookie" "$reset" correct 'se-9' "$token" "$password"
check "no Technology finding without a message ID" bash -c '! jq -e "select(.message_id == null or .message_id == 0)" "$1" >/dev/null' _ "$tmp/findings.jsonl"

# --- in ZAP -------------------------------------------------------------------
deadline=$((SECONDS + 60))
while (( SECONDS < deadline )); do
  api '/JSON/alert/view/alerts/?start=0&count=5000' > "$tmp/alerts.json" || true
  [[ $(jq '[.alerts[] | select(.name | startswith("Sidecar: "))] | length' "$tmp/alerts.json" 2>/dev/null || echo 0) -ge ${#want[@]} ]] && break
  sleep 3
done
raised=$(jq '[.alerts[] | select(.name | startswith("Sidecar: "))] | length' "$tmp/alerts.json")
check "$raised sidecar alerts raised in ZAP (at least ${#want[@]})" test "$raised" -ge "${#want[@]}"
check "sidecar alerts carry ZAP's API plugin ID (-1)" bash -c '[[ $(jq "[.alerts[] | select(.name | startswith(\"Sidecar: \")) | select(.pluginId != \"-1\")] | length" "$1") -eq 0 ]]' _ "$tmp/alerts.json"
check "secret alert in ZAP is High with redacted evidence" bash -c \
  'jq -e ".alerts[] | select(.name == \"Sidecar: Secret Exposed: GitHub Personal Access Token\") | select(.risk == \"High\" and (.evidence | startswith(\"ghp_******\")))" "$1" >/dev/null' _ "$tmp/alerts.json"
check "planted token never sent to ZAP's alerts" bash -c '! grep -qF "$1" "$2"' _ "$token" "$tmp/alerts.json"
check "leaked token alert in ZAP is Medium with redacted evidence" bash -c \
  'jq -e --arg e "${2:0:4}******" ".alerts[] | select(.name == \"Sidecar: Access Token Sent to Another Site\") | select(.risk == \"Medium\" and (.evidence | startswith(\$e)))" "$1" >/dev/null' _ "$tmp/alerts.json" "$session"
check "Werkzeug alert in ZAP is High" bash -c 'jq -e ".alerts[] | select(.name == \"Sidecar: Werkzeug Debugger Exposed\" and .risk == \"High\")" "$1" >/dev/null' _ "$tmp/alerts.json"

# --- health, restart persistence ----------------------------------------------
check "sidecar healthy (the image's own healthcheck)" wait_healthy "$side"
in_data 'ls -l /d' > "$tmp/data.ls"
check "data volume holds state, findings, dedupe set and HMAC key (0600)" bash -c \
  'grep -q "state.json" "$1" && grep -q "findings.jsonl" "$1" && grep -q "seen-" "$1" && grep -qE "^-rw------- .* hmac.key$" "$1"' _ "$tmp/data.ls"
last_read() { in_data 'cat /d/state.json' | jq -r .last_message_id; }
findings() { in_data 'cat /d/findings.jsonl' | wc -l; }
last=$(last_read)
before=$(findings)
docker restart -t 20 "$side" >/dev/null
pcurl -o /dev/null "http://target:8080/sc/.git/config"
for _ in $(seq 1 60); do
  now=$(last_read)
  (( now > last )) && break
  sleep 0.5
done
check "after a restart, the sidecar reads on (message $last -> $now)" test "$now" -gt "$last"
after=$(findings)
check "after a restart, nothing is reported twice ($before -> $after lines)" test "$after" -eq "$before"

# --- scan-har -----------------------------------------------------------------
har_ids=$(api '/JSON/core/view/messages/?baseurl=http://target:8080/sc/.git/config' | jq -r '[.messages[].id] | join(",")')
api "/OTHER/core/other/messagesHarById/?ids=$har_ids" > "$tmp/git.har"
chmod 644 "$tmp/git.har"
scan=$(docker run --rm "${side_hardened[@]}" -e SIDECAR_ONLINE=false -v "$tmp/git.har:/in.har:ro" "$image" scan-har /in.har 2>/dev/null || true)
check "scan-har finds the exposed .git/config in an exported HAR" grep -q '"name":"Git Repository Exposed"' <<<"$scan"

echo
if (( failures )); then echo "sidecar-smoke: $failures check(s) failed"; docker logs --tail 40 "$side" 2>&1 || true; exit 1; fi
echo "sidecar-smoke: all checks passed"

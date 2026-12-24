# shellcheck shell=bash
# The world that the tests of deploy/update.sh run in, with stand-ins for
# docker, cosign, curl and verify-image.sh: no containers, no network. Sourced
# by ci/test-update.sh and ci/test-update-check.sh.
root=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir "$t/bin" "$t/dir"
export PAGE_WAIT_SECONDS=1 T=$t GEOPHONE_DIR=$t/dir PATH="$t/bin:$PATH"

# The world. Builds have one-letter names; a build's digest is its letter in
# hexadecimal. Files in $t say how things stand:
#   builds    what the registry has: "name built commit sidecar-built sidecar-commit"
#   latest    the name of the newest one
#   side      exists: names the sidecar image's build, if not the newest one
#   broken    builds that fail after a switch: "name crashing|nopage|norun"
#             (norun: the image's program can't be run)
#   unsigned  builds that don't verify, by name
#   states    what the health of a container is at the next looks, before
#             it settles, one "state restart-count" to a line
#   offline   exists: no page loads, with or without the proxy
#   upfails   exists: "docker compose up" fails before it creates a container,
#             with these words
#   porttaken exists: Docker creates the containers, but can't start them
#   half      exists: a container that an "up" cut short left behind keeps the
#             sidecar from starting under its name. If it holds anything, Docker
#             refuses the sidecar with these words, and the one before still runs
#   noregistry  exists: the registry gives no answer
#   clock     by how many hours the registry is ahead of this machine
#   replaced  exists: containers that the installer has stopped and renamed
#   badconfig exists: what compose says about a mistake in its files
#   die       exists: update.sh is killed after the next "up", or during the
#             next "docker restart", which leaves the containers stopped. If it
#             holds anything, after the "up" that follows
#   term      exists: update.sh is told to stop during the next "up"
#   log       what was done: up, down, pull, rm, verify, ping, cp, restart
#   notified  the notifications
#   running   the containers' images; started how Docker fared with them, and
#             sidecar-started, if it exists, with the sidecar
#   volume    what ZAP's volume has of the keys. An "up" without one makes them,
#             and every start writes the certificate that ZAP uses into it
#   own-ca    exists: the root CA that ZAP uses in place of the one in there
#   env       the variables of ZAP's container
#   lock      exists: until the proxy is looked at while no update.sh has the lock
#   cpfails   exists: "docker cp" fails with these words
#   says      exists: what the health checks answer, as a line of JSON
#   justnow   exists: the line comes back as soon as someone asks for a page
#             without the proxy
#   notold    exists: notifications don't get through
#   lost      exists: the next "up" loses the volume
#   keyslater exists: ZAP makes its keys while someone waits for its health
#   nodocker  exists: Docker's service gives no answer
cat >"$t/bin/docker" <<'S'
#!/usr/bin/env bash
name() { [ -z "$1" ] || printf "\\x${1: -2}"; }   # of a digest or reference
running() { name "$(sed -n 's/^GEOPHONE_IMAGE=//p' "$T/dir/.env")"; }
started() { if [ "$1" = s ] && [ -e "$T/sidecar-started" ]; then cat "$T/sidecar-started"; else cat "$T/started"; fi; }
is() { grep -qx "$(running) $1" "$T/broken" 2>/dev/null; }
start() {
  if [ -e "$T/own-ca" ]; then cat "$T/own-ca"; else cat "$T/volume/ca/zap-root-ca.pem"; fi 2>/dev/null |
    sed '/END CERT/q' >"$T/crt"
  if [ -s "$T/crt" ]; then mkdir -p "$T/volume/ca"; mv "$T/crt" "$T/volume/ca/zap-root-ca.crt"; else rm "$T/crt"; fi
}
case "$*" in
  "inspect -f {{.Config.Image}} "*)
    c=z; [ "${*: -1}" = zap ] || c=s
    i=$(sed -n "s/^$c //p" "$T/running" 2>/dev/null); [ -n "$i" ] || { echo; exit 1; }   # Docker does print a line
    echo "$i $(started $c)" ;;
  "inspect -f {{.State.Running}} "*)
    c=z; [ "${*: -1}" = zap ] || c=s
    if grep -q "^$c " "$T/running" 2>/dev/null && grep -q running "$T/started"; then echo true; else echo false; fi ;;
  "inspect -f {{.RestartCount}}"*) cat "$T/restarts" ;;
  "inspect zap-replaced" | "inspect zap-sidecar-replaced") [ -e "$T/replaced" ] || exit 1 ;;
  version) [ ! -e "$T/nodocker" ] || { echo "Cannot connect to the Docker daemon" >&2; exit 1; } ;;
  "inspect zap") grep -q '^z ' "$T/running" 2>/dev/null || exit 1 ;;
  "inspect -f {{with .State.Health}}"*) [ ! -e "$T/says" ] || { cat "$T/says"; exit; }; printf '%s\n' '"unhealthy: a minute ago\n"' '"healthy: queue 0\nmore\n"' "" ;;
  "inspect -f {{range .Config.Env}}"*) cat "$T/env" 2>/dev/null ;;
  "exec zap zap-launcher ca")
    [ ! -e "$T/lock" ] || flock -n "$T/dir/.update.lock" rm "$T/lock" || true
    cat "$T/volume/ca/zap-root-ca.crt" ;;
  "cp - zap:/home/zap") [ ! -e "$T/cpfails" ] || { cat "$T/cpfails" >&2; exit 1; }; tee "$T/tar" | tar -x --no-same-owner -C "$T/volume" ;;
  "cp zap"*:/home/zap/*" -")
    [ ! -e "$T/cpfails" ] || { cat "$T/cpfails" >&2; exit 1; }
    f=${2#*:/home/zap/}; echo "cp ${2%%:*}" >>"$T/log"
    [ -e "$T/volume/$f" ] || { echo "Error response from daemon: Could not find the file /home/zap/$f in container zap" >&2; exit 1; }
    tar -c -C "$T/volume" "$f" ;;
  "restart "*) shift; echo "restart $*" >>"$T/log"
    [ ! -e "$T/die" ] || { rm "$T/die"; echo "exited 0 " >"$T/started"; kill -KILL "$(cat "$T/pid")"; exit; }
    start; echo "running 0 " >"$T/started" ;;
  inspect*) # health
    [ -s "$T/running" ] || { echo; exit 1; }
    [ ! -e "$T/keyslater" ] || { rm "$T/keyslater"; "$T/keys"; start; }
    st=healthy k=$(cat "$T/restarts"); ! is crashing || { st=restarting; k=$((k + 1)); }
    ! grep -qE 'created|exited' "$T/started" || st=$(cut -d' ' -f1 "$T/started")
    if [ -s "$T/states" ]; then read -r st k <"$T/states"; sed -i 1d "$T/states"; fi
    echo "$k" >"$T/restarts"; echo "$st" ;;
  "port zap") echo "8090/tcp -> 0.0.0.0:8090" ;;
  compose*config*) [ ! -e "$T/badconfig" ] || { cat "$T/badconfig" >&2; exit 1; } ;;
  compose*logs*) echo "zap  | egress guard: visited.example: certificate verification failed" ;;
  compose*up*)
    [ ! -e "$T/upfails" ] || { echo "Error response from daemon: $(cat "$T/upfails")" >&2; exit 1; }
    before=$(grep '^s ' "$T/running" 2>/dev/null)
    { sed -n 's/^GEOPHONE_IMAGE=/z /p; s/^GEOPHONE_SIDECAR_IMAGE=/s /p' "$T/dir/.env"; } >"$T/running"
    if [ -e "$T/half" ]; then sed -i '/^s /d' "$T/running"; [ ! -s "$T/half" ] || echo "$before" >>"$T/running"; fi
    echo "up $(running)" >>"$T/log"
    [ ! -e "$T/lost" ] || rm -r "$T/lost" "$T/volume"
    [ -e "$T/volume" ] || "$T/keys"
    start
    [ ! -e "$T/term" ] || { rm "$T/term"; kill -TERM "$(cat "$T/pid")"; }
    echo "running 0 " >"$T/started"
    ! is norun || echo 'created 127 exec: "/usr/bin/zap-launcher": no such file or directory' >"$T/started"
    [ ! -e "$T/porttaken" ] || echo "created 128 failed to bind host port 0.0.0.0:8090/tcp: address already in use" >"$T/started"
    if grep -q created "$T/started"; then cut -d' ' -f3- "$T/started" >&2; exit 1; fi
    [ ! -s "$T/half" ] || { cat "$T/half" >&2; exit 1; }
    if [ -s "$T/die" ]; then rm "$T/die"; touch "$T/die"; elif [ -e "$T/die" ]; then rm "$T/die"; kill -KILL "$(cat "$T/pid")"; fi ;;
  compose*down*) echo down >>"$T/log"; : >"$T/running"; rm -f "$T/half" ;;
  compose*" rm --stop --force sidecar") echo "clear sidecar" >>"$T/log"; rm "$T/half" ;;
  "buildx imagetools inspect"*Manifest*)
    [ ! -e "$T/noregistry" ] || { echo "ERROR: 503" >&2; exit 1; }
    read -r n _ <"$T/latest"
    case "$4" in *-sidecar:latest) [ ! -e "$T/side" ] || n=$(cat "$T/side") ;; esac
    printf '{"digest":"sha256:%064x"}' "'$n" ;;
  "buildx imagetools inspect"*)
    read -r _ at rev sat srev < <(grep "^$(name "$4") " "$T/builds" | tail -1)
    case "$4" in *-sidecar@*) at=$sat rev=$srev ;; esac
    printf '{"created":"%s","config":{"Labels":{"org.opencontainers.image.revision":"%040d"}}}' "$(date -u -d "@$at" +%FT%TZ)" "$rev" |
      jq '{"linux/amd64": ., "linux/arm64": .}' ;;
  pull*) echo "pull $(name "${*: -1}")" >>"$T/log" ;;
  "image rm "*) echo "rm $(name "$3")" >>"$T/log" ;;
  "rm -f zap-sidecar") echo "rm sidecar" >>"$T/log"; sed -i '/^s /d' "$T/running" ;;
esac
S
cat >"$t/bin/curl" <<'S'
#!/usr/bin/env bash
case "$*" in
  *notify.test*) [ ! -e "$T/notold" ] || exit 7; while [ "$1" != --data-binary ]; do shift; done; printf '%s\n' "$2" >>"$T/notified" ;;
  *ghcr.io/v2/*) [ ! -e "$T/clock" ] || printf 'HTTP/2 401\r\ndate: %s\r\n\r\n' "$(LC_ALL=C date -u -d "+$(cat "$T/clock") hours" '+%a, %d %b %Y %T GMT')" ;;
  *hc.test*) case "$*" in */fail) echo "ping fail" ;; *) echo "ping" ;; esac >>"$T/log" ;;
  *page.test*)
    now=$(sed -n 's/^GEOPHONE_IMAGE=//p' "$T/dir/.env")
    case "$*" in *" -x "*) ;; *) [ ! -e "$T/justnow" ] || rm "$T/justnow" "$T/offline"; [ ! -e "$T/offline" ] || exit 7; exit 0 ;; esac
    if [ -e "$T/offline" ] || grep -qx "$(printf "\\x${now: -2}") nopage" "$T/broken" 2>/dev/null; then echo 502; else echo 200; fi ;;
  *) exit 22 ;;
esac
S
cat >"$t/keys" <<'S'
#!/usr/bin/env bash
mkdir -p "$T/volume/ca"
pem() { printf -- '-----BEGIN %s-----\n%s\n-----END %s-----\n' "$1" "$(date "+$1 %N" | base64)" "$1"; }
{ pem CERTIFICATE; pem "PRIVATE KEY"; } >"$T/volume/ca/zap-root-ca.pem"
date +a-key-made-at-%s-%N >"$T/volume/api-key"
S
printf '#!/bin/sh\n' >"$t/bin/cosign"
printf '#!/bin/sh\n' >"$t/bin/sleep"
cat >"$t/dir/verify-image.sh" <<'S'
#!/usr/bin/env bash
n=$(printf "\\x${1: -2}"); echo "verify $n" >>"$T/log"
[ -z "${SKIP_PROVENANCE:-}${COSIGN_KEY:-}${WORKFLOW_REF:-}" ] || { echo "the caller's settings came through"; exit 1; }
! grep -qx "$n" "$T/unsigned" 2>/dev/null || { echo "FAIL cosign signature"; exit 1; }
S
chmod +x "$t"/bin/* "$t/dir/verify-image.sh" "$t/keys"
echo 0 >"$t/restarts"
touch "$t/dir/docker-compose.yml"
cat >"$t/dir/.env" <<'E'
CHECK_URLS="https://page.test/ https://page.test/two"   # quoted, as compose allows
NOTIFY_URL='https://notify.test/a&b'
HEALTHCHECK_URL=https://hc.test/id # and with a comment
E

n=0
fail() { echo "FAIL  $1"; sed 's/^/      /' "$t/out"; exit 1; }
expect() { # what, wanted exit code, wanted output (regex), wanted running build, args...
  local what=$1 rc=$2 re=$3 run=$4 got=0 now; shift 4
  : >"$t/log"
  # The pid file is for the stand-in that kills update.sh; exec keeps the pid
  # shellcheck disable=SC2016
  { timeout 60 bash -c 'echo $$ >"$T/pid"; exec "$0" "$@"' "$root/deploy/update.sh" "$@" >"$t/out" 2>&1 || got=$?; } 2>/dev/null
  now=$(sed -n 's/^GEOPHONE_IMAGE=//p' "$t/dir/.env")
  [ -z "$now" ] || now=$(printf "\\x${now: -2}")
  if [ "$got" != "$rc" ] || { [ -n "$re" ] && ! grep -Eq "$re" "$t/out"; } || [ "$now" != "$run" ]; then fail "$what (exit $got, running '$now')"; fi
  n=$((n + 1)); echo "PASS  $what"
}
did() { grep -qx "$1" "$t/log" || fail "$2: no \"$1\" in: $(paste -sd, "$t/log")"; }
didnt() { ! grep -qx "$1" "$t/log" || fail "$2: \"$1\" in: $(paste -sd, "$t/log")"; }
ago() { echo $(($(date +%s) - $1 * 3600)); }   # hours
built() { # name age-hours commit [sidecar-commit [sidecar-age]]; CI builds the sidecar after ZAP
  echo "$1 $(ago "$2") $3 $(ago "${5:-$(($2 - 1))}") ${4:-$3}" >>"$t/builds"
}
latest() { built "$@"; echo "$1" >"$t/latest"; }
pair() { printf 'ghcr.io/benheise/geophone@sha256:%064x ghcr.io/benheise/geophone-sidecar@sha256:%064x\n' "'$1" "'$1"; }   # build
hours_pass() { awk -v s="$(awk "BEGIN {print int($1 * 3600)}")" '/^SEEN=/ { $3 -= s } 1' "$t/dir/.state" >"$t/s" && cp "$t/s" "$t/dir/.state"; }
fresh() { # build age-hours commit: a machine where it was just installed
  rm -f "$t/dir/.state" "$t/broken" "$t/side"; latest "$@"
  MIN_RELEASE_AGE_HOURS=0 expect "a new machine with $1" 0 "healthy on" "$1"
}

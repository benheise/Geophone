#!/usr/bin/env bash
# Tests for deploy/update.sh, with stand-ins for docker, cosign, curl and
# verify-image.sh: no containers, no network. Run by the Lint job.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir "$t/bin" "$t/dir"
export PAGE_WAIT_SECONDS=1 T=$t GEOPHONE_DIR=$t/dir PATH="$t/bin:$PATH"

# The world. Builds have one-letter names; a build's digest is its letter in
# hexadecimal. Files in $t say how things stand:
#   latest    the newest build: "name age-hours commit [sidecar-commit [sidecar-age]]";
#             builds holds the same for all that were newest once
#   broken    builds that fail after a switch: "name unhealthy|crashing|nopage"
#   unsigned  builds that don't verify, by name
#   states    what the health of a container is at the next looks, before
#             it settles, one "state restart-count" to a line
#   offline   exists: no page loads, with or without the proxy
#   upfails   exists: "docker compose up" fails
#   die       exists: update.sh is killed after the next "up"; if it holds
#             anything, after the one that follows
#   log       what was done: up, pull, rm, verify, ping
#   notified  the notifications
cat >"$t/bin/docker" <<'S'
#!/usr/bin/env bash
name() { [ -z "$1" ] || printf "\\x${1: -2}"; }   # of a digest or reference
running() { name "$(sed -n 's/^GEOPHONE_IMAGE=//p' "$T/dir/.env")"; }
is() { grep -qx "$(running) $1" "$T/broken" 2>/dev/null; }
case "$*" in
  "inspect -f {{.Config.Image}} zap") sed -n 's/^z //p' "$T/running" ;;
  "inspect -f {{.Config.Image}} zap-sidecar") sed -n 's/^s //p' "$T/running" ;;
  "inspect -f {{.RestartCount}}"*) cat "$T/restarts" ;;
  inspect*) # health
    st=healthy k=$(cat "$T/restarts"); ! is crashing || { st=restarting; k=$((k + 1)); }; ! is unhealthy || st=exited
    if [ -s "$T/states" ]; then read -r st k <"$T/states"; sed -i 1d "$T/states"; fi
    echo "$k" >"$T/restarts"; echo "$st" ;;
  "port zap") echo "8090/tcp -> 0.0.0.0:8090" ;;
  "exec zap zap-launcher ca") echo CA ;;
  compose*config*) [ ! -e "$T/badconfig" ] || { echo "yaml: line 3: mistake" >&2; exit 1; } ;;
  compose*logs*) echo "zap  | egress guard: visited.example: certificate verification failed" ;;
  compose*up*)
    [ ! -e "$T/upfails" ] || { echo "Error response from daemon: no such directory" >&2; exit 1; }
    { sed -n 's/^GEOPHONE_IMAGE=/z /p; s/^GEOPHONE_SIDECAR_IMAGE=/s /p' "$T/dir/.env"; } >"$T/running"
    echo "up $(running)" >>"$T/log"
    if [ -s "$T/die" ]; then rm "$T/die"; touch "$T/die"; elif [ -e "$T/die" ]; then rm "$T/die"; kill -KILL "$(cat "$T/pid")"; fi ;;
  "buildx imagetools inspect"*Manifest*) read -r n _ <"$T/latest"; printf '{"digest":"sha256:%064x"}' "'$n" ;;
  "buildx imagetools inspect"*)
    read -r _ age rev srev sage < <(grep "^$(name "$4") " "$T/builds" | tail -1)
    case "$4" in *-sidecar@*) rev=${srev:-$rev} age=${sage:-$((age - 1))} ;; esac   # built after ZAP, as in CI
    printf '{"created":"%s","config":{"Labels":{"org.opencontainers.image.revision":"%040d"}}}' "$(date -u -d "-$age hours" +%FT%TZ)" "$rev" |
      jq '{"linux/amd64": ., "linux/arm64": .}' ;;
  pull*) echo "pull $(name "${*: -1}")" >>"$T/log" ;;
  "image rm "*) echo "rm $(name "$3")" >>"$T/log" ;;
  "rm -f zap-sidecar") echo "rm sidecar" >>"$T/log"; sed -i '/^s /d' "$T/running" ;;
esac
S
cat >"$t/bin/curl" <<'S'
#!/usr/bin/env bash
case "$*" in
  *notify.test*) while [ "$1" != --data-binary ]; do shift; done; printf '%s\n' "$2" >>"$T/notified" ;;
  *hc.test*) case "$*" in */fail) echo "ping fail" ;; *) echo "ping" ;; esac >>"$T/log" ;;
  *page.test*)
    now=$(sed -n 's/^GEOPHONE_IMAGE=//p' "$T/dir/.env")
    case "$*" in *" -x "*) ;; *) [ ! -e "$T/offline" ] || exit 7; exit 0 ;; esac
    if [ -e "$T/offline" ] || grep -qx "$(printf "\\x${now: -2}") nopage" "$T/broken" 2>/dev/null; then echo 502; else echo 200; fi ;;
  *) exit 22 ;;
esac
S
printf '#!/bin/sh\n' >"$t/bin/cosign"
printf '#!/bin/sh\n' >"$t/bin/sleep"
cat >"$t/dir/verify-image.sh" <<'S'
#!/usr/bin/env bash
n=$(printf "\\x${1: -2}"); echo "verify $n" >>"$T/log"
[ -z "${SKIP_PROVENANCE:-}${COSIGN_KEY:-}${WORKFLOW_REF:-}" ] || { echo "the caller's settings came through"; exit 1; }
! grep -qx "$n" "$T/unsigned" 2>/dev/null || { echo "FAIL cosign signature"; exit 1; }
S
chmod +x "$t"/bin/* "$t/dir/verify-image.sh"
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
  { bash -c 'echo $$ >"$T/pid"; exec "$0" "$@"' "$root/deploy/update.sh" "$@" >"$t/out" 2>&1 || got=$?; } 2>/dev/null
  now=$(sed -n 's/^GEOPHONE_IMAGE=//p' "$t/dir/.env")
  [ -z "$now" ] || now=$(printf "\\x${now: -2}")
  if [ "$got" != "$rc" ] || { [ -n "$re" ] && ! grep -Eq "$re" "$t/out"; } || [ "$now" != "$run" ]; then fail "$what (exit $got, running '$now')"; fi
  n=$((n + 1)); echo "PASS  $what"
}
did() { grep -qx "$1" "$t/log" || fail "$2: no \"$1\" in: $(paste -sd, "$t/log")"; }
didnt() { ! grep -qx "$1" "$t/log" || fail "$2: \"$1\" in: $(paste -sd, "$t/log")"; }
latest() { echo "$*" >"$t/latest"; echo "$*" >>"$t/builds"; }
hours_pass() { awk -v s="$(awk "BEGIN {print int($1 * 3600)}")" '/^SEEN=/ { $3 -= s } 1' "$t/dir/.state" >"$t/s" && cp "$t/s" "$t/dir/.state"; }

# ---- waiting ----
latest a 100 1;   expect "a new build waits, also on a first install" 0 "installed 48 h after" ""
                  did "verify a" "it is verified when first seen"; did ping "a run with nothing to do is a good one"
hours_pass 40;    expect "it still waits after 40 hours" 0 "first seen here 40 h ago" ""
                  didnt "verify a" "nothing is installed, so nothing is verified"
hours_pass 7.4;   expect "first install, in the third night" 0 "healthy on" a   # the timer is up to 30 minutes late
                  did "verify a" "and verified again before it is installed"
                  expect "up to date" 0 "up to date" a
                  didnt "verify a" "what runs already is not verified again"
latest b 60 2;    expect "--check changes nothing" 0 "first seen here 0 h ago" a --check
grep -q '^SEEN=' "$t/dir/.state" && fail "--check started the wait"
                  expect "a new build waits, whatever its age" 0 "installed 48 h after" a
export MIN_RELEASE_AGE_HOURS=0
latest b 60 2 1;  expect "images from two commits wait" 0 "not from the same build" a
                  expect "--pull says that it downloaded nothing" 1 "nothing downloaded" a --pull
latest b 60 2 2 40
                  expect "images from two builds of a commit wait" 0 "not from the same build" a
latest b 60 2;    echo b >"$t/unsigned"; sed -i '/^SEEN=/d' "$t/dir/.state"
                  expect "an image that does not verify stops the run" 1 "did not verify" a
                  did "ping fail" "a failed run"
                  expect "the notification says why" 0 "" a --notify-failure
grep -q "failed: ghcr.io/.* did not verify" "$t/notified" || fail "the notification: $(cat "$t/notified")"
rm "$t/unsigned"; touch "$t/offline"
                  expect "no update while this machine is offline" 1 "a network problem" a
rm "$t/offline";  touch "$t/badconfig"
                  expect "a mistake in the compose files shows before anything stops" 1 "line 3: mistake" a
                  didnt "up b" "nothing is started"
rm "$t/badconfig"; touch "$t/upfails"
                  expect "a switch that never happened is not a success" 1 "did not start the zap container" a
rm "$t/upfails"
# The proxy before the switch; then a slow start, and a sidecar that has
# restarted often by the time ZAP is ready for it
printf '%s\n' "healthy 0" "restarting 5" "restarting 9" "starting 11" "healthy 12" "restarting 13" >"$t/states"
SKIP_PROVENANCE=1 expect "nor the build's fault: it is tried again" 0 "healthy on" b
grep -q "updated:" "$t/notified" || fail "no notification"
didnt "rm a" "the previous pair stays for a rollback"

# ---- builds that fail ----
latest c 55 3;    echo "c nopage" >"$t/broken"
                  expect "a build that loads no page is rolled back" 1 "going back to" b
                  did "rm c" "its images are removed"; didnt "rm a" "the pair before this one stays"
: >"$t/notified"; expect "the notification" 0 "" b --notify-failure
grep -q "c.*loads no page" <(tr -d '\n' <"$t/notified") || grep -q "failed after the switch: the proxy is healthy but loads no page" "$t/notified" || fail "it doesn't say why"
! grep -q visited.example "$t/notified" || fail "it names a site from the proxy's log"
                  expect "and not tried again" 0 "failed here before" b
latest d 54 4;    echo "d crashing" >"$t/broken"
                  expect "a build that keeps restarting is rolled back" 1 "restarting over and over" b
latest c 55 3;    expect "the one before it is not forgotten" 0 "failed here before" b
latest e 53 5;    touch "$t/die"
                  expect "a run killed after the switch" 137 "updating" e
touch "$t/offline"
                  expect "finished while offline, it goes back without blame" 1 "not to blame" b
rm "$t/offline";  touch "$t/die"
                  expect "so the build is tried again (and killed again)" 137 "updating" e
                  expect "and finished by the next run" 0 "cut short" e
didnt "rm b" "the previous pair stays"; did "rm a" "the one before it goes"
latest f 52 6;    echo "f crashing" >"$t/broken"; echo once more >"$t/die"
                  expect "a run killed on the way back from a bad build" 137 "going back to" e
                  expect "goes on with that" 1 "going back from it was cut short" e
                  didnt "up f" "the bad build is not started again"
latest a 100 1;   expect "an older build is refused" 1 "refusing to go back" e
latest g 51 7;    echo "e nopage" >"$t/broken"
                  expect "a proxy that loads no page here gets the new build" 0 "although this machine can reach" g
                  expect "--rollback to a pair that fails" 1 "after going back: healthy" g --rollback
rm "$t/broken"
                  expect "--rollback" 0 "rolling back" e --rollback
                  expect "a build rolled back from stays off" 0 "you rolled back" e
(flock 9; touch "$t/locked"; while [ -e "$t/locked" ]; do /bin/sleep 0.1; done) 9>"$t/dir/.update.lock" &
until [ -e "$t/locked" ]; do /bin/sleep 0.1; done
                  expect "one run at a time" 0 "another update.sh is running" e
rm "$t/locked"; wait

# ---- a pipeline that has stopped ----
: >"$t/notified"; latest h 600 8
ALLOW_DOWNGRADE=1 expect "ALLOW_DOWNGRADE, and the stale-build warning" 0 "pipeline has stopped" h
                  expect "the warning comes every night" 0 "pipeline has stopped" h
[ "$(grep -c "pipeline has stopped" "$t/notified")" = 1 ] || fail "but the notification once a week"

# ---- the sidecar switched off and on ----
export MIN_RELEASE_AGE_HOURS=48
GEOPHONE_SIDECAR=0 expect "turning the sidecar off needs no new build" 0 "sidecar is turned off" h
grep -q '^COMPOSE_PROFILES=' "$t/dir/.env" && fail "the sidecar's profile is still on"
did "rm sidecar" "its container is removed"
                  expect "nor does turning it on" 0 "healthy on" h
grep -q '^s ' "$t/running" || fail "the sidecar does not run"
grep -q "^PREVIOUS=[^ ]*$(printf '%064x' "'e") " "$t/dir/.state" || fail "the build before is no longer the one to go back to"
didnt "rm e" "its images stay"
cp "$t/dir/.state" "$t/state"; sed -i 's/^PREVIOUS=.*/PREVIOUS=/' "$t/dir/.state"; sed -n 's/^CURRENT=/PREVIOUS=/p' "$t/state" >>"$t/dir/.state"; sed -i '/^PREVIOUS=$/d' "$t/dir/.state"
                  expect "--rollback goes nowhere if that is the same build" 1 "no previous build" h --rollback
grep -q "^SKIP=.*$(printf '%064x' "'h")" "$t/dir/.state" && fail "and the build that runs is not marked as bad"
cp "$t/state" "$t/dir/.state"

# ---- settings ----
GEOPHONE_SIDECAR=2 expect "bad settings are refused" 1 "must be 1 or 0" h
CHECK_URLS="https://page.test/\${b" expect "a \$ that compose would trip over, too" 1 "write \\$ as %24" h
: >"$t/notified"; CHECK_URLS=nonsense expect "the notifier works although another setting is wrong" 0 "" h --notify-failure
grep -q "CHECK_URLS" "$t/notified" || fail "and doesn't name that setting"
                  expect "--apply" 0 "with the settings as they are now" h --apply
touch "$t/upfails"; expect "--apply fails if compose does, although the old containers run" 1 "not applied" h --apply
rm "$t/upfails"

# ---- builds that come faster than the wait ----
latest i 1 9;     expect "day 1" 0 "installed 48 h after" h
for d in 2:j 3:k 4:l 5:m 6:n 7:o; do
  hours_pass 24;  latest "${d#*:}" 1 1"${d%:*}"; expect "day ${d%:*}" 0 "first seen here 0 h ago" h
done
hours_pass 24;    latest p 1 18
                  expect "after a week, the newest one that has waited is installed" 0 "healthy on" n
                  did "verify n" "verified again, by its digest"
hours_pass 24;    latest q 1 19; expect "then a week begins again" 0 "first seen here 0 h ago" n
hours_pass 48;    expect "a pause: the newest one" 0 "healthy on" q
[ "$(grep -c '^SEEN=' "$t/dir/.state")" = 0 ] || fail "builds that were passed over are still listed"
latest r 1 20;    echo "r crashing" >"$t/broken"
MIN_RELEASE_AGE_HOURS=0 expect "a build that fails" 1 "going back to" q
                  expect "and is not tried again" 0 "failed here before" q
                  didnt "verify r" "nor verified"
hours_pass 170;   rm "$t/broken"; latest t 1 21
                  expect "is not the one taken after a week, either" 0 "first seen here 0 h ago" q

rm "$t/dir/.state"
REPLACES_BUILT=$(date +%s) expect "a takeover does not go back to an older image" 1 "refusing to go back" q
echo "test-update.sh: $n runs passed"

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
#   die       exists: update.sh is killed after the next "up"; if it holds
#             anything, after the one that follows
#   term      exists: update.sh is told to stop during the next "up"
#   log       what was done: up, down, pull, rm, verify, ping
#   notified  the notifications
#   running   the containers' images; started how Docker fared with them
cat >"$t/bin/docker" <<'S'
#!/usr/bin/env bash
name() { [ -z "$1" ] || printf "\\x${1: -2}"; }   # of a digest or reference
running() { name "$(sed -n 's/^GEOPHONE_IMAGE=//p' "$T/dir/.env")"; }
is() { grep -qx "$(running) $1" "$T/broken" 2>/dev/null; }
case "$*" in
  "inspect -f {{.Config.Image}} "*)
    c=z; [ "${*: -1}" = zap ] || c=s
    i=$(sed -n "s/^$c //p" "$T/running" 2>/dev/null); [ -n "$i" ] || exit 1
    echo "$i $(cat "$T/started")" ;;
  "inspect -f {{.State.Running}} "*)
    c=z; [ "${*: -1}" = zap ] || c=s
    if grep -q "^$c " "$T/running" 2>/dev/null && grep -q running "$T/started"; then echo true; else echo false; fi ;;
  "inspect -f {{.RestartCount}}"*) cat "$T/restarts" ;;
  "inspect zap-replaced" | "inspect zap-sidecar-replaced") [ -e "$T/replaced" ] || exit 1 ;;
  inspect*) # health
    [ -s "$T/running" ] || exit 1
    st=healthy k=$(cat "$T/restarts"); ! is crashing || { st=restarting; k=$((k + 1)); }
    ! grep -qE 'created|exited' "$T/started" || st=$(cut -d' ' -f1 "$T/started")
    if [ -s "$T/states" ]; then read -r st k <"$T/states"; sed -i 1d "$T/states"; fi
    echo "$k" >"$T/restarts"; echo "$st" ;;
  "port zap") echo "8090/tcp -> 0.0.0.0:8090" ;;
  "exec zap zap-launcher ca") echo CA ;;
  compose*config*) [ ! -e "$T/badconfig" ] || { cat "$T/badconfig" >&2; exit 1; } ;;
  compose*logs*) echo "zap  | egress guard: visited.example: certificate verification failed" ;;
  compose*up*)
    [ ! -e "$T/upfails" ] || { echo "Error response from daemon: $(cat "$T/upfails")" >&2; exit 1; }
    before=$(grep '^s ' "$T/running" 2>/dev/null)
    { sed -n 's/^GEOPHONE_IMAGE=/z /p; s/^GEOPHONE_SIDECAR_IMAGE=/s /p' "$T/dir/.env"; } >"$T/running"
    if [ -e "$T/half" ]; then sed -i '/^s /d' "$T/running"; [ ! -s "$T/half" ] || echo "$before" >>"$T/running"; fi
    echo "up $(running)" >>"$T/log"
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
  *notify.test*) while [ "$1" != --data-binary ]; do shift; done; printf '%s\n' "$2" >>"$T/notified" ;;
  *ghcr.io/v2/*) [ ! -e "$T/clock" ] || printf 'HTTP/2 401\r\ndate: %s\r\n\r\n' "$(LC_ALL=C date -u -d "+$(cat "$T/clock") hours" '+%a, %d %b %Y %T GMT')" ;;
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
rm "$t/offline";  echo 'invalid interpolation format: visited.example,${other' >"$t/badconfig"
                  expect "a mistake in the compose files shows before anything stops" 1 "invalid interpolation format" a
                  didnt "up b" "nothing is started"
: >"$t/notified"; expect "the notification says so" 0 "" a --notify-failure
grep -q "docker compose can't use" "$t/notified" || fail "the notification: $(cat "$t/notified")"
! grep -q visited.example "$t/notified" || fail "it quotes the settings"
rm "$t/badconfig"; echo "bad format for add-host: visited.example:x" >"$t/upfails"
                  expect "a switch that never happened is not a success" 1 "did not start the zap container" a
                  didnt "down" "the proxy that still runs is left alone"
: >"$t/notified"; expect "the notification says why" 0 "" a --notify-failure
grep -q "docker compose up failed" "$t/notified" || fail "it doesn't: $(cat "$t/notified")"
! grep -q visited.example "$t/notified" || fail "it quotes a setting"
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
! grep -qE 'visited.example|page.test' "$t/notified" || fail "it names a site from the proxy's log, or from the settings"
                  expect "and not tried again" 0 "failed here before" b
latest d 54 4;    echo "d crashing" >"$t/broken"
                  expect "a build that keeps restarting is rolled back" 1 "restarting over and over" b
latest c 55 3;    expect "the one before it is not forgotten" 0 "failed here before" b
latest e 53 5;    touch "$t/die"
                  expect "a run killed after the switch" 137 "updating" e
touch "$t/offline"
                  expect "finished while offline, it goes back without blame" 1 "not to blame" b
rm "$t/offline";  echo once more >"$t/die"
                  expect "so the build is tried again (and killed again)" 137 "updating" e
                  did "up b" "the one before it, which didn't work either, is started first"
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
! grep -q "^SKIP=.*$(printf '%064x' "'g")" "$t/dir/.state" || fail "the build that stays is marked as bad"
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
HEALTHCHECK_URL=hc.test/secret expect "the log has the one that is wrong" 1 "hc.test/secret" h
: >"$t/notified"; expect "the notification" 0 "" h --notify-failure
grep -q "HEALTHCHECK_URL is not" "$t/notified" || fail "it doesn't name it: $(cat "$t/notified")"
! grep -q secret "$t/notified" || fail "it quotes it"
CHECK_URLS="https://page.test/\${b" expect "a \$ that compose would trip over, too" 1 "write \\$ as %24" h
: >"$t/notified"; CHECK_URLS=nonsense expect "the notifier works although another setting is wrong" 0 "" h --notify-failure
grep -q "CHECK_URLS" "$t/notified" || fail "and doesn't name that setting"
                  expect "--apply" 0 "with the settings as they are now" h --apply
echo "no such directory" >"$t/upfails"
                  expect "--apply fails if compose does, although the old containers run" 1 "not applied" h --apply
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

# ---- failures that are not the build's ----
fresh() { # build age-hours commit: a machine where it was just installed
  rm -f "$t/dir/.state" "$t/broken" "$t/side"; latest "$@"
  MIN_RELEASE_AGE_HOURS=0 expect "a new machine with $1" 0 "healthy on" "$1"
}
is_skipped() { grep -qxF "SKIP=$(pair "$1")" "$t/dir/.state"; }
sidecar_is() { [ "$(sed -n 's/^s //p' "$t/running")" = "$(pair "$1" | cut -d' ' -f2)" ] || fail "$2: another sidecar runs"; }
export MIN_RELEASE_AGE_HOURS=0
fresh A 100 30
latest B 90 31;   touch "$t/porttaken"
                  expect "the port is taken at the switch, and still on the way back" 1 "will be tried again" A
                  expect "and the night after" 1 "will be tried again" A; did "ping fail" "that is no success"
                  : >"$t/notified"; expect "the notification names what Docker says about it" 0 "" A --notify-failure
grep -q "docker compose up failed: address already in use" "$t/notified" || fail "it doesn't: $(cat "$t/notified")"
rm "$t/porttaken"; expect "once it is free, the build is installed" 0 "healthy on" B
                  did "up A" "after the one before it has been started again"
                  expect "and that's that" 0 "up to date" B; didnt "up B" "a proxy that works is not started again"
touch "$t/porttaken"
                  expect "--apply while the port is taken" 1 "not applied" B --apply
                  expect "a night without a new build tells that the proxy is down" 1 "again: docker compose did not start the zap" B
                  did "ping fail" "that is no success, either"
                  expect "--check says so" 0 "did not work when it was last started" B --check; didnt "up B" "but changes nothing"
rm "$t/porttaken"; : >"$t/notified"
                  expect "and the next night brings it back" 0 "it works now" B; did "ping" "that is a success"
grep -q "works again" "$t/notified" || fail "nobody is told"
                  expect "once" 0 "up to date" B; didnt "up B" "a proxy that works again is left alone"
latest C 80 32;   echo "C norun" >"$t/broken"
                  expect "an image whose program can't be run" 1 "the zap container is created" B; is_skipped C || fail "is to blame for that"
latest D 70 33;   printf '%s\n' "D crashing" "B crashing" >"$t/broken"; echo "healthy 0" >"$t/states"
                  expect "a build that fails, and so does the one before it" 1 "D* will be tried again" B; ! is_skipped D || fail "it is not to blame"
rm "$t/broken";   expect "it is installed when that is over" 0 "healthy on" D
rm "$t/dir/.state"; echo "D crashing" >"$t/broken"
                  expect "a first installation that fails" 1 "will be tried again" D
rm "$t/broken";   expect "succeeds later" 0 "healthy on" D

# ---- a proxy that is down ----
fresh V 60 51;    touch "$t/porttaken"; expect "--apply while the port is taken, once more" 1 "not applied" V --apply
rm "$t/porttaken"; touch "$t/noregistry"
                  expect "a night without the registry" 1 "could not look up" V; did "up V" "the proxy is started all the same"
grep -q "it works now" "$t/out" || fail "and works"
rm "$t/noregistry"; expect "with it" 0 "up to date" V; didnt "up V" "there is nothing to start any more"
touch "$t/porttaken"; expect "--apply while the port is taken, and again" 1 "not applied" V --apply; rm "$t/porttaken"
latest W 50 52;   echo W >"$t/unsigned"; expect "a night with a newest build that doesn't verify" 1 "did not verify" V; did "up V" "the proxy is started all the same"
rm "$t/unsigned"; latest V 60 51
echo "exited 128 failed to bind host port 192.168.1.3:8090/tcp: cannot assign requested address" >"$t/started"
                  expect "after a boot, with the network up too late: --check says so" 0 "Docker could not start it" V --check; didnt "up V" "but changes nothing"
: >"$t/notified"; expect "a run brings it back" 0 "it works now" V; did "up V" "it is started"; did "ping" "that is a success"
grep -q "works again" "$t/notified" || fail "nobody is told"
echo "exited 128 failed to bind host port 192.168.1.3:8090/tcp: cannot assign requested address" >"$t/started"; touch "$t/porttaken"
                  expect "or tries to" 1 "again: docker compose did not start the zap" V; did "ping fail" "that is no success"
rm "$t/porttaken"; expect "until it does" 0 "it works now" V
echo "exited 127 failed to fulfil mount request: /mnt/usb/ca.pem: no such file or directory" >"$t/started"
                  expect "after a boot, with a disk that was mounted too late" 0 "it works now" V; did "up V" "it is started"
echo "exited 0 " >"$t/started"
                  expect "a proxy that someone stopped" 0 "up to date" V; didnt "up V" "stays off"
echo "running 0 " >"$t/started"; touch "$t/half"; echo UNPROVEN=1 >>"$t/dir/.state"
                  expect "a sidecar that a run cut short left half replaced" 0 "it works now" V
                  did "clear sidecar" "what is left of it goes"; didnt "down" "the proxy stays up"; sidecar_is V "after that"
echo "invalid mount" >"$t/half"
                  expect "a sidecar whose new settings Docker refuses" 1 "not applied" V --apply
                  didnt "clear sidecar" "the one that runs stays"; didnt "down" "and the proxy, too"
latest W 50 52;   expect "the next night, with a new build" 1 "did not start the zap-sidecar" V
                  didnt "clear sidecar" "the one that runs still stays"; sidecar_is V "after that"
rm "$t/half"; latest V 60 51
                  expect "until they are right" 0 "it works now" V

# ---- runs that end early, and rollbacks ----
latest W 50 52;   touch "$t/term"; expect "a run that systemd stops" 143 "updating" W; did "ping fail" "is no success"
: >"$t/notified"; expect "the notification" 0 "" W --notify-failure; grep -q "stopped before it was done" "$t/notified" || fail "it doesn't say so: $(cat "$t/notified")"
                  expect "and is finished by the next one" 0 "cut short" W; [ ! -e "$t/dir/.failed" ] || fail "the reason stays"
touch "$t/die";   expect "a rollback cut short" 137 "rolling back" V --rollback
                  expect "it is finished by the next run" 0 "cut short" V; is_skipped W || fail "the build that it leaves isn't marked"
didnt "up W" "or is started again"
fresh V 60 51;    latest W 50 52; expect "an update to go back from" 0 "healthy on" W
touch "$t/die";   expect "a rollback cut short, once more" 137 "rolling back" V --rollback
                  expect "and run again" 0 "and it is done" V --rollback; didnt "up W" "it doesn't go back to where it came from"
is_skipped W || fail "the build that it leaves isn't marked"; ! is_skipped V || fail "the one that it went back to is"
                  expect "and again" 1 "you rolled back to it" V --rollback; didnt "up W" "nothing is started"
fresh V 60 51;    latest W 50 52; expect "another update to go back from" 0 "healthy on" W
touch "$t/die";   expect "another rollback cut short" 137 "rolling back" V --rollback
echo "V crashing" >"$t/broken"
                  expect "whose build fails" 1 "after going back: healthy" W; ! is_skipped W || fail "the build that stays is marked"
! grep -q "will be tried again" "$t/out" || fail "it promises another rollback"

# ---- a takeover that was cut short ----
rm "$t/dir/.state"; touch "$t/replaced"
                  expect "the timer doesn't install a proxy without the old one's settings" 1 "Run it again" W; didnt "up W" "nothing is started"
REPLACES_BUILT="" expect "the installer does, with them" 0 "healthy on" W
rm "$t/replaced"

# ---- mistakes in the files ----
fresh D 70 33;    latest E 60 34; touch "$t/die"
                  expect "another run killed after the switch" 137 "updating" E
echo "yaml: line 3: mistake" >"$t/badconfig"
                  expect "it isn't finished with files that compose can't read" 1 "nothing changed" E; didnt "up E" "nothing is started"
rm "$t/badconfig"; expect "but after that" 0 "cut short" E
echo "yaml: line 3: mistake" >"$t/badconfig"
                  expect "--rollback reads them first" 1 "nothing changed" E --rollback; didnt "up D" "nothing is started"
! is_skipped E || fail "it marked the build that stays as bad"
                  expect "--apply, too" 1 "nothing changed" E --apply; didnt "up E" "nothing is started"
rm "$t/badconfig"; mv "$t/dir/docker-compose.yml" "$t/moved"; : >"$t/notified"
                  expect "docker-compose.yml is gone" 1 "docker-compose.yml is missing" E; did "ping fail" "that is no success"
                  expect "and that is news" 0 "" E --notify-failure
grep -q "docker-compose.yml is missing" "$t/notified" || fail "the notification: $(cat "$t/notified")"
mv "$t/moved" "$t/dir/docker-compose.yml"; mkdir "$t/empty"
GEOPHONE_DIR=$t/empty expect "a folder without an installation" 1 "nothing is installed" E
[ -z "$(ls -A "$t/empty")" ] || fail "it leaves files there"

# ---- the two images of a build ----
export MIN_RELEASE_AGE_HOURS=48
fresh F 60 35;    built S 59 35; echo S >"$t/side"
                  expect "a sidecar image that is new here waits, although ZAP's runs already" 0 "first seen here 0 h ago" F
                  did "verify S" "it is verified when first seen"; didnt "up F" "and not started"
hours_pass 48;    expect "and is installed after its wait" 0 "healthy on" F; sidecar_is S "after the update"
                  expect "--rollback goes back to the one before" 0 "rolling back" F --rollback; sidecar_is F "after the rollback"
rm "$t/side";     latest G 50 36; expect "a build waits" 0 "first seen here 0 h ago" F
hours_pass 48;    built T 49 36; echo T >"$t/side"
                  expect "a sidecar image swapped in on the last day has its own wait" 0 "first seen here 0 h ago" F
rm "$t/side"
GEOPHONE_SIDECAR=0 expect "without the sidecar, only ZAP's image counts" 0 "healthy on" G
                  expect "--apply doesn't install a sidecar that is turned on, and says so" 0 "without the sidecar" G --apply
latest H 40 37;   MIN_RELEASE_AGE_HOURS=0 expect "the next build brings it back" 0 "healthy on" H
                  expect "after a rollback" 0 "rolling back" G --rollback
GEOPHONE_SIDECAR=0 expect "the build stays off when the sidecar is turned off" 0 "you rolled back from it" G

# ---- half of a build, and a clock that is behind ----
fresh a 90 60;    latest b 60 61; expect "a build waits" 0 "first seen here 0 h ago" a
latest c 50 62;   echo b >"$t/side"
                  expect "a build with one of its images: the one before waits on" 0 "not from the same build" a
hours_pass 48;    expect "--check says that its wait is over" 0 "a run now would update" a --check
                  expect "and a run installs it" 0 "the newest one with both has waited" b; sidecar_is b "of the same build"
                  expect "once" 0 "not from the same build" b; didnt "up b" "and leaves it alone"
: >"$t/notified"; MAX_RELEASE_AGE_DAYS=1 expect "half a build doesn't hide that the pipeline has stopped" 0 "with both images is 2 days old" b
grep -q "with both images is 2 days old" "$t/notified" || fail "nobody is told"
rm "$t/side";     latest d 40 63; echo 60 >"$t/clock"
                  expect "a new build while the clock is behind" 1 "clock is (59|60) h behind" b
! grep -q "^SEEN=.*$(printf '%064x' "'d")" "$t/dir/.state" || fail "its wait has begun"
echo 0 >"$t/clock"; expect "once it is set" 0 "first seen here 0 h ago" b; rm "$t/clock"
latest e -5 64;   expect "a build from the future, if the registry gives no time" 1 "clock is [45] h behind" b

# ---- what the first version of update.sh left in .state, and old builds ----
seen() { echo "SEEN=$(pair "$1") $(ago "$2")" >>"$t/dir/.state"; }   # build hours-ago
fresh I 400 40;   seen I 160   # it kept the line of the build it had installed
latest J 1 41;    expect "a build waits" 0 "first seen here 0 h ago" I
hours_pass 24;    latest K 1 42; expect "its successor, too" 0 "first seen here 0 h ago" I
hours_pass 24.5;  latest L 1 43; expect "and nothing is overdue by the wait of the build that runs" 0 "first seen here 0 h ago" I
fresh M 300 44;   seen N 200; echo "SKIP=$(pair N)" >>"$t/dir/.state"; built N 210 45
latest O 1 46;    expect "nor is a build that failed" 0 "first seen here 0 h ago" M
fresh P 100 47;   seen Q 200; seen R 60; built Q 90 48; built R 900 49
latest U 1 50;    expect "nor one that is older than what runs" 0 "first seen here 0 h ago" P
echo "test-update.sh: $n runs passed"

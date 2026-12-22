#!/usr/bin/env bash
# Tests for deploy/update.sh and the compose file deploy/install.sh makes,
# with stand-ins for docker, cosign, curl and verify-image.sh: no containers,
# no network. Run by the Lint job.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
mkdir "$t/bin" "$t/dir"
export PAGE_WAIT_SECONDS=1 T=$t GEOPHONE_DIR=$t/dir PATH="$t/bin:$PATH" CHECK_URLS=https://page.test/ NOTIFY_URL=https://notify.test/a\&b

# The world: $t/latest names the newest build ("name age-hours commit
# [sidecar-commit]"), $t/broken lists builds that fail after a switch
# ("name unhealthy|nopage"), $t/offline makes every page fail.
cat >"$t/bin/docker" <<'S'
#!/usr/bin/env bash
running() { sed -n 's/^GEOPHONE_IMAGE=.*@sha256://p' "$T/dir/.env"; }
is() { grep -qx "$(running) $1" "$T/broken" 2>/dev/null; }
case "$*" in
  "inspect -f {{.Config.Image}} zap") sed -n 's/^z //p' "$T/running" ;;
  "inspect -f {{.Config.Image}} zap-sidecar") sed -n 's/^s //p' "$T/running" ;;
  "inspect -f {{.RestartCount}}"*) if is unhealthy; then echo 10; else echo 0; fi ;;
  inspect*) if is unhealthy; then echo restarting; else echo healthy; fi ;;
  "port zap") echo "8090/tcp -> 0.0.0.0:8090" ;;
  "exec zap zap-launcher ca") echo CA ;;
  compose*up*)
    [ ! -e "$T/upfails" ] || exit 1
    { sed -n 's/^GEOPHONE_IMAGE=/z /p; s/^GEOPHONE_SIDECAR_IMAGE=/s /p' "$T/dir/.env"; } >"$T/running"
    echo "up $(running)" >>"$T/log"; [ ! -e "$T/die" ] || { rm "$T/die"; kill -KILL "$PPID"; } ;;
  "buildx imagetools inspect"*)
    read -r _ age rev srev <"$T/latest"; case "$4" in *-sidecar@*) rev=${srev:-$rev} age=$((age - 1)) ;; esac   # built after ZAP, as in CI
    printf '{"linux/amd64":%s,"linux/arm64":%s}' "$(i() { printf '{"created":"%s","config":{"Labels":{"org.opencontainers.image.revision":"%040d"}}}' "$(date -u -d "-$age hours" +%FT%TZ)" "$rev"; }; i)" "$(i() { printf '{"created":"%s","config":{"Labels":{"org.opencontainers.image.revision":"%040d"}}}' "$(date -u -d "-$age hours" +%FT%TZ)" "$rev"; }; i)" ;;
  pull*) echo "pull ${*: -1}" >>"$T/log" ;;
esac
S
cat >"$t/bin/curl" <<'S'
#!/usr/bin/env bash
case "$*" in
  *notify.test*) while [ "$1" != --data-binary ]; do shift; done; echo "$2" >>"$T/notified" ;;
  *page.test*)
    now=$(sed -n 's/^GEOPHONE_IMAGE=.*@sha256://p' "$T/dir/.env")
    case "$*" in *" -x "*) ;; *) [ ! -e "$T/offline" ] || exit 7; exit 0 ;; esac
    if [ -e "$T/offline" ] || grep -qx "$now nopage" "$T/broken" 2>/dev/null; then echo 502; else echo 200; fi ;;
  *) exit 22 ;;
esac
S
printf '#!/bin/sh\n' >"$t/bin/cosign"
printf '#!/bin/sh\n' >"$t/bin/sleep"
cat >"$t/dir/verify-image.sh" <<'S'
#!/usr/bin/env bash
[ ! -e "$T/unsigned" ] || { echo "FAIL cosign signature"; exit 1; }
read -r name _ <"$T/latest"; echo "image: ${1%:latest}@sha256:$name"
S
chmod +x "$t"/bin/* "$t/dir/verify-image.sh"
: >"$t/dir/.env"

n=0
expect() { # what, wanted exit code, wanted output (regex), wanted running build, args...
  local what=$1 rc=$2 re=$3 run=$4 got=0 now; shift 4
  "$root/deploy/update.sh" "$@" >"$t/out" 2>&1 || got=$?
  now=$(sed -n 's/^GEOPHONE_IMAGE=.*@sha256://p' "$t/dir/.env")
  if [ "$got" != "$rc" ] || ! grep -Eq "$re" "$t/out" || [ "$now" != "$run" ]; then
    echo "FAIL  $what (exit $got, running '$now')"; sed 's/^/      /' "$t/out"; exit 1
  fi
  n=$((n + 1)); echo "PASS  $what"
}
latest() { echo "$*" >"$t/latest"; }
seen_ago() { sed -i "s/^\(SEEN=.*\) [0-9]*$/\1 $(($(date +%s) - $1 * 3600))/" "$t/dir/.state"; }

latest a 100 1;   expect "a new build waits, also on a first install" 0 "installed 48 h after" ""
seen_ago 40;      expect "it still waits after 40 hours" 0 "installed 48 h after" ""
seen_ago 48;      expect "first install" 0 "healthy on" a
                  expect "up to date" 0 "up to date" a
latest b 60 2;    expect "--check changes nothing" 0 "first seen here 0 h ago" a --check
! grep -q '^SEEN=.*:b ' "$t/dir/.state" || { echo "FAIL  --check started the wait"; exit 1; }
                  expect "a new build waits, whatever its age" 0 "installed 48 h after" a
export MIN_RELEASE_AGE_HOURS=0
latest b 60 2 1;  expect "images from two builds wait" 0 "not from the same build" a
latest b 60 2;    touch "$t/unsigned"
                  expect "an image that does not verify stops the run" 1 "did not verify" a
rm "$t/unsigned"; touch "$t/offline"
                  expect "no update while the running proxy can't fetch a page" 1 "network problem" a
rm "$t/offline";  touch "$t/upfails"
                  expect "a switch that never happened is not a success" 1 "does not run the new image" a
rm "$t/upfails";  sed -i '/^SKIP=/d' "$t/dir/.state"
                  expect "update" 0 "healthy on" b
grep -q "updated:" "$t/notified" || { echo "FAIL  no notification"; exit 1; }
latest c 55 3;    echo "c nopage" >"$t/broken"
                  expect "a build that loads no page is rolled back" 1 "going back to" b
                  expect "and not tried again" 0 "failed here before" b
latest d 54 4;    echo "d unhealthy" >"$t/broken"
                  expect "a build that keeps restarting is rolled back" 1 "restarting over and over" b
latest e 53 5;    touch "$t/die"
                  expect "a run killed after the switch" 137 "updating" e
touch "$t/offline"
                  expect "finished while offline, it goes back without blame" 1 "not to blame" b
rm "$t/offline";  touch "$t/die"
                  expect "so the build is tried again (and killed again)" 137 "updating" e
                  expect "and finished by the next run" 0 "cut short" e
latest f 52 6;    echo "f unhealthy" >"$t/broken"; touch "$t/die"
                  expect "a run killed after a switch to a bad build" 137 "updating" f
                  expect "is rolled back by the next one" 1 "going back to" e
latest a 100 1;   expect "an older build is refused" 1 "refusing to go back" e
latest g 51 7;    expect "update after failures" 0 "healthy on" g
                  expect "--rollback" 0 "rolling back" e --rollback
                  expect "a build rolled back from stays off" 0 "you rolled back" e
latest h 600 8
ALLOW_DOWNGRADE=1 expect "ALLOW_DOWNGRADE, and the stale-build warning" 0 "pipeline has stopped" h
GEOPHONE_SIDECAR=0 expect "turning the sidecar off" 0 "healthy on" h
grep -q '^COMPOSE_PROFILES=' "$t/dir/.env" && { echo "FAIL  the sidecar's profile is still on"; exit 1; }
GEOPHONE_SIDECAR=2 expect "bad settings are refused" 1 "must be 1 or 0" h
rm "$t/dir/.state"
REPLACES_BUILT=$(date +%s) expect "a takeover does not go back to an older image" 1 "refusing to go back" h

# The lines install.sh fills in
stack=$root/deploy/portainer-stack.yml
for re in '^ +image: .*/geophone@sha256:' '^ +image: .*/geophone-sidecar@sha256:' '^ +- "8090:8090"$' '^ +- subnet: 172\.30\.213\.0/28$' '^  sidecar:$'; do
  [ "$(grep -Ec "$re" "$stack")" = 1 ] || { echo "FAIL  $stack needs exactly one line matching $re"; exit 1; }
done
echo "test-update.sh: $n runs passed"

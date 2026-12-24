#!/usr/bin/env bash
# Tests for deploy/update.sh: the check that the proxy works, which every night
# begins with, and --status. No containers, no network (ci/update-world.sh). Run
# by the Lint job.
set -euo pipefail
# shellcheck source=ci/update-world.sh
. "$(dirname "$0")/update-world.sh"

export MIN_RELEASE_AGE_HOURS=0

# ---- does the proxy work? ----
fresh a 100 1
                  expect "a night with nothing to install" 0 "works: healthy, and pages load" a; did ping "that is a success"
echo "a nopage" >"$t/broken"
                  expect "a proxy that loads no page any more" 1 "does not work: the proxy is healthy but loads no page, although this machine" a
                  did "ping fail" "that is none"; didnt "up a" "but nothing is started"; says "up to date"
                  says "^   healthy: queue 0$"; says "visited.example"; says "tried https://page.test/"; says "api.key = \(hidden\) was null$"
: >"$t/notified"; expect "the notification says so" 0 "" a --notify-failure; told "nightly Geophone run on .* failed: .* does not work: the proxy is healthy"
! grep -qE 'visited.example|page.test' "$t/notified" || fail "it names a site from the proxy's log, or from the settings"
touch "$t/noregistry"
                  expect "also when the registry gives no answer" 1 "could not look up" a; says "does not work: the proxy is healthy"
rm "$t/noregistry" "$t/broken"; : >"$t/notified"; touch "$t/notold"
                  expect "when it loads them again" 0 "works: healthy" a; silence; rm "$t/notold"
                  expect "that is news until it arrives" 0 "works: healthy" a; told "works again"
: >"$t/notified"; expect "and once" 0 "works: healthy" a; silence
touch "$t/offline"; expect "a night offline" 1 "without it either. That is a network problem" a
touch "$t/justnow"; expect "the line comes back during the check" 0 "works: healthy" a
touch "$t/offline" "$t/justnow"
                  expect "or while new settings are checked" 0 "with the settings as they are now" a --apply; silent "offline|network"
printf '%s\n' "healthy 0" "restarting 0" "restarting 11" >"$t/states"
                  expect "a sidecar that keeps restarting" 1 "does not work: the zap-sidecar container is restarting over and over" a
echo 0 >"$t/restarts"
for how in "exited 0 " "paused 0 "; do
  echo "$how" >"$t/started"; : >"$t/notified"
                  expect "a proxy that is ${how%% *}" 0 "someone stopped or removed the zap container" a; did ping "is no failure"; didnt "up a" "and stays off"
                  silent "works"; silence
done
echo "running 0 " >"$t/started"; mv "$t/running" "$t/removed"; : >"$t/running"
                  expect "and one that is removed" 0 "someone stopped or removed the zap container" a; did ping "is no failure"; didnt "up a" "and stays off"
                  silent "works"; silence
mv "$t/removed" "$t/running"; echo "exited 0 " >"$t/sidecar-started"
                  expect "a sidecar that someone stopped" 0 "someone stopped or removed the zap-sidecar container" a; says "works: healthy"; told "works again"
rm "$t/sidecar-started"; touch "$t/nodocker"
                  expect "no Docker" 1 "service does not answer" a; did "ping fail" "that is no success"
rm "$t/nodocker"; touch "$t/dockerdies"
                  expect "one that goes away during the run" 1 "service no longer answers" a; did "ping fail" "that is no success"; silent "someone stopped"
rm "$t/nodocker"; expect "with it" 0 "works: healthy" a
touch "$t/full"; : >"$t/notified"
                  expect "a full disk is news" 0 "" a --notify-failure; told "The disk is full"; rm "$t/full"

# ---- --status ----
listing() { (cd "$t/dir" && find . -type f ! -name .update.lock -exec sha256sum {} + | sort); }
before=$(listing); touch "$t/lock"
                  expect "--status" 0 "^pages +load through the proxy" a --status
says "^build +--20[0-9]{6}-0000000$"; says "^zap +healthy: queue 0$"; says "^zap-sidecar +healthy"; says "^root CA +copied to $B/$(newest)$"; silent "next build|last run|switch|update.sh"
[ "$before" = "$(listing)" ] || fail "it changes something"; [ ! -e "$t/lock" ] || fail "the timer's run would find the lock taken"
echo "a nopage" >"$t/broken"; expect "a proxy that loads no page" 1 "^pages +the proxy loads no page, although this machine" a --status
rm "$t/broken"; touch "$t/offline"; expect "offline" 1 "^pages +the proxy loads no page, and this machine can't" a --status; rm "$t/offline"
echo "exited 0 " >"$t/started"; expect "stopped" 1 "^zap +exited: someone stopped" a --status; says "^root CA +copied"
echo "created 128 failed to bind host port" >"$t/started"; expect "not started" 1 "^zap +created: failed to bind host port$" a --status
echo "running 0 " >"$t/started"; echo '"healthy: ZAP\u001b]0;gone\u0007 \u001b[2Kfine\u009b"' >"$t/says"
                  expect "a container can't write to the terminal" 0 "^zap +healthy: ZAP\]0;gone \[2Kfine$" a --status; rm "$t/says"
latest b 50 2
MIN_RELEASE_AGE_HOURS=48 expect "a build waits" 0 "installed 48 h after" a; hours_pass 20
MIN_RELEASE_AGE_HOURS=48 expect "--status says for how long" 0 "^next build +first seen here 20 h ago, installed 48 h after" a --status
echo b >"$t/unsigned"; expect "a run that fails" 1 "did not verify" a; expect "--status says why" 0 "did not verify" a --status; says "^last run +failed:"
rm "$t/unsigned"; touch "$t/die"; expect "an update that is cut short" 137 "updating" b
                  expect "--status says so" 0 "^switch +to .* was cut short" b --status
                  expect "an update" 0 "healthy on" b
                  expect "--status names the one before, too" 0 "^build +.*before it: " b --status; silent "next build|last run|switch"
(flock 9; touch "$t/locked"; while [ -e "$t/locked" ]; do /bin/sleep 0.1; done) 9>"$t/dir/.update.lock" &
until [ -e "$t/locked" ]; do /bin/sleep 0.1; done
                  expect "--status during a run" 0 "^pages +load" b --status; says "^update.sh +another run is at work"
rm "$t/locked"; wait
echo "test-update-check.sh: $n runs passed"

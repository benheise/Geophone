#!/usr/bin/env bash
# Tests for deploy/update.sh: what every run begins with (copies of the keys,
# and the check that the proxy works), --status and --restore. No containers,
# no network (ci/update-world.sh). Run by the Lint job.
set -euo pipefail
# shellcheck source=ci/update-world.sh
. "$(dirname "$0")/update-world.sh"

export MIN_RELEASE_AGE_HOURS=0
B=$t/dir/backup
told() { grep -q "$1" "$t/notified" || fail "nobody is told \"$1\": $(cat "$t/notified")"; }
says() { grep -Eq "$1" "$t/out" || fail "it doesn't say \"$1\""; }
silent() { ! grep -Eq "$1" "$t/out" || fail "it says \"$1\""; }
silence() { [ ! -s "$t/notified" ] || fail "someone is told: $(cat "$t/notified")"; }
copies_are() { [ "$(find "$B" -mindepth 1 -maxdepth 1 | wc -l)" = "$1" ] || fail "$2: $(ls -A "$B")"; }
newest() { find "$B" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort | tail -n 1; }
later() { mv "$B/$(newest)" "$B/2026-01-0$1-000000"; }   # a run a second later would find its name taken

# ---- does the proxy work? ----
fresh a 100 1
                  expect "a night with nothing to install" 0 "works: healthy, and pages load" a; did ping "that is a success"
echo "a nopage" >"$t/broken"
                  expect "a proxy that loads no page any more" 1 "does not work: the proxy is healthy but loads no page, although this machine" a
                  did "ping fail" "that is none"; didnt "up a" "but nothing is started"; says "up to date"
: >"$t/notified"; expect "the notification says so" 0 "" a --notify-failure; told "nightly Geophone run on .* failed: .* does not work: the proxy is healthy"
! grep -qE 'visited.example|page.test' "$t/notified" || fail "it names a site from the proxy's log, or from the settings"
touch "$t/noregistry"
                  expect "also when the registry gives no answer" 1 "could not look up" a; says "does not work: the proxy is healthy"
rm "$t/noregistry" "$t/broken"; : >"$t/notified"
                  expect "when it loads them again" 0 "works: healthy" a; told "works again"
: >"$t/notified"; expect "that is news once" 0 "works: healthy" a; silence
touch "$t/offline"; expect "a night offline" 1 "without it either. That is a network problem" a; rm "$t/offline"
printf '%s\n' "healthy 0" "restarting 0" "restarting 11" >"$t/states"
                  expect "a sidecar that keeps restarting" 1 "does not work: the zap-sidecar container is restarting over and over" a
echo 0 >"$t/restarts"; echo "exited 0 " >"$t/started"; : >"$t/notified"
                  expect "a proxy that someone stopped" 0 "someone stopped the zap container" a; did ping "is no failure"; didnt "up a" "and stays off"
                  silent "works"; silence
echo "running 0 " >"$t/started"; echo "exited 0 " >"$t/sidecar-started"
                  expect "a sidecar that someone stopped" 0 "someone stopped the zap-sidecar container" a; says "works: healthy"; told "works again"
rm "$t/sidecar-started"; touch "$t/nodocker"
                  expect "no Docker" 1 "service does not answer" a; did "ping fail" "that is no success"
rm "$t/nodocker"; expect "with it" 0 "works: healthy" a

# ---- --status ----
listing() { (cd "$t/dir" && find . -type f ! -name .update.lock -exec sha256sum {} + | sort); }
before=$(listing); touch "$t/lock"
                  expect "--status" 0 "^pages +load through the proxy" a --status
says "^build +--20[0-9]{6}-0000000$"; says "^zap +healthy: queue 0$"; says "^zap-sidecar +healthy"; says "^root CA +copied to $B/$(newest)$"; silent "next build|last run"
[ "$before" = "$(listing)" ] || fail "it changes something"; [ ! -e "$t/lock" ] || fail "the timer's run would find the lock taken"
echo "a nopage" >"$t/broken"; expect "a proxy that loads no page" 1 "^pages +the proxy loads no page$" a --status
rm "$t/broken"; touch "$t/offline"; expect "offline" 1 "^pages +the proxy loads no page, and this machine can't" a --status; rm "$t/offline"
echo "exited 0 " >"$t/started"; expect "stopped" 1 "^zap +exited: someone stopped" a --status; says "^root CA +copied"
echo "created 128 failed to bind host port" >"$t/started"; expect "not started" 1 "^zap +created: failed to bind host port$" a --status
echo "running 0 " >"$t/started"; latest b 50 2
MIN_RELEASE_AGE_HOURS=48 expect "a build waits" 0 "installed 48 h after" a; hours_pass 20
MIN_RELEASE_AGE_HOURS=48 expect "--status says for how long" 0 "^next build +first seen here 20 h ago, installed 48 h after" a --status
echo b >"$t/unsigned"; expect "a run that fails" 1 "did not verify" a; expect "--status says why" 0 "did not verify" a --status; says "^last run +failed:"
rm "$t/unsigned"; expect "an update" 0 "healthy on" b
                  expect "--status names the one before, too" 0 "^build +.*before it: " b --status; silent "next build|last run"
(flock 9; touch "$t/locked"; while [ -e "$t/locked" ]; do /bin/sleep 0.1; done) 9>"$t/dir/.update.lock" &
until [ -e "$t/locked" ]; do /bin/sleep 0.1; done
                  expect "--status during a run" 1 "another update.sh is running" b --status
rm "$t/locked"; wait

# ---- copies of the root CA and the API key ----
copies_are 1 "all these runs need one"
diff -r "$B/$(newest)" "$t/volume" || fail "it isn't a copy"
[ -z "$(find "$B" -type d ! -perm 700 -o -type f ! -perm 600)" ] || fail "others can read it"
later 1; old=$(newest); rm -rf "$t/volume"; "$t/keys"; mkdir "$B/.new"; touch "$B/.new/half"; : >"$t/notified"
                  expect "the volume was lost" 0 "has a new root CA" b; told "has a new root CA.*--restore"; copies_are 2 "the old one stays"
: >"$t/notified"; expect "that is news once, too" 0 "works: healthy" b; silent "new root CA"; silence; copies_are 2 "nothing is new"
                  expect "--restore without a name lists them" 0 "^$old   root CA ([0-9A-F]{2}:){9}[0-9A-F]{2}\.\.\.$" b --restore
says "^$(newest)   root CA .*, in use now$"; didnt "restart zap zap-sidecar" "and restarts nothing"
                  expect "--restore" 0 "the proxy works with them" b --restore "$old"; did "restart zap zap-sidecar" "ZAP reads them when it starts"
diff -r "$B/$old" "$t/volume" || fail "something else was put back"
[ "$(tar -tv --numeric-owner -f "$t/tar" | grep -c '^-rw------- 65532/65532')" = 2 ] || fail "ZAP can't read them: $(tar -tvf "$t/tar")"
copies_are 2 "both had one"
                  expect "once" 0 "the ones in use" b --restore "$old"; didnt "restart zap zap-sidecar" "nothing is restarted"
                  expect "a name that doesn't exist" 1 "there is no copy \"2020-01-01\"" b --restore 2020-01-01; says "^$old "
new=$(newest); echo "b nopage" >"$t/broken"
                  expect "one that the proxy doesn't work with" 1 "doesn't work with them: the proxy is healthy but" b --restore "$new"
diff -r "$B/$old" "$t/volume" || fail "the ones before it are not back"
rm "$t/broken"; touch "$t/offline"
                  expect "offline, no page has to load" 0 "the proxy works with them" b --restore "$new"
rm "$t/offline"; sed '/END CERT/q' "$t/volume/ca/zap-root-ca.pem" >"$t/own-ca"; echo ZAP_CA_FILE=/own.pem >"$t/env"
                  expect "a root CA that is not taken from the volume" 1 "uses another root CA" b --restore "$old"
rm "$t/own-ca" "$t/env"; diff -r "$B/$new" "$t/volume" || fail "the ones before it are not back"

echo another >"$t/volume/api-key"; later 2; : >"$t/notified"
                  expect "a new API key" 0 "copied the root CA and the API key" b; copies_are 3 "it has a copy"; silent "new root CA"; silence
echo "no space left on device" >"$t/cpfails"; echo once more >"$t/volume/api-key"
                  expect "a copy that can't be made" 0 "warning: could not copy .*: no space left on device" b; told "could not copy the root CA"
                  expect "--restore doesn't replace what has no copy" 1 "without a copy of them" b --restore "$old"; didnt "restart zap zap-sidecar" "nothing is restarted"
rm "$t/cpfails"; [ "$(cat "$t/volume/api-key")" = "once more" ] || fail "it was replaced"

rm -r "$t/volume/api-key" "$t/volume/ca" "$B"; echo mine >"$t/own-ca"; echo ZAP_CA_FILE=/own.pem >"$t/env"; : >"$t/notified"
                  expect "with files of the user's own" 0 "works: healthy" b; silent "copied|could not"; silence; [ -z "$(ls -A "$B")" ] || fail "something was copied"
                  expect "--status says so" 0 "^root CA +your own" b --status; rm "$t/env" "$t/own-ca"
echo x >"$t/volume/api-key"; expect "a first start that isn't over" 1 "gives no root CA" b; [ -z "$(ls -A "$B")" ] || fail "half of the keys were copied"
echo ZAP_CA_FILE=/own.pem >"$t/env"; echo mine >"$t/own-ca"
                  expect "an API key next to the user's own root CA" 0 "copied the API key to" b; [ "$(ls "$B/$(newest)")" = api-key ] || fail "it wasn't copied"
                  expect "--restore lists it" 0 "^$(newest)   API key only$" b --restore; rm "$t/env" "$t/own-ca"; rm -r "$B"
rm -r "$t/volume"; "$t/keys"
                  expect "--check changes nothing" 0 "up to date" b --check; [ ! -e "$B" ] || fail "something was copied"
                  expect "--apply begins with a copy, too" 0 "copied the root CA" b --apply; copies_are 1 "before anything is started"
later 1; rm -r "$t/volume"; latest c 40 3; : >"$t/notified"
                  expect "an update that loses the volume" 0 "has a new root CA" c; told "has a new root CA"; copies_are 2 "both root CAs have one"

rm -r "$B" "$t/dir/.state"; : >"$t/running"; touch "$t/replaced"; latest d 30 4
REPLACES_BUILT="" expect "a takeover" 0 "healthy on" d; did "cp zap-replaced" "the old container's keys are copied first"; copies_are 1 "both have the same"
rm "$t/replaced"
echo "test-update-check.sh: $n runs passed"

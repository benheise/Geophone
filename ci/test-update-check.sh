#!/usr/bin/env bash
# Tests for deploy/update.sh: what every run begins with (copies of the keys,
# and the check that the proxy works), --status and --restore. No containers,
# no network (ci/update-world.sh). Run by the Lint job.
set -euo pipefail
# shellcheck source=ci/update-world.sh
. "$(dirname "$0")/update-world.sh"

export MIN_RELEASE_AGE_HOURS=0
B=$t/dir/backup V=$t/volume
told() { grep -q "$1" "$t/notified" || fail "nobody is told \"$1\": $(cat "$t/notified")"; }
says() { grep -Eq "$1" "$t/out" || fail "it doesn't say \"$1\""; }
silent() { ! grep -Eq "$1" "$t/out" || fail "it says \"$1\""; }
silence() { [ ! -s "$t/notified" ] || fail "someone is told: $(cat "$t/notified")"; }
copies_are() { [ "$(find "$B" -mindepth 1 -maxdepth 1 | wc -l)" = "$1" ] || fail "$2: $(ls -A "$B")"; }
newest() { find "$B" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort | tail -n 1; }
later() { mv "$B/$(newest)" "$B/2026-01-0$1-000000"; }   # a run in the same second would find its name taken
same() { diff -r -x '*.crt' "$1" "$2" || fail "$3"; }
lose() { rm -rf "$V"; "$t/keys"; docker restart zap; }   # the volume: ZAP makes new keys

# ---- does the proxy work? ----
fresh a 100 1
                  expect "a night with nothing to install" 0 "works: healthy, and pages load" a; did ping "that is a success"
echo "a nopage" >"$t/broken"
                  expect "a proxy that loads no page any more" 1 "does not work: the proxy is healthy but loads no page, although this machine" a
                  did "ping fail" "that is none"; didnt "up a" "but nothing is started"; says "up to date"
                  says "^   healthy: queue 0$"; says "visited.example"; says "tried https://page.test/"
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
rm "$t/nodocker"; expect "with it" 0 "works: healthy" a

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

# ---- copies of the root CA and the API key ----
copies_are 1 "all these runs need one"; same "$B/$(newest)" "$V" "it isn't a copy"
[ -z "$(find "$B" -type d ! -perm 700 -o -type f ! -perm 600)" ] || fail "others can read it"
chmod 755 "$B" "$B/$(newest)"; chmod 644 "$B/$(newest)/api-key"
                  expect "a copy that came back from another machine" 0 "works: healthy" b
[ -z "$(find "$B" -type d ! -perm 700 -o -type f ! -perm 600)" ] || fail "others can still read it"
later 1; old=$(newest); lose; mkdir "$B/.new"; touch "$B/.new/half"; : >"$t/notified"; touch "$t/notold"
                  expect "the volume was lost" 0 "has a new root CA" b; copies_are 2 "the old one stays"; silence; rm "$t/notold"
                  expect "that is news until it arrives" 0 "works: healthy" b; told "has a new root CA.*--restore"; later 2
: >"$t/notified"; expect "and once" 0 "works: healthy" b; silent "new root CA"; silence; copies_are 2 "nothing is new"
                  expect "--restore without a name lists them" 0 "^$old   root CA ([0-9A-F]{2}:){9}[0-9A-F]{2}\.\.\.$" b --restore
says "^$(newest)   root CA .*, in use now$"; didnt "restart zap zap-sidecar" "and restarts nothing"
                  expect "--restore" 0 "the proxy works with them" b --restore "$old"; did "restart zap zap-sidecar" "ZAP reads them when it starts"
same "$B/$old" "$V" "something else was put back"; ! grep -q "^UNPROVEN=" "$t/dir/.state" || fail "it is still to be proven"
[ "$(tar -tv --numeric-owner -f "$t/tar" | grep -c '^-rw------- 65532/65532')" = 2 ] || fail "ZAP can't read them: $(tar -tvf "$t/tar")"
copies_are 2 "both had one"
                  expect "once" 0 "the ones in use" b --restore "$old"; didnt "restart zap zap-sidecar" "nothing is restarted"
                  expect "a name that doesn't exist" 1 "there is no copy \"2020-01-01\"" b --restore 2020-01-01; says "^$old "
new=$(newest); echo "b nopage" >"$t/broken"
                  expect "one that the proxy doesn't work with" 1 "doesn't work with them: the proxy is healthy but" b --restore "$new"
same "$B/$old" "$V" "the ones before it are not back"; grep -q "^UNPROVEN=1" "$t/dir/.state" || fail "the next run doesn't look after it"
rm "$t/broken"; touch "$t/offline"
                  expect "offline, no page has to load" 0 "the proxy works with them" b --restore "$new"
rm "$t/offline"; sed '/END CERT/q' "$V/ca/zap-root-ca.pem" >"$t/own-ca"
                  expect "a root CA that is not taken from the volume" 1 "uses another root CA" b --restore "$old"
rm "$t/own-ca"; same "$B/$new" "$V" "the ones before it are not back"; docker restart zap
cp "$B/$old/ca/zap-root-ca.pem" "$V/ca/"; cp "$B/$old/api-key" "$V/"
                  expect "one that was cut short before the restart" 0 "the proxy works with them" b --restore "$old"; did "restart zap zap-sidecar" "that is done now"
echo "exited 0 " >"$t/sidecar-started"
                  expect "--restore with a sidecar that someone stopped" 0 "the proxy works with them" b --restore "$new"; did "restart zap" "that stays off"
rm "$t/sidecar-started"; touch "$t/die"
                  expect "--restore, and the power fails" 137 "putting the root CA" b --restore "$old"
                  expect "the next run starts what is off since then" 0 "works: healthy" b; did "up b" "that is no proxy that someone stopped"
: >"$t/running"; rm -r "$V"; : >"$t/notified"
                  expect "the containers are gone, too: --status" 1 "^root CA +ZAP has none now; copies from before are in $B$" b --status; says "^zap +missing: someone stopped or removed it$"
                  expect "--restore starts new ones first" 0 "the proxy works with them" b --restore "$old"; did "up b" "with an empty volume"
same "$B/$old" "$V" "something else was put back"; copies_are 3 "the ones that ZAP made in between have a copy"; silent "new root CA"
later 3; lose; : >"$t/notified"
                  expect "a lost volume, found by hand" 0 "has a new root CA" b --apply; expect "is no news in the night" 0 "works: healthy" b; silence
mkdir -p "$B/hello/ca"; sed '2s/.*/aGVsbG8=/' "$V/ca/zap-root-ca.pem" >"$B/hello/ca/zap-root-ca.pem"
                  expect "the fingerprint is the certificate's SHA-256" 0 "^hello   root CA 2C:F2:4D:BA:5F:B0:A3:0E:26:E8\.\.\.$" b --restore; rm -r "$B/hello"
later 4; echo another-key-for-the-api >"$V/api-key"; : >"$t/notified"
                  expect "a new API key" 0 "copied the root CA and the API key" b; copies_are 5 "it has a copy"; silent "new root CA"; silence
                  expect "--status names the newest copy" 0 "^root CA +copied to $B/$(newest)$" b --status; [ "$(grep -c "$B" "$t/out")" = 1 ] || fail "and others"
later 5

# ---- copies that can't be made ----
echo "no space left on device, visited.example" >"$t/cpfails"; echo one-more-key-for-the-api >"$V/api-key"; latest c 40 3
                  expect "a copy that can't be made" 1 "warning: no copy of the root CA .*: docker cp fails" b; says "^   no space left"; says "works: healthy"
says "not updating without that copy"; didnt "up c" "nothing is started"; did "ping fail" "that is no success"
: >"$t/notified"; expect "the notification says so" 0 "" b --notify-failure; told "no copy of the root CA"; ! grep -q visited.example "$t/notified" || fail "it quotes Docker"
                  expect "--restore doesn't replace what has no copy" 1 "without a copy of them" b --restore "$old"; didnt "restart zap zap-sidecar" "nothing is restarted"
ln -sf /dev/full "$t/dir/.failed"
                  expect "a disk that is so full that nobody can write down why" 1 "works: healthy" b; did "ping fail" "that is no success"; rm "$t/dir/.failed"
rm "$t/cpfails"; [ "$(cat "$V/api-key")" = one-more-key-for-the-api ] || fail "it was replaced"
mv "$B" "$t/copies"; touch "$B"; expect "a folder that can't be written" 1 "no copy .*: can't write there" b; rm "$B"; mv "$t/copies" "$B"
                  expect "when it can be made, the update goes on" 0 "healthy on" c; copies_are 6 "it has a copy"; later 6

whole=$(cat "$V/ca/zap-root-ca.pem")
damaged() { # file, text
  printf '%s' "$2" >"$V/$1"; : >"$t/notified"
                  expect "a damaged $1" 1 "the file $1 in ZAP's volume is damaged" c; did "ping fail" "that is no success"
  copies_are 6 "it isn't copied"; silent "new root CA"; says "works: healthy"
}
damaged ca/zap-root-ca.pem ""
damaged ca/zap-root-ca.pem "$(sed '/PRIVATE/,$d' <<<"$whole")"
damaged ca/zap-root-ca.pem "$(sed '/END PRIVATE/,$d' <<<"$whole")"
damaged ca/zap-root-ca.pem "$(sed '5s/^/\x1b?/' <<<"$whole")"
damaged ca/zap-root-ca.pem "$(sed 5d <<<"$whole")"
damaged ca/zap-root-ca.pem "$(head -c 100000 /dev/zero | tr '\0' A; echo; echo "$whole")"
rm "$V/ca/zap-root-ca.pem"
                  expect "one that is gone, while ZAP runs" 1 "ca/zap-root-ca.pem is gone from ZAP's volume" c; copies_are 6 "nothing is copied"
                  expect "--restore puts it back" 0 "the proxy works with them" c --restore "$(newest)"; [ "$(cat "$V/ca/zap-root-ca.pem")" = "$whole" ] || fail "it doesn't"
damaged api-key ""; damaged api-key too-short; damaged api-key "two words that are long"
                  expect "--restore puts that back, too" 0 "the proxy works with them" c --restore "$(newest)"; same "$B/$(newest)" "$V" "it doesn't"

# ---- where the user has files of his own, and first starts ----
rm -r "$V/api-key" "$V/ca" "$B"; echo "$whole" >"$t/own-ca"; docker restart zap; printf '%s\n' ZAP_CA_FILE=/own.pem ZAP_API_KEY_FILE=/key >"$t/env"; : >"$t/notified"
                  expect "with files of the user's own" 0 "works: healthy" c; silent "copied|no copy"; silence; [ -z "$(ls -A "$B")" ] || fail "something was copied"
                  expect "--status says so" 0 "^root CA +your own" c --status
echo x >"$V/api-key"; echo x >"$V/ca/zap-root-ca.pem"
                  expect "what the volume has from before doesn't matter" 0 "works: healthy" c; silent "copied|no copy"; [ -z "$(ls -A "$B")" ] || fail "it was copied"
rm -r "$V/api-key" "$V/ca" "$t/env" "$t/own-ca"; echo a-key-for-the-api-first >"$V/api-key"
                  expect "a first start that isn't over" 1 "gives no root CA" c; [ -z "$(ls -A "$B")" ] || fail "half of the keys were copied"; silent "no copy"
touch "$t/keyslater"; expect "one that is over during the check" 0 "copied the root CA and the API key" c; same "$B/$(newest)" "$V" "it isn't a copy"
rm -r "$B" "$V/ca"; echo ZAP_CA_FILE=/own.pem >"$t/env"; echo "$whole" >"$t/own-ca"; docker restart zap
                  expect "an API key next to the user's own root CA" 0 "copied the API key to" c; [ "$(ls "$B/$(newest)")" = api-key ] || fail "it wasn't copied"
                  expect "--restore lists it" 0 "^$(newest)   API key only$" c --restore; rm "$t/env" "$t/own-ca"; rm -r "$B"

# ---- the other modes ----
lose;             expect "--check changes nothing" 0 "up to date" c --check; [ ! -e "$B" ] || fail "something was copied"
                  expect "--apply begins with a copy, too" 0 "copied the root CA" c --apply; copies_are 1 "before anything is started"
later 1; touch "$t/lost"; latest d 30 4; : >"$t/notified"
                  expect "an update that loses the volume" 0 "has a new root CA" d; told "has a new root CA"; told "updated"; copies_are 2 "both root CAs have one"

rm -r "$B" "$t/dir/.state"; : >"$t/running"; touch "$t/replaced"; latest e 20 5
REPLACES_BUILT="" expect "a takeover" 0 "healthy on" e; did "cp zap-replaced" "the old container's keys are copied first"; copies_are 1 "both have the same"
rm "$t/replaced"
echo "test-update-check.sh: $n runs passed"

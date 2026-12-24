#!/usr/bin/env bash
# Tests for deploy/update.sh: the copies of the root CA and the API key, and
# --restore. No containers, no network (ci/update-world.sh). Run by the Lint job.
set -euo pipefail
# shellcheck source=ci/update-world.sh
. "$(dirname "$0")/update-world.sh"

export MIN_RELEASE_AGE_HOURS=0
V=$t/volume
copies_are() { [ "$(find "$B" -mindepth 1 -maxdepth 1 | wc -l)" = "$1" ] || fail "$2: $(ls -A "$B")"; }
later() { mv "$B/$(newest)" "$B/2026-01-0$1-000000"; }   # a run in the same second would find its name taken
same() { diff -r -x '*.crt' "$1" "$2" || fail "$3"; }
lose() { rm -rf "$V"; docker restart zap; }   # the volume: ZAP makes new keys

fresh a 100 1
# ---- a copy of each pair of them ----
copies_are 1 "the first run makes one"; same "$B/$(newest)" "$V" "it isn't a copy"
latest b 50 2;    expect "an update" 0 "healthy on" b; copies_are 1 "nothing is new"
[ -z "$(find "$B" -type d ! -perm 700 -o -type f ! -perm 600)" ] || fail "others can read it"
chmod 755 "$B" "$B/$(newest)"; chmod 644 "$B/$(newest)/api-key"
                  expect "a copy that came back from another machine" 0 "works: healthy" b
[ -z "$(find "$B" -type d ! -perm 700 -o -type f ! -perm 600)" ] || fail "others can still read it"
later 1; old=$(newest); lose; mkdir "$B/.new"; touch "$B/.new/half"; : >"$t/notified"; touch "$t/notold"
                  expect "the volume was lost" 0 "has a new root CA" b; copies_are 2 "the old one stays"; silence; rm "$t/notold"
                  expect "that is news until it arrives" 0 "works: healthy" b; told "has a new root CA.*--restore"; later 2
: >"$t/notified"; expect "and once" 0 "works: healthy" b; silent "new root CA"; silence; copies_are 2 "nothing is new"
cp "$B/$old/ca/zap-root-ca.pem" "$V/ca/"; cp "$B/$old/api-key" "$V/"; docker restart zap
                  expect "one that already has a copy is news, too" 0 "has a new root CA" b; told "has a new root CA"; copies_are 2 "it is there"
cp "$B/$(newest)/ca/zap-root-ca.pem" "$V/ca/"; cp "$B/$(newest)/api-key" "$V/"; docker restart zap
                  expect "and the one after it" 0 "has a new root CA" b; : >"$t/notified"
                  expect "--restore without a name lists them" 0 "^$old   root CA ([0-9A-F]{2}:){9}[0-9A-F]{2}\.\.\.$" b --restore
says "^$(newest)   root CA .*, in use now$"; didnt "restart zap zap-sidecar" "and restarts nothing"
                  expect "--restore" 0 "the proxy works with them" b --restore "$old"; did "restart zap zap-sidecar" "ZAP reads them when it starts"
says "^putting the root CA and the API key of $old back$"; says "^browsers that trusted this root CA do again$"
same "$B/$old" "$V" "something else was put back"; ! grep -q "^UNPROVEN=" "$t/dir/.state" || fail "it is still to be proven"
[ "$(tar -tv --numeric-owner -f "$t/tar" | grep -c '^-rw------- 65532/65532')" = 2 ] || fail "ZAP can't read them: $(tar -tvf "$t/tar")"
grep -q '^drwx------ 65532/65532 .* ca/$' <<<"$(tar -tv --numeric-owner -f "$t/tar")" || fail "ZAP can't write next to its root CA: $(tar -tvf "$t/tar")"
copies_are 2 "both had one"
                  expect "once" 0 "the ones in use" b --restore "$old"; didnt "restart zap zap-sidecar" "nothing is restarted"
                  expect "a name that doesn't exist" 1 "there is no copy \"2020-01-01\"" b --restore 2020-01-01; says "^$old "
new=$(newest); echo "b nopage" >"$t/broken"
                  expect "one that the proxy doesn't work with" 1 "doesn't work with them: the proxy is healthy but" b --restore "$new"
same "$B/$old" "$V" "the ones before it are not back"; grep -q "^UNPROVEN=" "$t/dir/.state" || fail "the next run doesn't look after it"
rm "$t/broken"; touch "$t/offline"
                  expect "offline, no page has to load" 0 "the proxy is healthy \(this machine is offline, so no page was loaded\) with them" b --restore "$new"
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
                  expect "with those" 0 "those are the ones in use" b --restore "$old"
touch "$t/diecp"; : >"$t/notified"
                  expect "or it fails before the restart" 137 "putting the root CA" b --restore "$new"
                  expect "then ZAP still has the ones from before" 0 "works: healthy" b; did "restart zap" "it has to be restarted"; did "restart zap-sidecar" "it, too"; silent "new root CA"
                  expect "but not after that run" 0 "those are the ones in use" b --restore "$new"
touch "$t/diecp"; expect "the same, and then the disk is full" 137 "putting the root CA" b --restore "$old"
ln -s /dev/full "$t/dir/.state.tmp"; ln -s /dev/full "$t/dir/.env.tmp"
                  expect "nothing is stopped before all is written" 1 "could not write .*disk full" b; grep -q running "$t/started" || fail "the proxy is off"; rm -f "$t"/dir/.*.tmp
                  expect "with some space, that night ends well" 0 "works: healthy" b; did "restart zap" "it has to be restarted"
                  expect "and that one is back" 0 "the proxy works with them" b --restore "$new"
: >"$t/running"; rm -r "$V"; : >"$t/notified"
                  expect "the containers are gone, too: --status" 1 "^root CA +ZAP has none now; copies from before are in $B$" b --status; says "^zap +missing: someone stopped or removed it$"
                  expect "--restore starts new ones first" 0 "the proxy works with them" b --restore "$old"; did "up b" "with an empty volume"
same "$B/$old" "$V" "something else was put back"; copies_are 3 "the ones that ZAP made in between have a copy"; silent "new root CA"
later 3; lose; : >"$t/notified"
                  expect "a lost volume, found by hand" 0 "has a new root CA" b --apply
                  expect "is news in the night" 0 "works: healthy" b; told "has a new root CA"
: >"$t/notified"; expect "once" 0 "works: healthy" b; silence
later 4; lose;    expect "looking for the copies changes nothing" 0 "^$(newest) " b --restore; [[ "$(newest)" = 2026-01-04-* ]] || fail "it made one"
touch "$t/diestate"; expect "the night that finds a new one is cut short" 137 "" b; expect "the next one tells" 0 "works: healthy" b; told "has a new root CA"
later 5; lose; : >"$t/notified"; touch "$t/notold"
                  expect "one that nobody hears of" 0 "has a new root CA" b; expect "before the old one is back" 0 "the proxy works with them" b --restore "$old"
rm "$t/notold";   expect "is no news any more" 0 "works: healthy" b; silence
print=$(openssl x509 -noout -fingerprint -sha256 <"$V/ca/zap-root-ca.pem"); print=${print#*=}
                  expect "the fingerprint is the one that browsers show" 0 "^$old   root CA ${print:0:29}\.\.\., in use now$" b --restore
mkdir "$B/backup"; cp -R "$B/$old" "$B/backup/"
                  expect "a folder in the wrong place" 0 "^backup   no copy in it$" b --restore; expect "can't be put back" 1 "there is no copy \"backup\"" b --restore backup; rm -r "$B/backup"
touch "$t/theirs"; mkdir "$t/theirs-now"; mv "$B/$old" "$t/theirs-now/"; cp -R "$t/theirs-now/$old" "$B/"; /bin/chmod 755 "$B/$old"
                  expect "a copy that others can read, and the run can't change that" 1 "some that others can read\. To change that: sudo chown -R root: $B; sudo chmod" b; did "ping fail" "that is no success"
rm "$t/theirs";   expect "by hand, it can" 0 "running" b --apply; [ -z "$(find "$B" -perm /077)" ] || fail "others can still read it"; rm -r "$t/theirs-now"
new=$(newest); rm -r "$B/2026-01-04-000000" "$B/2026-01-05-000000" "${B:?}/$new"
echo another-key-for-the-api >"$V/api-key"; : >"$t/notified"
                  expect "a new API key" 0 "copied the root CA and the API key" b; copies_are 4 "it has a copy"; silent "new root CA"; silence
                  expect "--status names the newest copy" 0 "^root CA +copied to $B/$(newest)$" b --status; [ "$(grep -c "$B" "$t/out")" = 1 ] || fail "and others"
later 5; new=$(newest); touch "$t/diecp"
                  expect "another API key next to the same root CA, cut short before the restart" 137 "putting the root CA" b --restore "$old"
                  expect "is not in use then" 0 "the proxy works with them" b --restore "$old"; did "restart zap zap-sidecar" "ZAP reads it when it starts"
                  expect "and back" 0 "the proxy works with them" b --restore "$new"
rm "$V/api-key"; echo ZAP_API_KEY=mine >"$t/env"
                  expect "an API key of the user's own" 0 "copied the root CA to" b; [ "$(ls "$B/$(newest)")" = ca ] || fail "it was copied"
rm -r "$t/env" "${B:?}/$(newest)"; rm -r "$B/$new/ca"; "$t/keys"; cp "$B/$old/ca/zap-root-ca.pem" "$V/ca/"; docker restart zap
                  expect "a copy that only has the key" 0 "^putting the API key of $new back$" b --restore "$new"; says "^the proxy works with it$"; silent "browsers"
cmp "$B/$new/api-key" "$V/api-key" || fail "it isn't there"; rm -r "${B:?}/$new" "${B:?}/$(newest)"
                  expect "both together" 0 "copied the root CA and the API key" b; copies_are 4 "it has a copy"; later 5

# ---- copies that can't be made ----
echo "no space left on device, visited.example" >"$t/cpfails"; echo one-more-key-for-the-api >"$V/api-key"; latest c 40 3
                  expect "a copy that can't be made" 1 "warning: no copy of the root CA .*: docker cp fails" b; says "^   no space left"; says "works: healthy"
says "not updating before that is put right"; didnt "up c" "nothing is started"; did "ping fail" "that is no success"
: >"$t/notified"; expect "the notification says so" 0 "" b --notify-failure; told "no copy of the root CA"; ! grep -q visited.example "$t/notified" || fail "it quotes Docker"
                  expect "--restore doesn't replace what has no copy" 1 "without a copy of them" b --restore "$old"; didnt "restart zap zap-sidecar" "nothing is restarted"
ln -sf /dev/full "$t/dir/.failed"
                  expect "a disk that is so full that nobody can write down why" 1 "works: healthy" b; did "ping fail" "that is no success"; rm "$t/dir/.failed"
rm "$t/cpfails"; [ "$(cat "$V/api-key")" = one-more-key-for-the-api ] || fail "it was replaced"
mv "$B" "$t/copies"; touch "$B"; expect "a folder that can't be written" 1 "no copy .*: can't write there" b; rm "$B"; mv "$t/copies" "$B"
echo "Error response from daemon: Could not find the file /home/zap in container zap" >"$t/cpfails"
                  expect "a docker cp that finds nothing" 1 "finds none in ZAP's volume, although ZAP has one" b; did "ping fail" "that is no success"
                  expect "--status says so" 0 "^root CA +can't be read from ZAP's volume$" b --status; rm "$t/cpfails"
touch "$t/cphangs"; expect "one that doesn't end" 1 "docker cp doesn't come to an end" b; silent "damaged"; rm "$t/cphangs"
echo "no space left on device" >"$t/cplater"
                  expect "an update after which there can be none" 1 "healthy on" c; says "no copy .*: docker cp fails"; did "ping fail" "that is no success"
rm "$t/cpfails";  expect "one that can be made" 0 "up to date" c; copies_are 5 "it has a copy"; later 6

whole=$(cat "$V/ca/zap-root-ca.pem"); new=$(newest)
damaged() { # file, text
  printf '%s' "$2" >"$V/$1"; : >"$t/notified"
                  expect "a damaged $1" 1 "ZAP's volume has a damaged $1, and" c; did "ping fail" "that is no success"
  copies_are 5 "it isn't copied"; silent "new root CA"; says "works: healthy"
}
exchanged() { # line, counted from the one that says so [character]: with another one in its place
  awk -v m="$1" -v by="$2" -v n="${3:-20}" '{ l[NR] = $0 } $0 ~ m { at = NR + by } END { for (i = 1; i <= NR; i++) {
    if (i == at) { c = substr(l[i], n, 1); l[i] = substr(l[i], 1, n - 1) (c == "A" ? "B" : "A") substr(l[i], n + 1) }; print l[i] } }' <<<"$whole"
}
damaged ca/zap-root-ca.pem ""
damaged ca/zap-root-ca.pem "$(sed '/PRIVATE/,$d' <<<"$whole")"
damaged ca/zap-root-ca.pem "$(sed '/END PRIVATE/,$d' <<<"$whole")"
damaged ca/zap-root-ca.pem "$(sed 's/^/\x1b/' <<<"$whole")"
damaged ca/zap-root-ca.pem "$(sed 5d <<<"$whole")"
damaged ca/zap-root-ca.pem "$(head -c 100000 /dev/zero | tr '\0' A; echo; echo "$whole")"
damaged ca/zap-root-ca.pem "$(exchanged "BEGIN PRIVATE" 2)"
damaged ca/zap-root-ca.pem "$(exchanged "END CERT" -2)"
damaged ca/zap-root-ca.pem "$(sed '/PRIVATE/,$d' <<<"$whole"; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1)"
# Its own name, or that of who signed it: then it doesn't look self-signed any more
for at in 20 35 50; do damaged ca/zap-root-ca.pem "$(exchanged "BEGIN CERT" 2 $at)"; damaged ca/zap-root-ca.pem "$(exchanged "BEGIN CERT" 3 $at)"; done
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=signed-by-another -keyout "$t/key" -out "$t/csr" 2>/dev/null
openssl x509 -req -in "$t/csr" -CA "$B/$new/ca/zap-root-ca.pem" -CAkey "$B/$new/ca/zap-root-ca.pem" -set_serial 7 -out "$t/cert" 2>/dev/null
damaged ca/zap-root-ca.pem "$(cat "$t/cert" "$t/key")"; docker restart zap
                  expect "but if ZAP started with one like that, it is one" 0 "has a new root CA" c; copies_are 6 "it has a copy"
                  expect "and the one from before" 0 "the proxy works with them" c --restore "$new"; rm -r "${B:?}/$(newest)"
damaged ca/zap-root-ca.pem "$(sed 5d <<<"$whole")"
latest d 30 4
for how in --apply --rollback; do for state in healthy unhealthy; do echo "$state 0" >"$t/states"
                  expect "$how doesn't stop a proxy that works until then, though it says $state" 3 "nothing changed" c "$how"; [ "$(grep -c 'up\|restart' "$t/log")" = 0 ] || fail "it did"
done; done
echo UNPROVEN=1 >>"$t/dir/.state"
                  expect "nor does the night after the installer was cut short" 3 "nothing changed" c; didnt "up c" "it did"; did "ping fail" "that is no success"
sed -i /^UNPROVEN=/d "$t/dir/.state"
                  expect "--pull says it before the installer stops anything" 1 "nothing downloaded" c --pull; didnt "pull d" "that is what it says"
                  expect "--check, too" 1 "a damaged ca" c --check; says "would not update before that is put right"
echo c >"$t/latest"; cp -R "$B/$new" "$B/2026-01-07-000000"; sed -i 5d "$B/2026-01-07-000000/ca/zap-root-ca.pem"
                  expect "a copy that is damaged, too" 0 "^2026-01-07-000000   damaged$" c --restore
                  expect "can't be put back" 1 "is damaged; nothing changed" c --restore 2026-01-07-000000; didnt "restart zap zap-sidecar" "nothing is restarted"
rm -r "$B/2026-01-07-000000"; echo "c nopage" >"$t/broken"
                  expect "one that the proxy doesn't work with" 1 "putting the ones from before back" c --restore "$old"
same "$B/$new" "$V" "the one with the root CA that was in use is not back"; rm "$t/broken"
                  expect "the night after that starts it again" 0 "works: healthy" c; did "up c" "it does"
rm "$V/ca/zap-root-ca.pem"
                  expect "a root CA that is gone, while ZAP runs" 1 "ca/zap-root-ca.pem is gone from ZAP's volume" c; copies_are 5 "nothing is copied"
                  expect "--restore puts it back" 0 "the proxy works with them" c --restore "$new"; [ "$(cat "$V/ca/zap-root-ca.pem")" = "$whole" ] || fail "it doesn't"
rm -r "$V/ca";    expect "with its whole folder" 1 "ca/zap-root-ca.pem is gone from ZAP's volume" c; copies_are 5 "nothing is copied"
                  expect "--restore puts that back, too" 0 "the proxy works with them" c --restore "$new"; same "$B/$new" "$V" "it doesn't"
damaged api-key ""; damaged api-key too-short; damaged api-key "two words that are long"; damaged api-key "$(cat "$B/$new/api-key")$(printf '\x81')"
for how in --apply --rollback; do echo "unhealthy 0" >"$t/states"
                  expect "$how, when the health check has noticed" 3 "nothing changed" c "$how"; [ "$(grep -c 'up\|restart' "$t/log")" = 0 ] || fail "it did"
done
                  expect "--restore puts that back" 0 "the proxy works with them" c --restore "$new"; same "$B/$new" "$V" "it doesn't"
echo x >"$V/api-key"; echo x >"$V/ca/zap-root-ca.pem"
                  expect "both damaged" 1 "a damaged ca/zap-root-ca.pem and api-key, and" c
                  expect "both are back" 0 "the proxy works with them" c --restore "$new"; same "$B/$new" "$V" "they are not"

# ---- where only one of the two is good ----
cp -R "$B/$new" "$B/2026-01-07-000000"; echo x >"$B/2026-01-07-000000/api-key"; "$t/keys" ca; docker restart zap; : >"$V/api-key"; now=$(cat "$V/ca/zap-root-ca.pem"); touch "$t/full"
                  expect "a root CA without a copy next to a damaged API key, and a full disk" 1 "can't write there" c; says "a damaged api-key, and"
                  expect "--restore doesn't replace that root CA" 1 "without a copy of them" c --restore "$new"; [ "$(cat "$V/ca/zap-root-ca.pem")" = "$now" ] || fail "it does"; rm "$t/full"; : >"$t/notified"
                  expect "the root CA gets a copy" 1 "copied the root CA to" c; says "a damaged api-key, and"; copies_are 7 "it has one"; cmp "$B/$(newest)/ca/zap-root-ca.pem" "$V/ca/zap-root-ca.pem" || fail "another one"
                  expect "once" 1 "a damaged api-key, and" c; copies_are 7 "it has one"; later 8
                  expect "a copy of the root CA with an API key that is damaged, too" 0 "^2026-01-07-000000   root CA .* \(its API key is damaged\)$" c --restore; says "^2026-01-08-000000   root CA .*, in use now$"
                  expect "comes back, with a new API key" 0 "^putting the root CA of 2026-01-07-000000 back$" c --restore 2026-01-07-000000; says "^ZAP gets a new API key"; says "^the proxy works with it$"
[ "$(cat "$V/ca/zap-root-ca.pem")" = "$whole" ] || fail "the root CA isn't back"; grep -qE '^[0-9a-f]{64}$' "$V/api-key" || fail "ZAP has no new API key"
rm -r "$V/ca"; : >"$V/api-key"
                  expect "a root CA that is gone, next to a damaged API key" 1 "ca/zap-root-ca.pem is gone from ZAP's volume" c; says "a damaged api-key, and"
                  expect "that copy helps with both, too" 0 "^the proxy works with it$" c --restore 2026-01-07-000000; says "^ZAP gets a new API key"; key=$(cat "$V/api-key")
                  expect "both have a copy after that" 0 "copied the root CA and the API key" c; later 9
                  expect "without an API key in the copy, a good one stays" 0 "^the proxy works with it$" c --restore 2026-01-08-000000; silent "new API key"; [ "$(cat "$V/api-key")" = "$key" ] || fail "it doesn't"
rm -r "$B/2026-01-07-000000/ca" "$B"/2026-01-0[89]-000000; cp "$B/$new/api-key" "$B/2026-01-07-000000/"; echo x >"$V/ca/zap-root-ca.pem"
                  expect "an API key alone doesn't help a damaged root CA" 1 "needs a root CA, too, and that copy has none; nothing changed" c --restore 2026-01-07-000000; didnt "restart zap zap-sidecar" "nothing is restarted"
                  expect "both do" 0 "the proxy works with them" c --restore "$new"; rm -r "$B/2026-01-07-000000"; copies_are 5 "as before"
cp "$t/dir/.state" "$t/state"; : >"$t/dir/.state"; echo x >"$V/ca/zap-root-ca.pem"
                  expect "and also if the same power cut has emptied .state" 0 "the proxy works with them" c --restore "$new"; same "$B/$new" "$V" "it doesn't"; mv "$t/state" "$t/dir/.state"

# ---- where the user has files of his own, and first starts ----
rm -r "$V/api-key" "$V/ca" "$B"; echo "$whole" >"$t/own-ca"; docker restart zap; printf '%s\n' ZAP_CA_FILE=/own.pem ZAP_API_KEY_FILE=/key >"$t/env"; : >"$t/notified"
                  expect "with files of the user's own" 0 "works: healthy" c; silent "copied|no copy"; silence; [ -z "$(ls -A "$B")" ] || fail "something was copied"
                  expect "--status says so" 0 "^root CA +your own" c --status
echo x >"$V/api-key"; echo x >"$V/ca/zap-root-ca.pem"
                  expect "what the volume has from before doesn't matter" 0 "works: healthy" c; silent "copied|no copy"; [ -z "$(ls -A "$B")" ] || fail "it was copied"
rm -r "$V/api-key" "$V/ca" "$t/env" "$t/own-ca"; echo a-key-for-the-api-first >"$V/api-key"; echo "starting 0" >"$t/states"
                  expect "a first start that isn't over" 1 "gives no root CA" c; [ -z "$(ls -A "$B")" ] || fail "half of the keys were copied"; silent "no copy"
echo "starting 0" >"$t/states"; touch "$t/keyslater"
                  expect "one that is over during the check" 0 "copied the root CA and the API key" c; same "$B/$(newest)" "$V" "it isn't a copy"
rm -r "$B" "$V/ca"; echo ZAP_CA_FILE=/own.pem >"$t/env"; echo "$whole" >"$t/own-ca"; docker restart zap
                  expect "an API key next to the user's own root CA" 0 "copied the API key to" c; [ "$(ls "$B/$(newest)")" = api-key ] || fail "it wasn't copied"
                  expect "--restore lists it" 0 "^$(newest)   API key only$" c --restore; rm "$t/env" "$t/own-ca"; rm -r "$B"

# ---- the other modes ----
lose;             expect "--check changes nothing" 0 "up to date" c --check; [ ! -e "$B" ] || fail "something was copied"
                  expect "--apply begins with a copy, too" 0 "copied the root CA" c --apply; copies_are 1 "before anything is started"
later 1; touch "$t/lost"; echo d >"$t/latest"; : >"$t/notified"
                  expect "an update that loses the volume" 0 "has a new root CA" d; told "has a new root CA"; told "updated"; copies_are 2 "both root CAs have one"

rm -r "$B" "$t/dir/.state"; : >"$t/running"; touch "$t/replaced"; latest e 20 5
REPLACES_BUILT="" expect "a takeover" 0 "healthy on" e; did "cp zap-replaced" "the old container's keys are copied first"; copies_are 1 "both have the same"
rm "$t/replaced"

# ---- a switch that was cut short, and then the keys are damaged ----
later 1; latest f 10 6; touch "$t/dieup"
                  expect "an update that is cut short before anything is stopped" 137 "updating" f; sed -i 5d "$V/ca/zap-root-ca.pem"
                  expect "and a damaged root CA" 3 "nothing changed" f; didnt "up f" "that would be the end of ZAP"
                  expect "--restore lists the copies" 0 "in use now$" f --restore; [ "$(grep -c 'up\|restart' "$t/log")" = 0 ] || fail "it does more than that"
                  expect "one that doesn't exist" 1 "there is no copy" f --restore no-such; [ "$(grep -c 'up\|restart' "$t/log")" = 0 ] || fail "it does more than that"
                  expect "with a name, it comes before the switch" 0 "the next run finishes it" f --restore 2026-01-01-000000; didnt "up f" "that waits"; did "restart zap zap-sidecar" "ZAP reads it"
                  expect "which it does" 0 "healthy on" f; did "up f" "it is one"
echo "test-update-keys.sh: $n runs passed"

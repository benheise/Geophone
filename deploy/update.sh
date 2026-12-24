#!/usr/bin/env bash
# Verify the newest Geophone images and move the running proxy to them. Run by
# geophone-update.timer; also safe to run by hand. deploy/install.sh puts it in
# /opt/geophone. Needs docker (compose, buildx), cosign 3.x, curl, jq, and
# verify-image.sh next to this script.
#
# Each run resolves the "latest" tag of both images to a digest. A build that is
# new here gets its signatures, SBOM and vulnerability attestations and build
# provenance checked on that digest (verify-image.sh), and again before it is
# installed, which happens when
#   - both images were built from the same commit in the same CI run,
#   - they are newer than what runs here (ALLOW_DOWNGRADE=1 overrides), and
#   - this machine first saw them at least MIN_RELEASE_AGE_HOURS ago, which
#     leaves time to notice an unexpected or bad build before it lands. (Not
#     the build time: a build can wait days for its release approval.) A newer
#     build takes the place of one that still waits. When that has gone on for
#     a week, or the newest build has only one of its images, the newest one
#     that has waited long enough is installed.
# Every run, also one that installs nothing, begins with two things:
#   - a copy of the root CA, with its key, and of the API key, if they are new
#     here (backup/, for root only). If that fails, so does the run, and it
#     installs nothing; and
#   - a check that the proxy works: both containers are healthy and a page
#     loads through it. If not, the run fails, unless a build that is due
#     mends it.
# It doesn't switch while this machine is offline, so an outage is not blamed
# on a new build. After switching, the proxy must pass the same check, or the
# previous pair is restored. If that one works, the new one is to blame and is
# not tried again here. If it doesn't either (the port is taken, the disk is
# full), every run tries again and fails until it does. So it does when Docker
# could not start the proxy after a reboot. One that someone stopped or removed
# stays off until the next update. A run cut short after the switch (power loss,
# reboot) is finished by the next run. The volumes (root CA, API key, sessions,
# findings) are never touched, so browsers keep trusting the proxy.
#
# usage: update.sh                   check, and update when a build is due
#        update.sh --status          say whether the proxy works, what runs and
#                                    what waits; changes nothing, and fails if
#                                    the proxy doesn't work
#        update.sh --check           verify the newest build and say what a run
#                                    would do; changes nothing
#        update.sh --pull            --check, and download the images
#        update.sh --rollback        go back to the previous pair, and do not
#                                    install the current one again
#        update.sh --apply           start the containers with the settings as
#                                    they are now in docker-compose.override.yml
#                                    and .env, and check that they work
#        update.sh --restore NAME    put a copy of the root CA and the API key
#                                    back, after the volume was lost. Without
#                                    a name, it lists them, and changes nothing
#        update.sh --notify-failure  tell NOTIFY_URL why the last run failed
#                                    (OnFailure= hook)
#
# Settings, from the environment or from .env (the environment wins). Compose
# reads .env too, and expands "$" there: write %24 in a URL.
#   GEOPHONE_REPO           owner/repo, spelled as GitHub spells it
#   GEOPHONE_SIDECAR        1 (default), or 0 to run ZAP alone
#   MIN_RELEASE_AGE_HOURS   default 48; 0 installs at once (an urgent fix)
#   MAX_RELEASE_AGE_DAYS    default 21; warn when the newest build is older:
#                           images are rebuilt weekly, so the pipeline has
#                           stopped. 0 turns the warning off
#   CHECK_URLS              pages to fetch through the proxy; one answering is
#                           enough. They show up in ZAP's session. This machine
#                           must be able to load them without the proxy, too
#   NOTIFY_URL              ntfy-style URL: updates, warnings and failures are
#                           POSTed there as plain text. They name this machine
#                           and the builds, not the sites you visit
#   HEALTHCHECK_URL         dead-man's switch such as healthchecks.io: pinged
#                           after a successful run, "<url>/fail" after a failed one
#   GEOPHONE_DIR            default: the folder this script is in
# .env also holds the image references compose uses; .state holds what this
# script needs to remember (current and previous pair, a switch in progress,
# whether the current pair has yet to work or stopped working, the root CA in
# use, and whether nobody has been told yet that it is new, when each build was
# first seen, builds that failed here).
set -euo pipefail
DIR=${GEOPHONE_DIR:-$(dirname "$(readlink -f "$0")")}
cd "$DIR"
[ -e docker-compose.yml ] || [ -e .env ] || { echo "nothing is installed in $DIR (deploy/install.sh does that)" >&2; exit 1; }
umask 077

mode=${1:-update}
say() { echo "$*"; }
# What went wrong is kept in .failed for the notification. That can't take the
# service's log: container logs in it name the sites you visit. Settings that
# err is about go to standard error alone, too.
err() { echo "$*" >&2; [ "$mode" != update ] || { echo "$*" >>.failed; } 2>/dev/null || true; }   # with a full disk, only the log has it
# What a container or Docker says goes to the log or the terminal without
# characters that a terminal obeys.
printable() { LC_ALL=C tr -cd '\n -~'; }
getval() { { sed -n "s/^$2=//p" "$1" 2>/dev/null || true; } | tail -1; }   # file key
edit() { # file awk-program k [line to add]; the program chooses what stays
  # Replaces the file in one step, and never with a cut-off copy (full disk).
  # Exits rather than returns: set -e is off inside "if" and "||".
  [ -e "$1" ] || : >"$1"
  if ! { awk -v k="$3" "$2" "$1" >"$1.tmp" &&
         { [ $# -lt 4 ] || printf '%s\n' "$4" >>"$1.tmp"; } && mv "$1.tmp" "$1"; }; then
    err "could not write $DIR/$1 (disk full?)"; rm -f "$1.tmp"; exit 1
  fi
}
putval() { edit "$1" 'index($0, k) != 1' "$2=" ${3+"$2=$3"}; }   # file key [value]; no value removes the key
setting() { # name default
  local v=${!1:-}
  if [ -z "$v" ]; then
    # Read as compose reads it: quotes around a value, and a comment after it
    v=$(getval .env "$1"); v=${v%$'\r'}
    case "$v" in
      \"*\"*) v=${v#\"}; v=${v%%\"*} ;;
      \'*\'*) v=${v#\'}; v=${v%%\'*} ;;
      *) v=${v%%[[:space:]]#*}; v=${v%"${v##*[![:space:]]}"} ;;
    esac
  fi
  printf '%s' "${v:-$2}"
}
urls() { # name value...; stops at a value that is not an http(s) URL
  local n=$1 u; shift
  for u in "$@"; do
    [[ "$u" =~ ^https?://[^[:space:]$]+$ ]] || { echo "   \"$u\"" >&2; err "$n is not an http(s) URL (write \$ as %24)"; exit 1; }
  done
}
notify() { # text; fails if it could not be sent
  [ -n "$NOTIFY_URL" ] || return 0
  curl -fsS -m 20 -H "Title: geophone-update on $(hostname)" --data-binary "$1" "$NOTIFY_URL" >/dev/null 2>&1 && return 0
  err "could not send the notification to NOTIFY_URL"
  return 1
}
ping_hc() { # [/fail]
  [ -n "$HEALTHCHECK_URL" ] || return 0
  curl -fsS -m 20 --retry 2 -o /dev/null "${HEALTHCHECK_URL%/}${1:-}" 2>/dev/null || true
}

# Before the other settings: a mistake in one of those is news, too
NOTIFY_URL=$(setting NOTIFY_URL "")
HEALTHCHECK_URL=$(setting HEALTHCHECK_URL "")
case "$mode" in
  update | --status | --check | --pull | --rollback | --apply | --restore) ;;
  --notify-failure)
    urls NOTIFY_URL ${NOTIFY_URL:+"$NOTIFY_URL"}
    why=$(head -c 2500 .failed 2>/dev/null || true)
    free=$(df --output=avail . 2>/dev/null | tail -n 1 | tr -d ' ') || free=""
    [ "$free" != 0 ] || why="${why:+$why
}The disk is full."
    notify "The nightly Geophone run on $(hostname) failed: ${why:-it was stopped, or ended without saying why.}

The whole log: journalctl -u geophone-update" || true
    exit 0 ;;
  *) err "usage: update.sh [--status | --check | --pull | --rollback | --apply | --restore NAME | --notify-failure]"; exit 2 ;;
esac

# One run at a time: the timer and a run by hand must not both replace the
# containers and write the state.
command -v flock >/dev/null 2>&1 || { err "flock is not installed (or not on root's PATH)"; exit 1; }
exec 9>"$DIR/.update.lock"
busy=""   # is another one at work?
flock -n 9 || busy=1
if [ "$mode" = --status ]; then
  flock -u 9   # it only looks, and must not make the timer's run pass
elif [ -n "$busy" ]; then
  say "another update.sh is running here; nothing done"
  if [ "$mode" = update ]; then exit 0; else exit 1; fi
fi
TMP=$(mktemp -d)
complete=""   # set where a run ends well
# shellcheck disable=SC2329  # called by the EXIT trap
on_exit() {
  local rc=$?   # after a signal, the status of whatever came last: 0, often enough
  rm -rf "$TMP"
  [ "$mode" = update ] || return 0
  if [ -n "$complete" ]; then rm -f .failed; return 0; fi
  [ "$rc" != 0 ] || echo "the run was stopped before it was done" >>.failed || true
  ping_hc /fail
}
trap on_exit EXIT
[ "$mode" != update ] || : >.failed
[ -e docker-compose.yml ] || { err "docker-compose.yml is missing in $DIR; run the installer again to get it back"; exit 1; }
for t in docker cosign curl jq; do
  command -v "$t" >/dev/null 2>&1 || { err "$t is not installed (or not on root's PATH)"; exit 1; }
done
docker version >/dev/null 2>&1 || { err "Docker's service does not answer"; exit 1; }

REPO=$(setting GEOPHONE_REPO benheise/Geophone)
SIDECAR=$(setting GEOPHONE_SIDECAR 1)
MIN_AGE=$(setting MIN_RELEASE_AGE_HOURS 48)
MAX_AGE_D=$(setting MAX_RELEASE_AGE_DAYS 21)
CHECK_URLS=$(setting CHECK_URLS "https://github.com/robots.txt https://www.cloudflare.com/robots.txt https://www.mozilla.org/robots.txt")
[[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || { err "GEOPHONE_REPO must be owner/repo"; exit 1; }
[[ "$SIDECAR" =~ ^[01]$ ]] || { err "GEOPHONE_SIDECAR must be 1 or 0"; exit 1; }
[[ "$MIN_AGE" =~ ^[0-9]+$ ]] || { err "MIN_RELEASE_AGE_HOURS must be a whole number of hours"; exit 1; }
[[ "$MAX_AGE_D" =~ ^[0-9]+$ ]] || { err "MAX_RELEASE_AGE_DAYS must be a whole number of days"; exit 1; }
# shellcheck disable=SC2086  # a list
urls CHECK_URLS $CHECK_URLS
urls NOTIFY_URL ${NOTIFY_URL:+"$NOTIFY_URL"}
urls HEALTHCHECK_URL ${HEALTHCHECK_URL:+"$HEALTHCHECK_URL"}
IMAGE="ghcr.io/${REPO,,}"

# ---- checks on the running containers ----
health() { # container; prints one word
  local s
  s=$(docker inspect -f '{{if ne .State.Status "running"}}{{.State.Status}}{{else if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null) || s=missing
  echo "$s"
}
state_of() { docker inspect -f '{{.Config.Image}} {{.State.Status}} {{.State.ExitCode}} {{.State.Error}}' "$1" 2>/dev/null; }
started() { # container image: has Docker started this container, with this image?
  local image status code error
  read -r image status code error < <(state_of "$1") || return 1
  [ "$image" = "$2" ] || return 1
  # An image whose program can't be run (126 or 127) is at fault itself. Other
  # errors are Docker's: the port is taken, or this machine has lost the address.
  case "$code" in 126 | 127) return 0 ;; esac
  [ -z "$error" ] && [ "$status" != created ]
}
refused() { # container: is it down because Docker could not start it? Nobody stopped it, then
  local status error
  read -r _ status _ error < <(state_of "$1") || return 1
  [ -n "$error" ] || [ "$status" = created ]
}
stopped() { # container: did someone stop, pause or remove it? After anything else, Docker starts it again
  local status error
  read -r _ status _ error < <(state_of "$1") || true   # nothing, or an empty line, if it is gone
  case "$status" in "" | exited | paused) [ -z "$error" ] ;; *) return 1 ;; esac
}
says() { # container: what its last health check answered, if anything
  docker inspect -f '{{with .State.Health}}{{range .Log}}{{json .Output}}{{println}}{{end}}{{end}}' "$1" 2>/dev/null |
    sed '/^$/d' | tail -n 1 | jq -r 'split("\n")[0] // empty' 2>/dev/null | printable || true
}
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ]; }
restarts() { docker inspect -f '{{.RestartCount}}' "$1" 2>/dev/null || echo 0; }
wait_healthy() { # container seconds; prints the final state
  # A container may fail a few times before it works: on a first install, the
  # sidecar exits until ZAP has written the API key. So only 90 s of
  # "unhealthy", ten restarts (Docker's growing pauses make that about 100 s),
  # or the cap, ends the wait.
  local s=missing bad=0 end=$((SECONDS + $2)) before
  before=$(restarts "$1")
  while [ "$SECONDS" -lt "$end" ]; do
    s=$(health "$1")
    case "$s" in
      healthy | created) break ;;   # created: its program can't be run (see started)
      unhealthy) [ "$bad" != 0 ] || bad=$SECONDS; [ $((SECONDS - bad)) -lt 90 ] || break ;;
      starting) bad=0 ;;
      restarting) [ $(($(restarts "$1") - before)) -lt 10 ] || { s="restarting over and over"; break; } ;;
    esac
    sleep 3
  done
  echo "$s"
}
root_ca() { timeout 60 docker exec zap zap-launcher ca 2>/dev/null | head -c 65536; }
# The health check asks ZAP's API. This fetches a page the way a browser
# does: through the published port, TLS re-signed by the root CA, out through
# the egress guard.
page_loads() { # prints why not
  local port u code
  port=$(docker port zap 2>/dev/null | sed -n '1s/.* -> //p')
  [ -n "$port" ] || { echo "publishes no port"; return 1; }
  case "$port" in 0.0.0.0:*) port=127.0.0.1:${port##*:} ;; "[::]:"*) port="[::1]:${port##*:}" ;; esac
  # Sites in ZAP_PASSTHROUGH keep their own certificate, so trust both
  { root_ca && cat /etc/ssl/certs/ca-certificates.crt; } >"$TMP/ca.pem" || { echo "gives no root CA"; return 1; }
  for u in $CHECK_URLS; do
    code=$(curl -s -o /dev/null -m 20 --noproxy '' -x "http://$port" --cacert "$TMP/ca.pem" -w '%{http_code}' "$u" 2>/dev/null) || true
    # The guard and ZAP answer 502 or 504 themselves when they can't fetch
    case "$code" in [234]??) return 0 ;; esac
  done
  echo "   tried $CHECK_URLS" >&2
  echo "loads no page"
  return 1
}
online() { # can this machine reach any of the pages without the proxy?
  local u
  for u in $CHECK_URLS; do
    # Not with -k: a router whose line is down can answer for every site
    if curl -s -o /dev/null -m 20 "$u" 2>/dev/null; then return 0; fi
  done
  return 1
}
page_loads_within() { # seconds; prints why not, and whether that is the network's fault
  local why end=$((SECONDS + $1))
  while :; do
    why=$(page_loads 2>"$TMP/tried") && return 0
    [ "$SECONDS" -lt "$end" ] || break
    sleep 3
  done
  if [ "$why" = "loads no page" ]; then
    if ! online; then
      why="$why, and this machine can't reach them without it either. That is a network problem"
    elif why=$(page_loads 2>"$TMP/tried"); then
      return 0   # the line came back just now
    else
      why="$why, although this machine can reach them without it"
    fi
  fi
  cat "$TMP/tried" >&2
  echo "$why"
  return 1
}
# Prints why the pair doesn't work, or nothing. Fails when that says nothing
# about the images, because Docker did not start them.
why_unhealthy() { # pair
  local z s c want state
  read -r z s _ <<<"$1"
  for c in zap zap-sidecar; do
    if [ "$c" = zap ]; then want=$z; else want=$s; fi
    [ "$want" != - ] || continue
    # A switch that never happened leaves healthy containers of the old pair
    if ! started "$c" "$want"; then
      echo "docker compose did not start the $c container"; return 1
    fi
    if [ "$c" = zap ]; then state=$(wait_healthy zap 420); else state=$(wait_healthy zap-sidecar 240); fi
    if [ "$state" != healthy ]; then echo "the $c container is $state"; return 0; fi
  done
  state=$(page_loads_within "${PAGE_WAIT_SECONDS:-90}") || echo "the proxy is healthy but $state"
}
# What the containers say, for this service's log only (see err). Older builds
# have ZAP's API key in theirs, and the one from before it
show_logs() {
  { says zap; says zap-sidecar; docker compose logs --no-color --tail 8 2>/dev/null; } | printable |
    sed -E 's/^/   /; s/( api\.key = ).*/\1(hidden)/' >&2 || true
}

# ---- a pair of images ----
# Kept in .state as one line: zap-image sidecar-image built-epoch version
# (sidecar-image is "-" when ZAP runs alone)
version_of() { local v; read -r _ _ _ v <<<"$1"; echo "${v:-<none>}"; }
images_of() { local z s; read -r z s _ <<<"$1"; echo "$z $s"; }
alone() { awk '{ $2 = "-" } 1' <<<"$1"; }   # the pair without its sidecar
awake() { # the pair, without its sidecar if someone stopped that
  if [ "$1" != "$(alone "$1")" ] && stopped zap-sidecar; then alone "$1"; else echo "$1"; fi
}
drop_sidecar() {
  putval .env GEOPHONE_SIDECAR_IMAGE; putval .env COMPOSE_PROFILES
  docker rm -f zap-sidecar >/dev/null 2>&1 || true
}
# Compose reads docker-compose.yml, the override file and .env. A mistake in
# one of them must show before anything is stopped. What compose says about it
# can quote a setting, such as the sites in ZAP_PASSTHROUGH, so that goes to
# this service's log only (see err).
compose_ok() {
  GEOPHONE_IMAGE=x docker compose config -q 2>"$TMP/config" && return 0
  sed 's/^/   /' "$TMP/config" >&2
  err "docker compose can't use docker-compose.yml, docker-compose.override.yml or .env in $DIR; nothing changed. The log says why"
  return 1
}
activate() { # pair: point compose at it and start it; fails if compose does
  local z s v out up try cause
  read -r z s _ v <<<"$1"
  putval .env GEOPHONE_IMAGE "$z"
  putval .env GEOPHONE_VERSION "$v"
  if [ "$s" = - ]; then drop_sidecar; else
    putval .env GEOPHONE_SIDECAR_IMAGE "$s"; putval .env COMPOSE_PROFILES sidecar
  fi
  # Whether the new containers work is judged by the checks that follow. Only
  # their absence is dealt with here: a run cut short in the middle of an "up"
  # can leave half-replaced containers, which the next "up" trips over or
  # starts under their temporary names. "down" clears them all (it leaves the
  # volumes alone), and "rm" the sidecar's while ZAP runs. A container that runs
  # under its own name is left alone: Docker may have refused the new one before
  # it touched that.
  for try in 1 2 3; do
    up=0
    out=$(docker compose --progress quiet up -d 2>&1) || up=1
    if started zap "$z" && { [ "$s" = - ] || started zap-sidecar "$s"; }; then break; fi
    [ "$try" != 3 ] || break
    echo "docker compose did not start the containers (attempt $try): $(tail -n 2 <<<"$out")" >&2
    if ! running zap; then
      docker compose --progress quiet down || true
    elif [ "$s" != - ] && ! running zap-sidecar; then
      docker compose --progress quiet rm --stop --force sidecar || true
    fi
  done
  [ "$up" = 0 ] && return 0
  # Its words can quote a setting, host names included (see err)
  tail -n 2 <<<"$out" | sed 's/^/   /' >&2
  cause=$(grep -oiE 'port is already allocated|address already in use|cannot assign requested address|no space left on device' <<<"$out" | head -1) || cause=""
  err "docker compose up failed${cause:+: $cause}. The log says more"
  return 1
}
pull() { # image...
  local i
  for i in "$@"; do
    [ "$i" = - ] || docker pull -q "$i" >/dev/null || { err "could not download $i; nothing changed"; exit 1; }
  done
}
remove_images() { # pair, keeping any image named in the other arguments
  local i keep
  keep=" ${*:2} "
  for i in $(images_of "$1"); do
    [ "$i" = - ] || case "$keep" in *" $i "*) ;; *) docker image rm "$i" >/dev/null 2>&1 || true ;; esac
  done
}

# .state has a line "SKIP=zap-image sidecar-image" for each build not to be
# installed again, and "SEEN=zap-image sidecar-image epoch" for each one that
# waits, in the order this machine first saw them.
lines() { sed -n "s/^$1=//p" .state 2>/dev/null || true; }   # SKIP or SEEN
same_build() { # pair pair: with its sidecar or without, it is the same build
  local z1 s1 z2 s2
  read -r z1 s1 _ <<<"$1"; read -r z2 s2 _ <<<"$2"
  [ "$z1" = "$z2" ] && { [ "$s1" = "$s2" ] || [ "$s1" = - ] || [ "$s2" = - ]; }
}
skipped() { # pair
  local skip
  while read -r skip; do ! same_build "$1" "$skip" || return 0; done < <(lines SKIP)
  return 1
}
skip() { edit .state 'index($0, k) != 1' "SKIP=$(images_of "$1")" "SKIP=$(images_of "$1")"; passed "$1"; }   # pair
first_seen() { # zap-image sidecar-image; prints when both had been seen here
  lines SEEN | awk -v z="$1" -v s="$2" '$1 == z && (s == "-" || $2 == s) && !at { at = $3 } END { print at }'
}
seen_after() { # pair: the builds first seen after it (all of them, if it isn't listed)
  local seen after=()
  while read -r seen; do
    after+=("$seen")
    ! same_build "$1" "$seen" || after=()
  done < <(lines SEEN)
  [ ${#after[@]} = 0 ] || printf '%s\n' "${after[@]}"
}
passed() { # pair: neither it nor the builds seen before it wait any longer
  local left
  left=$(seen_after "$1" | sed 's/^/SEEN=/')
  edit .state 'index($0, k) != 1' "SEEN=" ${left:+"$left"}
}
# The timer starts up to 30 minutes late, so an almost full hour counts as full
hours_since() { echo $((($(date +%s) - $1 + 3000) / 3600)); }   # epoch
# The newest build that has waited long enough, of those first seen here after
# the one that runs, if the first of them was seen at least so many hours ago.
# Prints "zap-image sidecar-image".
waited() { # hours
  local z s at first="" due=""
  while read -r z s at; do
    if [ "$SIDECAR" = 0 ]; then s=-; elif [ "$s" = - ]; then continue; fi
    ! skipped "$z $s" || continue
    first=${first:-$at}
    [ "$(hours_since "$at")" -lt "$MIN_AGE" ] || due="$z $s"
  done < <(seen_after "$cur")   # the first version of this script kept the line of the build it installed
  [ -n "$due" ] && [ "$(hours_since "$first")" -ge "$1" ] && echo "$due"
}

# Start a pair that was installed here before. Sets "why" if it doesn't work,
# or leaves that empty, and fails when compose does. Until neither happens,
# .state says UNPROVEN, and the runs that follow try it again.
restart() { # pair
  local c rc=0 old=""
  if [ "$(getval .state UNPROVEN)" = restore ]; then
    # That was cut short. What still runs may do so with the keys from before,
    # and compose leaves it alone. But nothing is stopped before all is written:
    # with a full disk, this script ends at the first file
    for c in zap zap-sidecar; do ! running "$c" || old="$old $c"; done
  else
    putval .state UNPROVEN 1
  fi
  activate "$1" || rc=1
  for c in $old; do ! running "$c" || docker restart "$c" >/dev/null || rc=1; done
  why=$(why_unhealthy "$1") || true
  [ -n "$why" ] || [ "$rc" = 1 ] || putval .state UNPROVEN
  return "$rc"
}
# Judge the pair that was just activated, and go back if it fails. In .state,
# PENDING_FROM names the pair before it ("none" for a first install), and
# PENDING_BLAME says whether a failure is the new build's fault: 1 or 0, or
# "rollback" if it isn't and the pair before is not to be installed again once
# this one works. With "back" in front, it did fail, and the way back has begun.
settle() {
  local new prev blame reason older
  new=$(getval .state PENDING_TO); prev=$(getval .state PENDING_FROM); blame=$(getval .state PENDING_BLAME)
  [ "$prev" != none ] || prev=""
  older=$(getval .state PREVIOUS)
  if [[ "$blame" != back* ]]; then
    reason=$(why_unhealthy "$new") || [ "$blame" != 1 ] || blame=0
    if [ -z "$reason" ]; then
      putval .state CURRENT "$new"
      putval .state UNPROVEN; putval .state BROKEN
      [ "$blame" != rollback ] || [ -z "$prev" ] || skip "$prev"
      # Where only the sidecar came back, the pair to go back to stays the same
      if [ -n "$prev" ] && ! same_build "$prev" "$new"; then
        putval .state PREVIOUS "$prev"
        # It stays for a rollback without a download; the one before it goes
        # shellcheck disable=SC2046  # two words wanted
        [ -z "$older" ] || remove_images "$older" $(images_of "$new") $(images_of "$prev")
      fi
      putval .state PENDING_TO; putval .state PENDING_FROM; putval .state PENDING_BLAME
      passed "$new"
      say "healthy on $(version_of "$new"); pages load through the proxy"
      return 0
    fi
    err "$(version_of "$new") failed after the switch: $reason"
    show_logs
    if [ "$blame" = 1 ] && { [[ "$reason" == *"network problem"* ]] || ! online; }; then
      err "this machine is offline, so the build is not to blame"
      blame=0
    fi
    blame=back$blame
    putval .state PENDING_BLAME "$blame"
  fi
  if [ -n "$prev" ]; then
    err "going back to $(version_of "$prev")"
    restart "$prev" || true
    err "$(version_of "$prev") after going back: ${why:-healthy, pages load}"
    # shellcheck disable=SC2046  # two words wanted
    remove_images "$new" $(images_of "$prev") $(images_of "${older:-- -}")
  fi
  # The build is to blame only if the one before it works in its place. A disk
  # that is full or a port that is taken stops both, and one that is installed
  # first has none before it.
  if [ "$blame" = back1 ] && [ -n "$prev" ] && [ -z "$why" ]; then
    skip "$new"
  elif [ "$mode" = update ] && [ "$blame" != backrollback ]; then
    err "$(version_of "$new") will be tried again"
  fi
  putval .state PENDING_TO; putval .state PENDING_FROM; putval .state PENDING_BLAME
  return 1
}
switch_to() { # new pair, blame (1, 0 or rollback)
  # From here until settle() has finished, .state says where to go back to
  putval .state PENDING_BLAME "$2"
  putval .state PENDING_FROM "$(getval .state CURRENT | grep . || echo none)"
  putval .state PENDING_TO "$1"
  activate "$1" || true
  settle
}

# ---- copies of the keys ----
# A lost volume takes with it what no image brings back: the root CA that the
# browsers trust, with its private key, and the API key. Each pair of them that
# was ever in use here has one copy, in a folder named after the time it was
# made. None is deleted: after a loss, the newest has the wrong root CA.
saved=""     # the copy of those in use now
unsaved=""   # set if there should be one, and is none
damaged=""   # the files in the volume, or gone from it, without which ZAP won't start again, or not with the same root CA

# The container reads what the whole internet sends it, so a file in its volume
# can be anything. As a stream that is cut off, it leaves its name, its size and
# where it links to behind.
out_of() { # container file; prints it. $TMP/cp has what Docker says about it, $TMP/rc its exit status
  { local rc=0; timeout 60 docker cp "$1:/home/zap/$2" - 2>"$TMP/cp" || rc=$?; echo "$rc" >"$TMP/rc"; } |
    tar -xO 2>/dev/null | head -c 65536 | plain || true
}
plain() { tr -d '\r' | LC_ALL=C tr -c '\n -~' '?'; }   # bytes that no key has don't pass for one
text_of() { [ ! -e "$1" ] || plain <"$1"; }   # file of a copy
is_whole() { # file text: is it what ZAP needs to start?
  case "$1" in
    api-key) [[ "$2" =~ ^\ *[A-Za-z0-9._~-]{16,}\ *$ ]] ;;
    *) awk '
        { sub(/ +$/, "") }
        /^-----BEGIN / { end = $0; sub(/BEGIN/, "END", end); lines = 0; next }
        end == "" { next }
        $0 == end { if (lines) whole[$0] = 1; end = ""; next }
        /^[A-Za-z0-9+\/=]+$/ { lines++; next }
        { exit }
        END { exit !(whole["-----END CERTIFICATE-----"] && whole["-----END PRIVATE KEY-----"]) }' <<<"$2" && belong "$2" ;;
  esac
}
belong() { # text of a root CA: are its certificate and its key a pair, and neither damaged? Sets "sure" if that is certain
  local cert key says
  sure=""
  command -v openssl >/dev/null 2>&1 || return 0
  cert=$(printf '%s\n' "$1" | openssl x509 -noout -pubkey 2>/dev/null) || return 1
  key=$(printf '%s\n' "$1" | openssl pkey -check -pubout 2>/dev/null) || return 1
  # OpenSSL 1.1 says that a key is invalid, but doesn't fail
  [ -n "$cert" ] && [[ "$key" == *"$cert"* && "$key" != *invalid* ]] || return 1
  says=$(printf '%s\n' "$1" | openssl x509 2>/dev/null >"$TMP/cert" && openssl verify -check_ss_sig -no_check_time -CAfile "$TMP/cert" "$TMP/cert" 2>&1) || true
  # Only a self-signed one can be checked. A damaged name can make it look like another
  [[ "$says" != *": OK" ]] || sure=1
  [[ "$says" != *"signature failure"* ]]
}
has() { [ -e "$1/$2" ] && is_whole "$2" "$(text_of "$1/$2")"; }   # copy file: one that ZAP can start with?
usable() { # copy: without its root CA, one that had it is of no use
  if [ -e "$1/ca/zap-root-ca.pem" ]; then has "$1" ca/zap-root-ca.pem; else has "$1" api-key; fi
}
own() { # container file: does it use one of the user's, and not the one in the volume?
  local set=ZAP_CA_FILE; [ "$2" != api-key ] || set='ZAP_API_KEY(_FILE)?'
  grep -qE "^$set=." <<<"$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$1" 2>/dev/null)"
}
no_copy() { # why
  unsaved=1
  err "warning: no copy of the root CA and the API key in $DIR/backup: $1"
}
copy_keys() { # in a run that changes nothing, only see whether they can be copied
  local from=zap f text now pem="" key="" bad=""
  saved="" unsaved="" damaged=""
  docker inspect zap >/dev/null 2>&1 || from="$from-replaced"   # by install.sh, during a takeover
  docker inspect "$from" >/dev/null 2>&1 || return 0
  if [ -n "$changes" ] && [ -d backup ]; then
    # Copies that were brought back from another machine can be anyone's. The
    # timer's run may not change that, only say so
    { rm -rf backup/.new; chown -R "$(id -u):$(id -g)" backup; chmod -R go= backup; } 2>/dev/null || true
    if [ -n "$(find backup ! -type l \( ! -user "$(id -u)" -o -perm /077 \) -print -quit 2>/dev/null)" ]; then
      no_copy "there are some that others can read. To change that: sudo chown -R root: $DIR/backup; sudo chmod -R go= $DIR/backup"
      return 0
    fi
  fi
  now=$(ca_in_use "$from")
  for f in ca/zap-root-ca.pem api-key; do
    ! own "$from" "$f" || continue
    text=$(out_of "$from" "$f")
    if [ "$(cat "$TMP/rc")" = 124 ]; then no_copy "docker cp doesn't come to an end"; return 0; fi
    if [ -z "$text" ] && [ -s "$TMP/cp" ]; then
      if ! grep -qiE 'no such|could not find' "$TMP/cp"; then
        printable <"$TMP/cp" | sed 's/^/   /' >&2
        no_copy "docker cp fails. The log says why"; return 0
      fi
      [ "$f" != api-key ] || continue   # ZAP's launcher makes a new one when it starts
      # So it does with the root CA. Is that what is going on, for the first time?
      [ -n "$now" ] || [[ "$(health "$from")" = *healthy ]] || return 0
      if [ -z "$now" ] && [ -n "$(root_ca)" ]; then no_copy "docker cp finds none in ZAP's volume, although ZAP has one"; return 0; fi
      damaged=$f
      err "warning: the file $f is gone from ZAP's volume. ZAP makes a new root CA when it starts again, unless \"$DIR/update.sh --restore\" puts a copy back"
      continue   # to the API key: that one can be damaged, too
    fi
    # Where the root CA itself doesn't say, the certificate that ZAP started with does
    if ! is_whole "$f" "$text" ||
       { [ "$f" != api-key ] && [ -z "$sure" ] && [ -n "$now" ] && [ "$now" != "$(fingerprint <<<"$text")" ]; }; then
      damaged="${damaged:+$damaged and }$f" bad="${bad:+$bad and }$f"
    elif [ "$f" = api-key ]; then key=$text; else pem=$text; fi
  done
  [[ "$damaged" != ca/* ]] || key=""   # that alone is not worth a copy, a root CA is
  if [ -n "$changes" ] && [ -n "$pem$key" ]; then store "$pem" "$key"; fi   # "": both are the user's own
  [ -z "$bad" ] ||
    err "warning: ZAP's volume has a damaged $bad, and ZAP won't start again with that. \"$DIR/update.sh --restore\" can put an older copy back"
}
store() { # texts of a root CA and an API key; one may be empty
  local new=backup/.new ca known d what="the root CA and the API key"
  if [ -n "$1" ]; then
    # Another one than last time, or, if nobody knows that, than the copies have?
    ca=$(fingerprint <<<"$1")
    known=$(getval .state CA)
    if [ "$known" != "$ca" ]; then
      [ -n "$known" ] || known=$(for d in backup/*/; do ca_of "$d"; done)
      [ -z "$known" ] || grep -qxF "$ca" <<<"$known" || new_ca "$ca"
      putval .state CA "$ca"
    fi
  fi
  for d in backup/*/; do
    # Next to an API key that is damaged, any copy of the root CA will do
    if [ "$1" = "$(text_of "$d/ca/zap-root-ca.pem")" ] && { [ -n "$damaged" ] || [ "$2" = "$(text_of "$d/api-key")" ]; }; then saved=${d%/}; fi
  done
  [ -z "$saved" ] || return 0
  d=backup/$(date +%F-%H%M%S)
  { mkdir -p "$new" &&
      { [ -z "$2" ] || printf '%s\n' "$2" >"$new/api-key"; } &&
      { [ -z "$1" ] || { mkdir "$new/ca" && printf '%s\n' "$1" >"$new/ca/zap-root-ca.pem"; }; } &&
      sync -f "$new" && mv -T "$new" "$d"; } || { rm -rf "$new" || true; no_copy "can't write there"; return 0; }
  saved=$d
  [ -n "$2" ] || what="the root CA"
  [ -n "$1" ] || what="the API key"
  say "copied $what to $DIR/$d"
}
new_ca() { # its fingerprint: say so, and let nobody miss it
  putval .state NEW_CA "$1"
  [ "$mode" = --restore ] || say "$CA_NEWS"   # there, that is what is being dealt with
}
CA_NEWS="Geophone on $(hostname) has a new root CA, which the browsers don't trust. If you didn't replace it, its volume was lost, and \"$DIR/update.sh --restore\" can put the one from before back"
save_keys() {
  local news
  copy_keys
  news=$(getval .state NEW_CA)
  if [ "$mode" = update ] && [ -n "$news" ] &&
     { [ "$news" != "$(getval .state CA)" ] || notify "$CA_NEWS"; }; then putval .state NEW_CA; fi
}
fingerprint() { # reads a PEM file: its certificate's SHA-256, the beginning of what browsers show
  local cert
  cert=$(awk '/BEGIN CERT/ { p = 1; next } /END CERT/ { exit } p')
  [ -z "$cert" ] || { base64 -di <<<"$cert" 2>/dev/null || true; } | sha256sum | cut -c1-20 | tr a-f A-F | sed 's/../&:/g; s/:$//'
}
ca_in_use() { out_of "${1:-zap}" ca/zap-root-ca.crt | fingerprint; }   # container; ZAP's launcher writes that file when it starts
ca_of() { [ ! -e "$1/ca/zap-root-ca.pem" ] || fingerprint <"$1/ca/zap-root-ca.pem"; }   # copy
copies() { # a line for each: its name and root CA
  local d ca now what
  now=$(ca_in_use)
  for d in backup/*/; do
    [ -d "$d" ] || continue
    d=${d%/}; ca=$(ca_of "$d")
    if [ ! -e "$d/ca/zap-root-ca.pem" ] && [ ! -e "$d/api-key" ]; then what="no copy in it"
    elif ! usable "$d"; then what="damaged"
    elif [ -z "$ca" ]; then what="API key only"
    else
      what="root CA $ca..."
      [ ! -e "$d/api-key" ] || has "$d" api-key || what="$what (its API key is damaged)"
      [ "$ca" != "$now" ] || what="$what, in use now"
    fi
    echo "${d##*/}   $what"
  done
}
use_keys() { # copy: put it into the volume, and restart. Sets "why" if the proxy doesn't work with it, and "works" to words for it
  local pair files=() run=(zap)
  why="" works=works
  # With the folder: Docker would make one that ZAP can't write to
  [ ! -e "$1/ca/zap-root-ca.pem" ] || files+=(ca ca/zap-root-ca.pem)
  if has "$1" api-key; then files+=(api-key)
  elif [[ "$damaged" == *api-key ]]; then   # nor would ZAP start with that one, and only a new one can take its place
    od -An -N 32 -tx1 /dev/urandom | tr -d ' \n' >"$TMP/api-key"
    files+=(-C "$TMP" api-key)
  fi
  # If this is cut short, the next run has to restart ZAP: that may still run
  # with the keys from before, or stay off (Docker takes a restart for a stop
  # until it is up again)
  putval .state UNPROVEN restore
  [ ! -e "$1/ca/zap-root-ca.pem" ] || putval .state CA "$(ca_of "$1")"
  # 65532 is the user in the image. The container's own files are read-only;
  # those in its volume are not
  tar -C "$1" --owner=65532 --group=65532 --mode=go= --no-recursion -c "${files[@]}" | docker cp - zap:/home/zap >/dev/null ||
    { why="docker cp fails"; return; }
  damaged=""
  pair=$(awake "$(state_of zap | cut -d' ' -f1) $(state_of zap-sidecar | cut -d' ' -f1)")   # a switch may have been cut short
  [ "$pair" = "$(alone "$pair")" ] || run+=(zap-sidecar)
  docker restart "${run[@]}" >/dev/null || { why="docker restart fails"; return; }
  why=$(why_unhealthy "$pair") || true
  if [[ "$why" == *"network problem"* ]]; then   # that isn't the keys' fault
    why="" works="is healthy (this machine is offline, so no page was loaded)"
  fi
  if [ -z "$why" ] && [ -e "$1/ca/zap-root-ca.pem" ] && [ "$(ca_in_use)" != "$(ca_of "$1")" ]; then
    why="it uses another root CA (is ZAP_CA_FILE set?)"
  fi
  [ -n "$why" ] || putval .state UNPROVEN
}

changes=1   # does this run change anything here?
name=${2:-}; name=${name%/}; name=backup/${name##*/}   # the copy to restore
case "$mode" in
  --status | --check | --pull) changes="" ;;
  --restore) [ "$name" != backup/ ] && usable "$name" || changes="" ;;
esac
[ "$mode" = --status ] || save_keys
# Before the download, and before install.sh stops the containers it replaces
if [ "$mode" = --pull ] && [ -n "$unsaved$damaged" ]; then err "a run would install nothing before that is put right; nothing downloaded"; exit 1; fi
pending=$(getval .state PENDING_TO)
# ZAP goes on with what it read when it started, also when the health check
# says that those files are gone. So what needs a restart waits
if [ -n "$damaged" ] && [ -n "$changes" ] && [ "$mode" != --restore ] && [[ "$(health zap)" = *healthy ]] &&
   { [ "$mode" != update ] || [ -n "$pending$(getval .state UNPROVEN)" ]; }; then
  err "nothing changed: this would restart ZAP, which still runs with what it read when it started"
  exit 3   # install.sh knows by that that nothing was touched
fi

# ---- a switch that was cut short: finish it first ----
# But not with keys that ZAP won't start with: those are replaced before that
if [ -n "$pending" ] && [ -n "$changes" ] && { [ "$mode" != --restore ] || [ -z "$damaged" ]; }; then
  compose_ok || exit 1
  blame=$(getval .state PENDING_BLAME)
  if [[ "$blame" = back* ]]; then
    say "$(version_of "$pending") failed here, and going back from it was cut short; doing that now"
  else
    say "the last switch, to $(version_of "$pending"), was cut short before its checks; checking it now"
    activate "$pending" || true
  fi
  settle || exit 1
  if [ "$mode" = --rollback ] && [ "$blame" = rollback ]; then
    say "that was the rollback, and it is done"   # another one would go back to the build that this one left
    exit 0
  fi
fi
cur=$(getval .state CURRENT)

# ---- the sidecar was turned off: that needs no new build, so no wait ----
if [ "$SIDECAR" = 0 ] && [ -n "$cur" ] && [ "$cur" != "$(alone "$cur")" ] && [[ "$mode" = update || "$mode" = --apply ]]; then
  say "the sidecar is turned off (GEOPHONE_SIDECAR=0); removing it"
  drop_sidecar
  putval .state CURRENT "$(alone "$cur")"
  # shellcheck disable=SC2046  # two words wanted
  remove_images "$cur" "${cur%% *}" $(images_of "$(getval .state PREVIOUS)")
  cur=$(alone "$cur")
fi

if [ "$mode" = --rollback ]; then
  prev=$(getval .state PREVIOUS)
  if [ -z "$prev" ] || same_build "$prev" "$cur"; then err "there is no previous build to go back to"; exit 1; fi
  if skipped "$prev"; then
    err "already running $(version_of "$cur"): you rolled back to it from $(version_of "$prev"). To return to that one, remove its SKIP line from $DIR/.state and run this again"
    exit 1
  fi
  [ "$SIDECAR" = 1 ] || prev=$(alone "$prev")
  compose_ok || exit 1
  say "rolling back: $(version_of "$cur") -> $(version_of "$prev")"
  switch_to "$prev" rollback || exit 1
  say "$(version_of "$cur") will not be installed again here; the next newer build will"
  exit 0
fi

if [ "$mode" = --apply ]; then
  [ -n "$cur" ] || { err "nothing is installed here yet"; exit 1; }
  compose_ok || exit 1
  restart "$cur" || { err "the settings were not applied"; exit 1; }
  if [ -n "$why" ]; then
    show_logs
    err "with the settings as they are now, $why"
    [[ "$why" == *"network problem"* ]] || exit 1
    err "so that says nothing about the settings"
  fi
  say "running $(version_of "$cur") with the settings as they are now"
  if [ "$SIDECAR" = 1 ] && [ "$cur" = "$(alone "$cur")" ]; then
    say "but without the sidecar, which is turned on (GEOPHONE_SIDECAR=1) and not installed: run $DIR/update.sh for that"
  fi
  exit 0
fi

if [ "$mode" = --restore ]; then
  if [ -z "$changes" ]; then
    if [ -e "$name/ca/zap-root-ca.pem" ] || [ -e "$name/api-key" ]; then err "the copy \"${name##*/}\" is damaged; nothing changed"; exit 1; fi
    [ "$name" = backup/ ] || err "there is no copy \"${name##*/}\""
    say "copies of the root CA and the API key in $DIR/backup:"
    copies
    say "to put one back: $DIR/update.sh --restore NAME"
    [ "$name" = backup/ ] || exit 1
    exit 0
  fi
  # .state can be lost with the keys. Then the containers say what runs here
  [ -n "$cur$pending" ] || docker inspect zap >/dev/null 2>&1 || { err "nothing is installed here yet"; exit 1; }
  what="the root CA and the API key" them=them
  has "$name" api-key || what="the root CA" them=it
  [ -e "$name/ca/zap-root-ca.pem" ] || what="the API key" them=it
  if ! docker inspect zap >/dev/null 2>&1; then
    # Docker doesn't remove a volume that a container has, so where one was
    # lost, the containers often are, too
    say "there is no zap container, so this starts one first"
    compose_ok || exit 1
    restart "$cur" || exit 1
    save_keys
  fi
  if [ "$saved" = "$name" ] && [ "$(ca_in_use)" = "$(ca_of "$name")" ] && [ -z "$damaged" ] && [ "$(getval .state UNPROVEN)" != restore ]; then
    say "those are the ones in use"; exit 0
  fi
  [ -z "$unsaved" ] || { err "not replacing the ones in use without a copy of them"; exit 1; }
  if [ "$what" = "the API key" ] && [[ "$damaged" = ca/* ]]; then err "ZAP needs a root CA, too, and that copy has none; nothing changed"; exit 1; fi
  before=$saved
  [ -n "$before" ] || before=$(copies | sed -n 's/ .*in use now$//p' | grep -vxF "${name##*/}" | tail -n 1 | sed 's/^/backup\//') || before=""
  [ "$before" != "$name" ] || before=""
  say "putting $what of ${name##*/} back"
  has "$name" api-key || [[ "$damaged" != *api-key ]] || say "ZAP gets a new API key, because the one that it has is damaged. \"docker exec zap zap-launcher api-key\" shows it"
  use_keys "$name"
  if [ -z "$why" ]; then
    putval .state NEW_CA
    say "the proxy $works with $them"
    [ "$what" = "the API key" ] || say "browsers that trusted this root CA do again"
    [ -z "$(getval .state PENDING_TO)" ] || say "an update to $(version_of "$pending") was cut short here; the next run finishes it"
    exit 0
  fi
  show_logs
  err "the proxy doesn't work with $them: $why"
  if [ -n "$before" ]; then
    use_keys "$before"
    err "putting the ones from before back: ${why:-done, and the proxy $works}"
  fi
  exit 1
fi

if [ "$mode" = --status ]; then
  [ -n "$cur" ] || { say "nothing is installed here yet"; exit 1; }
  row() { printf '%-13s%s\n' "$1" "$2"; }
  rc=0
  prev=$(getval .state PREVIOUS)
  row build "$(version_of "$cur")${prev:+ (before it: $(version_of "$prev"))}"
  for c in zap zap-sidecar; do
    [ "$c" = zap ] || [ "$cur" != "$(alone "$cur")" ] || continue
    state=$(health "$c")
    case "$state" in
      healthy | unhealthy | starting) detail=$(says "$c"); detail=${detail#*healthy: } ;;
      *) detail=""; ! stopped "$c" || detail="someone stopped or removed it"; refused "$c" && detail=$(state_of "$c" | cut -d' ' -f4- | printable) ;;
    esac
    [ "$state" = healthy ] || rc=1
    row "$c" "$state${detail:+: $detail}"
  done
  if why=$(page_loads_within 0); then
    row pages "load through the proxy"
  else
    rc=1
    row pages "the proxy $why"
  fi
  [ -z "$pending" ] || row switch "to $(version_of "$pending") was cut short; the next run finishes it"
  keys=$(copies | sed -n 's/ .*in use now$//p' | tail -n 1)   # several differ in the API key
  if [ -n "$keys" ]; then keys="copied to $DIR/backup/$keys"
  elif own zap ca/zap-root-ca.pem; then keys="your own (ZAP_CA_FILE), not copied"
  elif [ -n "$(ca_in_use)" ]; then keys="not copied yet; the next run does that"
  elif [ "$(health zap)" = healthy ]; then keys="can't be read from ZAP's volume"
  else keys="ZAP has none"; [ -z "$(copies)" ] || keys="$keys now; copies from before are in $DIR/backup"; fi
  row "root CA" "$keys"
  last=""
  while read -r seen; do skipped "$seen" || last=${seen##* }; done < <(seen_after "$cur")
  [ -z "$last" ] || row "next build" "first seen here $(hours_since "$last") h ago, installed $MIN_AGE h after that"
  if [ -n "$busy" ]; then row "update.sh" "another run is at work here, so all this can change"
  elif [ -s .failed ]; then row "last run" "failed:"; sed 's/^/             /' .failed; fi
  exit "$rc"
fi

# ---- a takeover that was cut short ----
# install.sh stops and renames the old containers before their settings are in
# place here. It says what it replaces; the timer doesn't, and must not install
# a proxy without those settings.
if [ -z "$cur" ] && [ -z "${REPLACES_BUILT+x}" ] &&
   { docker inspect zap-replaced || docker inspect zap-sidecar-replaced; } >/dev/null 2>&1; then
  err "the installer was cut short here while it replaced the containers. Run it again: it puts them back first"
  exit 1
fi

# ---- does the proxy that runs here work? ----
# That is asked before the registry, which may not answer, and before a build
# that may not verify, or have to wait: for days, nobody else may ask it.
down=""   # why the proxy has to be started first
if [ -z "$cur" ]; then
  :
elif [ -n "$(getval .state UNPROVEN)" ]; then
  down="did not work when it was last started here"
elif refused zap || { [ "$cur" != "$(alone "$cur")" ] && refused zap-sidecar; }; then
  down="is down: Docker could not start it"
fi
[ -z "$down" ] || say "$(version_of "$cur") $down, so a run starts it again"
broken=""    # why it doesn't work
network=""   # set if that is the network's fault
if [ "$mode" = update ] && [ -n "$cur" ]; then
  was_broken=$(getval .state BROKEN) pair=$cur
  if [ -n "$down" ]; then
    compose_ok || exit 1
    restart "$cur" || why=${why:-docker compose fails, although the containers from before still run}
    broken=$why was_broken=1
  elif stopped zap; then
    docker version >/dev/null 2>&1 || { err "Docker's service no longer answers"; exit 1; }
    pair=""
    say "someone stopped or removed the zap container; it stays off until the next update"
  else
    pair=$(awake "$cur")
    [ "$pair" = "$cur" ] || say "someone stopped or removed the zap-sidecar container; it stays off until the next update"
    broken=$(why_unhealthy "$pair") || true
  fi
  if [ -n "$broken" ]; then
    show_logs
    [[ "$broken" != *"network problem"* ]] || network=1
    err "$(version_of "$cur") does not work: $broken"
    putval .state BROKEN 1
  elif [ -n "$pair" ]; then
    say "$(version_of "$cur") works: healthy, and pages load through it"
    [ -n "$saved$unsaved$damaged" ] || save_keys   # it may have made them only now
    if [ -n "$was_broken" ] && notify "Geophone on $(hostname) works again: $(version_of "$cur")"; then putval .state BROKEN; fi
  fi
fi

# ---- the newest build ----
nothing_to_do() {
  [ -z "$broken$unsaved$damaged" ] || exit 1
  if [ "$mode" = update ]; then ping_hc; complete=1; fi
  exit 0
}
digest_of() { # image name; prints image@digest for its tag "latest"
  local d
  d=$(docker buildx imagetools inspect "$1:latest" --format '{{json .Manifest}}' | jq -r .digest) || d=""
  [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || { err "could not look up $1:latest in the registry"; return 1; }
  echo "$1@$d"
}
verified=""
verify() { # zap-image sidecar-image, by digest
  local i at
  [ "$verified" != "$1 $2" ] || return 0
  # install.sh runs --pull before it stops the containers it replaces, and
  # they stay stopped until the next run is through
  at=$(awk -v p="$1 $2 " 'index($0, p) == 1 { print $3 }' .verified 2>/dev/null) || at=""
  if [ "$(($(date +%s) - ${at:-0}))" -ge 3600 ]; then
    for i in "$1" "$2"; do
      [ "$i" != - ] || continue
      if ! env -u SKIP_PROVENANCE -u COSIGN_KEY -u COSIGN_IGNORE_TLOG -u WORKFLOW_REF GITHUB_REPOSITORY="$REPO" \
             "$DIR/verify-image.sh" "$i" >"$TMP/verify.log" 2>&1; then
        err "$i did not verify; nothing changed"
        err "$(sed 's/^/   /' "$TMP/verify.log")"
        return 1
      fi
    done
  fi
  verified="$1 $2"
}
case "$(uname -m)" in
  aarch64 | arm64) platform=linux/arm64 ;;
  x86_64) platform=linux/amd64 ;;
  *) err "the images are built for arm64 and amd64, not $(uname -m)"; exit 1 ;;
esac
# describe IMAGE@DIGEST: "<build time as epoch> <commit> <ZAP version or ->".
# Read by digest, so covered by the signature on it.
describe() {
  local d created
  d=$(docker buildx imagetools inspect "$1" --format '{{json .Image}}' |
    jq -r --arg p "$platform" '.[$p] | [.created, .config.Labels["org.opencontainers.image.revision"], (.config.Labels["dev.geophone.zap.version"] // "-")] | join(" ")') || return 1
  created=$(date -d "${d%% *}" +%s 2>/dev/null) || return 1
  [[ "$created ${d#* }" =~ ^[0-9]+\ [0-9a-f]{40}\ [0-9A-Za-z.-]+$ ]] || return 1
  echo "$created ${d#* }"
}
# Sets new (the pair), built and rev (its commit). Fails with 2 when the two
# images are from different builds.
read_build() { # zap-image sidecar-image
  local desc zapver sbuilt srev gap
  desc=$(describe "$1") || { err "could not read when $1 was built"; return 1; }
  read -r built rev zapver <<<"$desc"
  if [ "$2" != - ]; then
    desc=$(describe "$2") || { err "could not read when $2 was built"; return 1; }
    read -r sbuilt srev _ <<<"$desc"
    # One CI run builds both on the same runner, minutes apart. A bigger gap
    # means this run fell between the two tags moving.
    gap=$((sbuilt - built)); gap=${gap#-}
    if [ "$rev" != "$srev" ] || [ "$gap" -gt 10800 ]; then
      [ "$built" -le "$sbuilt" ] || built=$sbuilt   # the last time both were
      return 2
    fi
  fi
  new="$1 $2 $built $zapver-$(date -u -d "@$built" +%Y%m%d)-${rev:0:7}"
}
# Images are rebuilt every week. A much older newest build means the pipeline
# has stopped, and "up to date" would hide it.
warn_if_stale() { # [which]
  local msg last age_d=$(((now - built) / 86400))
  if [ "$MAX_AGE_D" -eq 0 ] || [ "$age_d" -le "$MAX_AGE_D" ]; then return 0; fi
  msg="The newest Geophone build ${1:-($(version_of "$new"))} is $age_d days old. Images are rebuilt weekly, so the pipeline has stopped and this proxy is not getting fixes. Check https://github.com/$REPO/actions"
  err "warning: $msg"
  last=$(getval .state STALE_NOTIFIED)
  if [ "$mode" = update ] && [ $((now - ${last:-0})) -ge 604800 ] && notify "$msg"; then putval .state STALE_NOTIFIED "$now"; fi
}

now=$(date +%s)
cur_built=""
[ -z "$cur" ] || read -r _ _ cur_built _ <<<"$cur"
# On a takeover the installer passes the build time of the image it replaces
cur_built=${cur_built:-${REPLACES_BUILT:-}}
zap=$(digest_of "$IMAGE")
side=-
[ "$SIDECAR" = 0 ] || side=$(digest_of "$IMAGE-sidecar")
if [ "$zap $side" = "$(images_of "$cur")" ]; then
  new=$cur built=$cur_built
  warn_if_stale
  say "up to date: $(version_of "$cur")"
  nothing_to_do
fi
registry_time() { # as epoch, from the date of an answer
  local d
  d=$(curl -s -m 20 -o /dev/null -D - https://ghcr.io/v2/ 2>/dev/null | tr -d '\r' | sed -n 's/^[Dd]ate: *//p' | tail -1)
  [ -n "$d" ] && date -d "$d" +%s 2>/dev/null
}
take_waited() { # hours, why: go on with the build that waited prints, if it is newer than what runs
  local due
  due=$(waited "$1") || nothing_to_do
  read -r zap side <<<"$due"
  { read_build "$zap" "$side" && [ "$built" -gt "${cur_built:-0}" ]; } || nothing_to_do
  say "but $2: $(version_of "$new")"
}
rc=0
read_build "$zap" "$side" || rc=$?
if [ "$rc" = 2 ]; then
  msg="the two latest images are not from the same build (a publish is under way?)"
  [ "$mode" != --pull ] || { err "$msg; nothing downloaded. Try again in a few minutes"; exit 1; }
  say "$msg; trying again next time"
  # Or it stopped halfway. That must not hold up the build before it for good,
  # nor hide that no fixes arrive
  warn_if_stale "with both images"
  take_waited 0 "the newest one with both has waited long enough"
elif [ "$rc" != 0 ]; then
  exit 1
else
  say "newest build: $(version_of "$new"), built $(date -u -d "@$built" '+%F %H:%M UTC')"
  if skipped "$zap $side"; then
    warn_if_stale
    say "not installing it: it failed here before, or you rolled back from it. Staying on $(version_of "$cur"). Remove its SKIP line from $DIR/.state to try it again."
    nothing_to_do
  fi
  # A Pi's clock stands still while it is off. Before it is set again, a wait
  # would begin in the past, and be over too soon
  real=$(registry_time) || real=$built
  if [ $((real - now)) -gt 3600 ]; then
    err "this machine's clock is $(((real - now) / 3600)) h behind. Not going on before it is set"
    exit 1
  fi
  since=$(first_seen "$zap" "$side")
  if [ -z "$since" ]; then
    verify "$zap" "$side" || exit 1
    since=$now
    if [ "$mode" = update ]; then edit .state 1 "" "SEEN=$zap $side $now"; fi
  fi
  warn_if_stale

  if [ -n "$cur_built" ] && [ "$built" -lt "$cur_built" ] && [ "${ALLOW_DOWNGRADE:-0}" != 1 ]; then
    # Every build is signed, so an old one put back under "latest" would verify
    err "refusing to go back from what runs here, $(version_of "$cur"), to the older $(version_of "$new") (ALLOW_DOWNGRADE=1 overrides)"
    exit 1
  elif [ "$zap -" != "$(images_of "$cur")" ] && [ "$(hours_since "$since")" -lt "$MIN_AGE" ]; then   # equal: only the sidecar was turned on
    say "it was first seen here $(hours_since "$since") h ago and will be installed $MIN_AGE h after that (MIN_RELEASE_AGE_HOURS). Running: $(version_of "$cur")"
    # Builds that keep coming faster than the wait would never be installed. A
    # week after the first of them was seen, the newest that has waited is due
    take_waited 168 "new builds have come for a week without a pause, so this takes the newest one that has waited"
  fi
fi
verify "$zap" "$side" || exit 1
say "verified: $(version_of "$new")"
compose_ok || exit 1
if [ "$mode" = --check ]; then
  [ -z "$unsaved$damaged" ] || { err "a run now would not update before that is put right"; exit 1; }
  say "a run now would update: $(version_of "$cur") -> $(version_of "$new")"; exit 0
fi
if [ "$mode" = --pull ]; then
  pull "$zap" "$side"
  echo "$zap $side $now" >.verified
  say "downloaded"; exit 0
fi

blame=1
if [ -n "$network" ]; then
  err "not updating before that is over"
  exit 1
elif [ -n "$unsaved$damaged" ]; then
  err "not updating before that is put right"
  exit 1
elif [ -n "$broken" ]; then
  err "warning: updating in case the new build fixes it"
  blame=0   # what is wrong now can fail the checks after any update
fi

say "updating: $(version_of "$cur") -> $(version_of "$new")"
pull "$zap" "$side"   # before touching the containers, so a failed pull changes nothing
switch_to "$new" "$blame" || exit 1
save_keys   # new after a first install; after others, only if the switch lost the volume

msg="Geophone on $(hostname) updated: $(version_of "$cur") -> $(version_of "$new")"
[ -z "$broken" ] || msg="$msg. It mended the proxy, which did not work: $broken"
# The scripts here run as root, so they change only when the installer is run
# again. Say so when the new build's commit carries different ones.
changed=""
while read -r sum f; do
  if curl -fsSL -m 30 -o "$TMP/f" "https://raw.githubusercontent.com/$REPO/$rev/$f" 2>/dev/null &&
     [ "$(sha256sum "$TMP/f" | cut -d' ' -f1)" != "$sum" ]; then changed="$changed ${f##*/}"; fi
done < <(cat .installed 2>/dev/null)
if [ -n "$changed" ]; then
  msg="$msg. This build's$changed differ from the installed ones. To install them, run the installer again (see the README, Automatic updates)."
  say "note: this build's$changed differ from the installed ones; run the installer again to get them"
fi
notify "$msg" || true
[ -z "$unsaved$damaged" ] || exit 1
ping_hc
complete=1

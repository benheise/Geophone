#!/usr/bin/env bash
# Verify the newest Geophone images and move the running proxy to them. Run by
# geophone-update.timer; also safe to run by hand. deploy/install.sh puts it in
# /opt/geophone. Needs docker (compose, buildx), cosign 3.x, curl, jq, and
# verify-image.sh next to this script.
#
# Each run resolves the "latest" tag of both images to a digest, and checks
# signatures, SBOM and vulnerability attestations and build provenance on that
# digest (verify-image.sh). It installs the pair when
#   - both images were built from the same commit in the same CI run,
#   - they are newer than what runs here (ALLOW_DOWNGRADE=1 overrides), and
#   - this machine first saw them at least MIN_RELEASE_AGE_HOURS ago, which
#     leaves time to notice an unexpected or bad build before it lands. (Not
#     the build time: a build can wait days for its release approval.)
# Before switching, it checks that the running proxy can fetch a page, so an
# internet outage is not blamed on a new build. After switching, both
# containers must become healthy AND a page must load through the proxy, or
# the previous pair is restored and the new one is not tried again here. A run
# cut short after the switch (power loss, reboot) is finished by the next run.
# The volumes (root CA, API key, sessions, findings) are never touched, so
# browsers keep trusting the proxy.
#
# usage: update.sh                   check, and update when a build is due
#        update.sh --check           verify the newest build and say what a run
#                                    would do; changes nothing
#        update.sh --pull            --check, and download the images
#        update.sh --rollback        go back to the previous pair, and do not
#                                    install the current one again
#        update.sh --notify-failure  send the last log lines of the update
#                                    service to NOTIFY_URL (OnFailure= hook)
#
# Settings, from the environment or from .env (the environment wins):
#   GEOPHONE_REPO           owner/repo, spelled as GitHub spells it
#   GEOPHONE_SIDECAR        1 (default), or 0 to run ZAP alone
#   MIN_RELEASE_AGE_HOURS   default 48; 0 installs at once (an urgent fix)
#   MAX_RELEASE_AGE_DAYS    default 21; warn when the newest build is older:
#                           images are rebuilt weekly, so the pipeline has
#                           stopped. 0 turns the warning off
#   CHECK_URLS              pages to fetch through the proxy; one answering is
#                           enough. They show up in ZAP's session
#   NOTIFY_URL              ntfy-style URL: updates, warnings and failures are
#                           POSTed there as plain text
#   HEALTHCHECK_URL         dead-man's switch such as healthchecks.io: pinged
#                           after a successful run, "<url>/fail" after a failed one
#   GEOPHONE_DIR            default /opt/geophone
# .env also holds the image references compose uses; .state holds what this
# script needs to remember (current and previous pair, a switch in progress,
# builds that failed here).
set -euo pipefail
DIR=${GEOPHONE_DIR:-/opt/geophone}
cd "$DIR"
umask 077

say() { echo "$*"; }
err() { echo "$*" >&2; }
getval() { { sed -n "s/^$2=//p" "$1" 2>/dev/null || true; } | tail -1; }   # file key
putval() { # file key [value]; no value removes the key
  # Replaces the file in one step, and never with a cut-off copy (full disk).
  # Exits rather than returns: set -e is off inside "if" and "||".
  [ -e "$1" ] || : >"$1"
  if ! { awk -v k="$2=" 'index($0, k) != 1' "$1" >"$1.tmp" &&
         { [ $# -lt 3 ] || printf '%s=%s\n' "$2" "$3" >>"$1.tmp"; } && mv "$1.tmp" "$1"; }; then
    err "could not write $DIR/$1 (disk full?)"; rm -f "$1.tmp"; exit 1
  fi
}
setting() { # name default
  local v=${!1:-}
  [ -n "$v" ] || v=$(getval .env "$1")
  printf '%s' "${v:-$2}"
}
REPO=$(setting GEOPHONE_REPO benheise/Geophone)
SIDECAR=$(setting GEOPHONE_SIDECAR 1)
MIN_AGE=$(setting MIN_RELEASE_AGE_HOURS 48)
MAX_AGE_D=$(setting MAX_RELEASE_AGE_DAYS 21)
CHECK_URLS=$(setting CHECK_URLS "https://github.com/robots.txt https://www.cloudflare.com/robots.txt https://www.mozilla.org/robots.txt")
NOTIFY_URL=$(setting NOTIFY_URL "")
HEALTHCHECK_URL=$(setting HEALTHCHECK_URL "")
[[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || { err "GEOPHONE_REPO must be owner/repo"; exit 1; }
[[ "$SIDECAR" =~ ^[01]$ ]] || { err "GEOPHONE_SIDECAR must be 1 or 0"; exit 1; }
[[ "$MIN_AGE" =~ ^[0-9]+$ ]] || { err "MIN_RELEASE_AGE_HOURS must be a whole number of hours"; exit 1; }
[[ "$MAX_AGE_D" =~ ^[0-9]+$ ]] || { err "MAX_RELEASE_AGE_DAYS must be a whole number of days"; exit 1; }
for u in $CHECK_URLS $NOTIFY_URL $HEALTHCHECK_URL; do
  [[ "$u" =~ ^https?://[^[:space:]]+$ ]] || { err "CHECK_URLS, NOTIFY_URL and HEALTHCHECK_URL must be http(s) URLs"; exit 1; }
done
IMAGE="ghcr.io/${REPO,,}"

notify() { # text
  [ -n "$NOTIFY_URL" ] || return 0
  curl -fsS -m 20 -H "Title: geophone-update on $(hostname)" --data-binary "$1" "$NOTIFY_URL" >/dev/null 2>&1 ||
    err "could not send the notification to NOTIFY_URL"
}
ping_hc() { # [/fail]
  [ -n "$HEALTHCHECK_URL" ] || return 0
  curl -fsS -m 20 --retry 2 -o /dev/null "${HEALTHCHECK_URL%/}${1:-}" 2>/dev/null || true
}

mode=${1:-update}
case "$mode" in
  update | --check | --pull | --rollback) ;;
  --notify-failure)
    log=$(journalctl -u geophone-update.service -n 15 --no-pager -o cat 2>/dev/null || echo "(no journal access)")
    notify "The Geophone update on $(hostname) failed. Last lines of its log (journalctl -u geophone-update):

$log"
    exit 0 ;;
  *) err "usage: update.sh [--check | --pull | --rollback | --notify-failure]"; exit 2 ;;
esac

for t in docker cosign curl jq flock; do
  command -v "$t" >/dev/null 2>&1 || { err "$t is not installed (or not on root's PATH)"; exit 1; }
done
# One run at a time: the timer and a run by hand must not both replace the
# containers and write the state.
exec 9>"$DIR/.update.lock"
flock -n 9 || { say "another update.sh is running here; nothing done"; exit 0; }
TMP=$(mktemp -d)
# shellcheck disable=SC2329  # called by the EXIT trap
on_exit() { local rc=$?; rm -rf "$TMP"; [ "$rc" -eq 0 ] || [ "$mode" != update ] || ping_hc /fail; }
trap on_exit EXIT

# ---- checks on the running containers ----
health() { # container; prints one word
  local s
  s=$(docker inspect -f '{{if ne .State.Status "running"}}{{.State.Status}}{{else if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null) || s=missing
  echo "$s"
}
runs() { # container image: does this container exist with this image?
  [ "$(docker inspect -f '{{.Config.Image}}' "$1" 2>/dev/null)" = "$2" ]
}
wait_healthy() { # container seconds; prints the final state
  # Docker calls a container unhealthy between two starts, which the sidecar
  # goes through on a first install until ZAP has written the API key. So
  # only a state that lasts 90 s, ten restarts (Docker's growing pauses make
  # that about 100 s), or the cap, ends the wait.
  local s=missing bad=0 end=$((SECONDS + $2))
  while [ "$SECONDS" -lt "$end" ]; do
    s=$(health "$1")
    case "$s" in
      healthy) break ;;
      unhealthy) [ "$bad" != 0 ] || bad=$SECONDS; [ $((SECONDS - bad)) -lt 90 ] || break ;;
      starting) bad=0 ;;
    esac
    [ "$(docker inspect -f '{{.RestartCount}}' "$1" 2>/dev/null || echo 0)" -lt 10 ] || { s="restarting over and over"; break; }
    sleep 3
  done
  echo "$s"
}
root_ca() { docker exec zap zap-launcher ca 2>/dev/null; }
# The health check asks ZAP's API. This fetches a page the way a browser
# does: through the published port, TLS re-signed by the root CA, out through
# the egress guard.
page_loads() {
  local port u code
  port=$(docker port zap 2>/dev/null | sed -n '1s/.* -> //p')
  [ -n "$port" ] || { err "   the zap container publishes no port"; return 1; }
  case "$port" in 0.0.0.0:*) port=127.0.0.1:${port##*:} ;; "[::]:"*) port="[::1]:${port##*:}" ;; esac
  # Sites in ZAP_PASSTHROUGH keep their own certificate, so trust both
  { root_ca && cat /etc/ssl/certs/ca-certificates.crt; } >"$TMP/ca.pem" || { err "   no root CA from the container"; return 1; }
  for u in $CHECK_URLS; do
    code=$(curl -s -o /dev/null -m 20 --noproxy '' -x "http://$port" --cacert "$TMP/ca.pem" -w '%{http_code}' "$u" 2>/dev/null) || true
    # The guard and ZAP answer 502 or 504 themselves when they can't fetch
    case "$code" in [234]??) return 0 ;; esac
  done
  err "   none of these loads through the proxy: $CHECK_URLS"
  return 1
}
online() { # can this machine reach any of the pages without the proxy?
  local u
  for u in $CHECK_URLS; do
    # -k: reachability only, nothing is taken from the answer
    if curl -sk -o /dev/null -m 20 "$u" 2>/dev/null; then return 0; fi
  done
  return 1
}
page_loads_within() { # seconds
  local end=$((SECONDS + $1))
  while [ "$SECONDS" -lt "$end" ]; do page_loads 2>/dev/null && return 0; sleep 3; done
  page_loads   # once more, printing why it fails
}
why_unhealthy() { # pair; prints a reason, or nothing when all is well
  local z s c want state
  read -r z s _ <<<"$1"
  for c in zap zap-sidecar; do
    if [ "$c" = zap ]; then want=$z; else want=$s; fi
    [ "$want" != - ] || continue
    # A switch that never happened leaves healthy containers of the old pair
    if ! runs "$c" "$want"; then
      echo "the $c container does not run the new image"; return
    fi
    if [ "$c" = zap ]; then state=$(wait_healthy zap 420); else state=$(wait_healthy zap-sidecar 240); fi
    if [ "$state" != healthy ]; then echo "the $c container is $state"; return; fi
  done
  page_loads_within "${PAGE_WAIT_SECONDS:-90}" || echo "it is healthy but loads no page"
}

# ---- a pair of images ----
# Kept in .state as one line: zap-image sidecar-image built-epoch version
# (sidecar-image is "-" when ZAP runs alone)
activate() { # pair: point compose at it and start it
  local z s v try
  read -r z s _ v <<<"$1"
  putval .env GEOPHONE_IMAGE "$z"
  putval .env GEOPHONE_VERSION "$v"
  if [ "$s" = - ]; then
    putval .env GEOPHONE_SIDECAR_IMAGE; putval .env COMPOSE_PROFILES
    docker rm -f zap-sidecar >/dev/null 2>&1 || true
  else
    putval .env GEOPHONE_SIDECAR_IMAGE "$s"; putval .env COMPOSE_PROFILES sidecar
  fi
  # Whether the new containers work is judged by the checks that follow. Only
  # their absence is dealt with here: a run cut short in the middle of an "up"
  # can leave half-replaced containers that the next "up" trips over, and
  # "down" clears them (it leaves the volumes alone).
  for try in 1 2 3; do
    docker compose --progress quiet up -d || err "docker compose up reported an error (attempt $try)"
    if runs zap "$z" && { [ "$s" = - ] || runs zap-sidecar "$s"; }; then return 0; fi
    [ "$try" = 3 ] || docker compose --progress quiet down || true
  done
}
version_of() { local v; read -r _ _ _ v <<<"$1"; echo "${v:-<none>}"; }
images_of() { local z s; read -r z s _ <<<"$1"; echo "$z $s"; }
remove_images() { # pair, keeping any image named in the other arguments
  local i keep
  keep=" ${*:2} "
  for i in $(images_of "$1"); do
    [ "$i" = - ] || case "$keep" in *" $i "*) ;; *) docker image rm "$i" >/dev/null 2>&1 || true ;; esac
  done
}

# Judge the pair that was just activated, and go back if it fails.
# .state's PENDING_FROM names the pair before it ("none" for a first install),
# PENDING_BLAME whether a failure is the new build's fault.
settle() {
  local new prev blame reason older
  new=$(getval .state PENDING_TO); prev=$(getval .state PENDING_FROM); blame=$(getval .state PENDING_BLAME)
  [ "$prev" != none ] || prev=""
  reason=$(why_unhealthy "$new")
  if [ -z "$reason" ]; then
    older=$(getval .state PREVIOUS)
    putval .state CURRENT "$new"
    if [ -n "$prev" ]; then putval .state PREVIOUS "$prev"; fi
    putval .state PENDING_TO; putval .state PENDING_FROM; putval .state PENDING_BLAME
    # The previous pair stays for a rollback without a download
    # shellcheck disable=SC2046  # two words wanted
    [ -z "$older" ] || remove_images "$older" $(images_of "$new") $(images_of "${prev:-- -}")
    say "healthy on $(version_of "$new"); pages load through the proxy"
    return 0
  fi
  err "$(version_of "$new") failed after the switch: $reason"
  docker compose logs --no-color --tail 8 2>/dev/null | sed 's/^/   /' >&2 || true
  if [ "$blame" = 1 ] && ! online; then
    err "this machine is offline, so the build is not to blame; it will be tried again"
    blame=0
  fi
  if [ "$blame" = 1 ]; then putval .state SKIP "$(images_of "$new")"; fi
  if [ -n "$prev" ]; then
    err "going back to $(version_of "$prev")"
    activate "$prev"
    putval .state CURRENT "$prev"
    reason=$(why_unhealthy "$prev")
    err "$(version_of "$prev") after going back: ${reason:-healthy, pages load}"
    older=$(getval .state PREVIOUS)
    # shellcheck disable=SC2046  # two words wanted
    remove_images "$new" $(images_of "$prev") $(images_of "${older:-- -}")
  fi
  putval .state PENDING_TO; putval .state PENDING_FROM; putval .state PENDING_BLAME
  return 1
}
switch_to() { # new pair, blame (1/0)
  # From here until settle() has finished, .state says where to go back to
  putval .state PENDING_BLAME "$2"
  putval .state PENDING_FROM "$(getval .state CURRENT | grep . || echo none)"
  putval .state PENDING_TO "$1"
  activate "$1"
  settle
}

# ---- a switch that never got its checks: finish it first ----
if [ -n "$(getval .state PENDING_TO)" ] && [[ "$mode" != --check && "$mode" != --pull ]]; then
  say "the last switch, to $(version_of "$(getval .state PENDING_TO)"), was cut short before its checks; checking it now"
  activate "$(getval .state PENDING_TO)"
  settle || exit 1
fi
cur=$(getval .state CURRENT)

if [ "$mode" = --rollback ]; then
  prev=$(getval .state PREVIOUS)
  [ -n "$prev" ] || { err "there is no previous pair to go back to"; exit 1; }
  say "rolling back: $(version_of "$cur") -> $(version_of "$prev")"
  putval .state SKIP "$(images_of "$cur")"
  switch_to "$prev" 0 || exit 1
  say "$(version_of "$cur") will not be installed again here; the next newer build will"
  exit 0
fi

# ---- the newest build ----
verified() { # image name; prints image@digest once every check has passed
  if ! GITHUB_REPOSITORY="$REPO" "$DIR/verify-image.sh" "$1:latest" >"$TMP/verify.log" 2>&1; then
    sed 's/^/   /' "$TMP/verify.log" >&2
    err "$1:latest did not verify; nothing changed"
    return 1
  fi
  sed -n 's/^image: //p' "$TMP/verify.log"
}
case "$(uname -m)" in
  aarch64 | arm64) platform=linux/arm64 ;;
  x86_64) platform=linux/amd64 ;;
  *) err "the images are built for arm64 and amd64, not $(uname -m)"; exit 1 ;;
esac
# describe IMAGE@DIGEST: "<build time as epoch> <commit> <ZAP version or ->".
# Read by digest, so covered by the signature just checked.
describe() {
  local d created
  d=$(docker buildx imagetools inspect "$1" --format '{{json .Image}}' |
    jq -r --arg p "$platform" '.[$p] | [.created, .config.Labels["org.opencontainers.image.revision"], (.config.Labels["dev.geophone.zap.version"] // "-")] | join(" ")') || return 1
  created=$(date -d "${d%% *}" +%s 2>/dev/null) || return 1
  [[ "$created ${d#* }" =~ ^[0-9]+\ [0-9a-f]{40}\ [0-9A-Za-z.-]+$ ]] || return 1
  echo "$created ${d#* }"
}
zap=$(verified "$IMAGE")
desc=$(describe "$zap") || { err "could not read when $zap was built"; exit 1; }
read -r built rev zapver <<<"$desc"
side=-
if [ "$SIDECAR" = 1 ]; then
  side=$(verified "$IMAGE-sidecar")
  desc=$(describe "$side") || { err "could not read when $side was built"; exit 1; }
  read -r sbuilt srev _ <<<"$desc"
  # One CI run builds both on the same runner, minutes apart. A bigger gap
  # means this run fell between the two tags moving.
  gap=$((sbuilt - built)); gap=${gap#-}
  if [ "$rev" != "$srev" ] || [ "$gap" -gt 10800 ]; then
    say "the two latest images are not from the same build (a publish is under way?); trying again next time"
    if [ "$mode" = update ]; then ping_hc; fi
    exit 0
  fi
fi
new="$zap $side $built $zapver-$(date -u -d "@$built" +%Y%m%d)-${rev:0:7}"
new_ver=$(version_of "$new")
now=$(date +%s)
say "verified: $new_ver, built $(date -u -d "@$built" '+%F %H:%M UTC')"

# Images are rebuilt every week. A much older newest build means the pipeline
# has stopped, and "up to date" would hide it.
age_d=$(((now - built) / 86400))
if [ "$MAX_AGE_D" -gt 0 ] && [ "$age_d" -gt "$MAX_AGE_D" ]; then
  msg="The newest Geophone build ($new_ver) is $age_d days old. Images are rebuilt weekly, so the pipeline has stopped and this proxy is not getting fixes. Check https://github.com/$REPO/actions"
  err "warning: $msg"
  last=$(getval .state STALE_NOTIFIED)
  if [ "$mode" = update ] && [ $((now - ${last:-0})) -ge 604800 ]; then notify "$msg"; putval .state STALE_NOTIFIED "$now"; fi
fi

cur_built=$(awk '{print $3}' <<<"$cur")
# On a takeover the installer passes the build time of the image it replaces
[ -n "$cur_built" ] || cur_built=${REPLACES_BUILT:-}
seen=$(getval .state SEEN)
if [ "${seen% *}" = "$(images_of "$new")" ]; then seen=${seen##* }; else
  seen=$now
  if [ "$mode" = update ]; then putval .state SEEN "$(images_of "$new") $now"; fi
fi
# The timer starts up to 30 minutes late, so count an almost full hour as full
age_h=$(((now - seen + 3000) / 3600))
if [ "$(images_of "$new")" = "$(images_of "$cur")" ]; then
  say "up to date"
  if [ "$mode" = update ]; then ping_hc; fi
  exit 0
elif [ "$(images_of "$new")" = "$(getval .state SKIP)" ]; then
  say "not installing it: it failed here before, or you rolled back from it. Staying on $(version_of "$cur"). Remove SKIP from $DIR/.state to try it again."
  if [ "$mode" = update ]; then ping_hc; fi
  exit 0
elif [ -n "$cur_built" ] && [ "$built" -lt "$cur_built" ] && [ "${ALLOW_DOWNGRADE:-0}" != 1 ]; then
  # Every build is signed, so an old one put back under "latest" would verify
  err "refusing to go back from what runs here, $(version_of "$cur"), to the older $new_ver (ALLOW_DOWNGRADE=1 overrides)"
  exit 1
elif [ "$age_h" -lt "$MIN_AGE" ]; then
  say "it was first seen here $age_h h ago and will be installed $MIN_AGE h after that (MIN_RELEASE_AGE_HOURS). Running: $(version_of "$cur")"
  if [ "$mode" = update ]; then ping_hc; fi
  exit 0
fi
if [ "$mode" = --check ]; then say "a run now would update: $(version_of "$cur") -> $new_ver"; exit 0; fi
if [ "$mode" = --pull ]; then
  docker pull -q "$zap" >/dev/null
  [ "$side" = - ] || docker pull -q "$side" >/dev/null
  say "downloaded"; exit 0
fi

# A proxy that can't fetch anything now would fail the checks after any update
blame=1
if [ -n "$cur" ]; then
  if [ "$(health zap)" = healthy ]; then
    if ! page_loads; then
      err "the running proxy can't fetch a page either, so this is a network problem, not a new build's. Not updating."
      exit 1
    fi
  else
    err "warning: the running zap container is $(health zap); updating in case the new build fixes it"
    blame=0
  fi
fi
ca_before=""
if [ -n "$cur" ]; then ca_before=$(root_ca || true); fi

say "updating: $(version_of "$cur") -> $new_ver"
# Pull before touching the running containers, so a failed pull changes nothing
docker pull -q "$zap" >/dev/null
[ "$side" = - ] || docker pull -q "$side" >/dev/null
switch_to "$new" "$blame" || exit 1

msg="Geophone on $(hostname) updated: $(version_of "$cur") -> $new_ver"
if [ -n "$ca_before" ] && [ "$ca_before" != "$(root_ca || true)" ]; then
  msg="$msg. Its root CA changed: browsers need the new one (docker exec zap zap-launcher ca)."
  err "warning: the root CA changed; import the new one into your browser"
fi
# The scripts here run as root, so they change only when the installer is run
# again. Say so when the new build's commit carries different ones.
changed=""
for f in deploy/update.sh scripts/verify-image.sh deploy/portainer-stack.yml; do
  if curl -fsSL -m 30 -o "$TMP/f" "https://raw.githubusercontent.com/$REPO/$rev/$f" 2>/dev/null &&
     ! grep -qx "$(sha256sum "$TMP/f" | cut -d' ' -f1)  $f" .installed; then changed="$changed ${f##*/}"; fi
done
if [ -n "$changed" ]; then
  msg="$msg. This build's$changed differ from the installed ones. To install them, run the installer again (see the README, Automatic updates)."
  say "note: this build's$changed differ from the installed ones; run the installer again to get them"
fi
notify "$msg"
ping_hc

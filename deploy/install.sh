#!/usr/bin/env bash
# Install Geophone with automatic updates on this machine, or put a Geophone
# that already runs here (a Portainer stack, for example) under them.
#
#   sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/benheise/Geophone/main/deploy/install.sh)" install.sh [options]
#   sudo bash deploy/install.sh [options]          # from a clone of the repository
#
# What it does, asking before it installs a package or replaces a container:
#   1. checks the machine and installs what is missing: curl, jq, Docker's
#      compose and buildx plugins, cosign (pinned below by SHA-256). Docker
#      itself must already be there
#   2. puts update.sh, verify-image.sh and a compose file made from
#      deploy/portainer-stack.yml in /opt/geophone. Run without a clone, it
#      takes them from the commit that the newest signed image was built from
#   3. when a "zap" container already runs, writes its settings, port and
#      volumes to docker-compose.override.yml, so the root CA, API key,
#      sessions and findings carry over
#   4. verifies the newest images and starts them (update.sh does this). An
#      existing container is only stopped and renamed until the new one works,
#      and is put back if it doesn't
#   5. installs the nightly timer: it checks that the proxy works, copies the
#      root CA and the API key to /opt/geophone/backup when they are new, and
#      updates
#
# Safe to run again: it refreshes the scripts, the compose file and the units,
# and keeps .env, the override file and the volumes. A compose file that the
# proxy doesn't work with here is replaced by the old one. A run is a
# deliberate act, so it installs the newest build without the wait.
#
# options:
#   --listen ADDR       IPv4 address to publish the proxy on (new installs;
#                       default: this machine's LAN address), or "all"
#   --no-sidecar        run ZAP alone
#   --soak-hours N      install a build only N hours after first seeing it (default 48)
#   --update-time HH:MM when the nightly run starts (default 05:30)
#   --notify URL        ntfy-style URL that hears about updates, failures and
#                       a proxy that stopped working (this machine's name and
#                       the builds, not the sites)
#   --healthcheck URL   dead-man's switch pinged after each run
#   --no-timer          do not install the timer
#   --repo OWNER/REPO   a fork, spelled as GitHub spells it
#   --dir PATH          install folder (default /opt/geophone)
#   --yes               no questions: accept each step
set -euo pipefail

# cosign verifies everything else, so it is pinned by hash. The same version
# and hashes as pihole-hardened's installer, where they were checked against
# Sigstore's own signatures on the binaries.
COSIGN_VERSION=v3.1.6
COSIGN_SHA256_amd64=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6
COSIGN_SHA256_arm64=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334

REPO="" DIR=/opt/geophone YES=0 TIMER=1 LISTEN="" SOAK="" UPDATE_TIME="" NOTIFY="" HCURL="" NO_SIDECAR=0
# bash -c takes the word after the script for $0, also when it is an option
case "$0" in --* | -y | -h) set -- "$0" "$@" ;; esac
while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO=${2:?--repo needs a value}; shift 2 ;;
    --dir) DIR=${2:?--dir needs a value}; shift 2 ;;
    --listen) LISTEN=${2:?--listen needs an address or \"all\"}; shift 2 ;;
    --soak-hours) SOAK=${2:?--soak-hours needs a number}; shift 2 ;;
    --update-time) UPDATE_TIME=${2:?--update-time needs HH:MM}; shift 2 ;;
    --notify) NOTIFY=${2:?--notify needs a URL}; shift 2 ;;
    --healthcheck) HCURL=${2:?--healthcheck needs a URL}; shift 2 ;;
    --no-sidecar) NO_SIDECAR=1; shift ;;
    --no-timer) TIMER=0; shift ;;
    --yes | -y) YES=1; shift ;;
    -h | --help)
      { if [ -n "${BASH_EXECUTION_STRING:-}" ]; then printf '%s\n' "$BASH_EXECUTION_STRING"; else cat "$0"; fi; } |
        sed -n '2,/^set -euo/p' | sed '$d; s/^# \{0,1\}//'
      exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
  esac
done

step() { printf '\n== %s\n' "$*"; }
ok() { printf '   ok  %s\n' "$*"; }
note() { printf '       %s\n' "$*"; }
warn() { printf '   !   %s\n' "$*" >&2 || true; }
die() { printf '\nSTOPPED: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
ask() { # question; true for yes
  local a
  if [ "$YES" = 1 ]; then note "$1 -> yes (--yes)"; return 0; fi
  { : </dev/tty; } 2>/dev/null || die "this needs an answer and there is no terminal: $1 (run again with --yes to accept)"
  printf '   ?   %s [Y/n] ' "$1" >/dev/tty
  read -r a </dev/tty || a=n
  case "${a:-y}" in [Yy]*) return 0 ;; *) return 1 ;; esac
}
trap 'printf "\nSTOPPED: unexpected error at line %s of install.sh (%s)\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

# ---- options and machine ----
[ "$(id -u)" -eq 0 ] || die "run this as root (sudo)."
case "$(uname -s)/$(uname -m)" in
  Linux/aarch64 | Linux/arm64) ARCH=arm64 cosign_sha=$COSIGN_SHA256_arm64 ;;
  Linux/x86_64) ARCH=amd64 cosign_sha=$COSIGN_SHA256_amd64 ;;
  *) die "the images are built for 64-bit Linux on arm64 and amd64, not $(uname -s) $(uname -m)." ;;
esac
[[ "$DIR" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "--dir must be an absolute path without spaces."
DIR=${DIR%/}
case "$DIR/" in /home/* | /root/* | /run/* | /tmp/* | /var/tmp/*) die "--dir cannot be under /home, /root, /run or /tmp: the update service has no access there." ;; esac
is_ipv4() { local o; [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] && for o in "${BASH_REMATCH[@]:1}"; do [ "$o" -le 255 ] || return 1; done; }
[ -z "$LISTEN" ] || [ "$LISTEN" = all ] || is_ipv4 "$LISTEN" || die "--listen takes an IPv4 address or \"all\"."
[ -z "$SOAK" ] || [[ "$SOAK" =~ ^[0-9]+$ ]] || die "--soak-hours takes a whole number of hours."
[ -z "$UPDATE_TIME" ] || [[ "$UPDATE_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || die "--update-time takes HH:MM (24-hour)."
for u in "$NOTIFY" "$HCURL"; do
  [ -z "$u" ] || [[ "$u" =~ ^https?://[^[:space:]$]+$ ]] || die "--notify and --healthcheck take an http(s) URL (write \$ as %24)."
done
ENVF=$DIR/.env
getval() { # key; reads .env as compose and update.sh do
  local v
  v=$({ sed -n "s/^$1=//p" "$ENVF" 2>/dev/null || true; } | tail -1); v=${v%$'\r'}
  case "$v" in
    \"*\"*) v=${v#\"}; v=${v%%\"*} ;;
    \'*\'*) v=${v#\'}; v=${v%%\'*} ;;
    *) v=${v%%[[:space:]]#*}; v=${v%"${v##*[![:space:]]}"} ;;
  esac
  printf '%s' "$v"
}
putval() { # key value
  { awk -v k="$1=" 'index($0, k) != 1' "$ENVF" >"$ENVF.tmp" && printf '%s=%s\n' "$1" "$2" >>"$ENVF.tmp" &&
    chmod 600 "$ENVF.tmp" && mv "$ENVF.tmp" "$ENVF"; } || die "could not write $ENVF (disk full?)"
}
[ -n "$REPO" ] || REPO=$(getval GEOPHONE_REPO)
REPO=${REPO:-benheise/Geophone}
[[ "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || die "'$REPO' is not an OWNER/REPO name."
IMAGE="ghcr.io/${REPO,,}"

step "Checking what is needed"
have docker || die "Docker is not installed. See https://docs.docker.com/engine/install/ and run this again."
docker info >/dev/null 2>&1 || die "Docker's service is not running: sudo systemctl start docker"
pkgs=()
have curl || pkgs+=(curl)
have jq || pkgs+=(jq)
have flock || pkgs+=(util-linux)
have ip || pkgs+=(iproute2)
have pkill || pkgs+=(procps)
docker compose version >/dev/null 2>&1 || pkgs+=(docker-compose-plugin)
docker buildx version >/dev/null 2>&1 || pkgs+=(docker-buildx-plugin)
if [ ${#pkgs[@]} -gt 0 ]; then
  have apt-get || die "install these and run this again: ${pkgs[*]}"
  ask "Install with apt-get: ${pkgs[*]}?" || die "these are required: ${pkgs[*]}"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkgs[@]}" >/dev/null || die "apt-get could not install ${pkgs[*]}. The Docker plugins come from Docker's own apt repository."
fi
case "$(cosign version 2>/dev/null | sed -n 's/^GitVersion:[[:space:]]*v\{0,1\}//p')" in
  [3-9].* | [1-9][0-9].*) ;;
  *)
    ask "Install cosign $COSIGN_VERSION (it verifies the image signatures) in /usr/local/bin?" || die "cosign 3.x is required."
    t=$(mktemp)
    curl -fsSL --retry 3 -o "$t" "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-linux-$ARCH" || die "could not download cosign."
    echo "$cosign_sha  $t" | sha256sum -c - >/dev/null 2>&1 || die "the downloaded cosign has the wrong SHA-256. Nothing was installed."
    install -m 0755 "$t" /usr/local/bin/cosign
    rm -f "$t"; hash -r ;;
esac
ok "docker with compose and buildx, cosign, curl, jq"

# ---- files ----
step "Installing the files in $DIR"
files=(deploy/update.sh scripts/verify-image.sh deploy/portainer-stack.yml
  deploy/geophone-update.service deploy/geophone-update-notify.service deploy/geophone-update.timer)
TMPD=$(mktemp -d)
put_back() { # undo a takeover: the old containers get their names back and start
  local c
  warn "putting the previous containers back"
  (cd "$DIR" && docker compose down >/dev/null 2>&1)
  for c in zap zap-sidecar; do
    if docker inspect "$c-replaced" >/dev/null 2>&1; then
      docker rm -f "$c" >/dev/null 2>&1
      docker rename "$c-replaced" "$c" >/dev/null 2>&1
    fi
    if docker inspect "$c" >/dev/null 2>&1; then
      docker start "$c" >/dev/null 2>&1 || warn "could not start $c; see: docker ps -a"
    fi
  done
  if [ -e "$OVERRIDE" ]; then mv -f "$OVERRIDE" "$OVERRIDE.failed"; fi
  rm -f "$DIR/.state"
}
SWITCHING=0   # 1 while the old containers are stopped and the new ones unproven
# shellcheck disable=SC2329  # called by the EXIT trap, also after a signal
cleanup() {
  # The terminal may be gone (a dropped SSH session): neither a second signal
  # nor a failed write may stop the recovery
  set +e; trap - ERR; trap '' HUP INT TERM PIPE
  rm -rf "$TMPD"
  if [ "$SWITCHING" = 1 ]; then
    SWITCHING=0
    # update.sh may still be switching. Stop it, and wait until it and the
    # docker command it started have let go of its lock
    pkill -TERM -P $$ -f update.sh
    flock -w 180 "$DIR/.update.lock" true
    put_back
  fi
}
trap cleanup EXIT
mkdir -p "$TMPD/deploy" "$TMPD/scripts"
here=$(cd "$(dirname "${BASH_SOURCE[0]:-/nonexistent/x}")" 2>/dev/null && pwd || true)
if [ -n "$here" ] && [ -f "$here/update.sh" ] && [ -f "$here/../scripts/verify-image.sh" ]; then
  for f in "${files[@]}"; do cp "$here/../$f" "$TMPD/$f"; done
  ok "taken from the clone in $(dirname "$here")"
else
  # The signed image index names the commit it was built from. Check that
  # signature here, then fetch the files at exactly that commit.
  digest=$(docker buildx imagetools inspect "$IMAGE:latest" --format '{{json .Manifest}}' | jq -r .digest) || die "could not read $IMAGE:latest."
  cosign verify "$IMAGE@$digest" --certificate-identity "https://github.com/$REPO/.github/workflows/build.yml@refs/heads/main" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>"$TMPD/err" ||
    { tail -3 "$TMPD/err" >&2; die "$IMAGE:latest is not signed by $REPO's build workflow. Nothing was installed."; }
  rev=$(docker buildx imagetools inspect "$IMAGE@$digest" --raw | jq -r '.annotations["org.opencontainers.image.revision"]')
  [[ "$rev" =~ ^[0-9a-f]{40}$ ]] || die "the signed image does not name its commit."
  for f in "${files[@]}"; do
    curl -fsSL --retry 3 -o "$TMPD/$f" "https://raw.githubusercontent.com/$REPO/$rev/$f" ||
      die "could not download $f at commit ${rev:0:12}. If the updater was merged only just now, wait for that build to be published, or run this from a clone."
  done
  ok "taken from commit ${rev:0:12}, named by the signed image"
fi
# The compose file is the Portainer stack with the images, port and network
# range read from .env, so there is one definition to maintain.
{
  echo "# Written by deploy/install.sh from deploy/portainer-stack.yml, and replaced each"
  echo "# time it runs. Put your own settings in docker-compose.override.yml."
  # shellcheck disable=SC2016
  echo 'name: ${GEOPHONE_PROJECT:-geophone}'
  # shellcheck disable=SC2016  # compose's variables, not the shell's
  sed -n '/^services:/,$p' "$TMPD/deploy/portainer-stack.yml" | sed -E \
    -e 's#^( +image: ).*/geophone@sha256:.*#\1${GEOPHONE_IMAGE:?run update.sh}#' \
    -e 's#^( +image: ).*/geophone-sidecar@sha256:.*#\1${GEOPHONE_SIDECAR_IMAGE:-geophone-sidecar:not-installed}#' \
    -e 's#^( +- )"8090:8090"#\1"${GEOPHONE_PORT:-8090:8090}"#' \
    -e 's#^( +- subnet: )172\.30\.213\.0/28#\1${GEOPHONE_SUBNET:-172.30.213.0/28}#' \
    -e 's#^  sidecar:$#&\n    profiles: [sidecar]   \# on or off through COMPOSE_PROFILES in .env#'
} >"$TMPD/docker-compose.yml"
# shellcheck disable=SC2016
grep -q '^    profiles: \[sidecar\]' "$TMPD/docker-compose.yml" &&
  [ "$(grep -cE '^ +[^#]*\$\{GEOPHONE_(IMAGE|SIDECAR_IMAGE|PORT|SUBNET):' "$TMPD/docker-compose.yml")" = 4 ] ||
  die "portainer-stack.yml no longer has the four lines this installer fills in."
base=$(cd "$TMPD" && GEOPHONE_IMAGE=x docker compose -f docker-compose.yml --profile sidecar config --format json) || die "docker compose does not accept the compose file (above)."
install -d -m 0755 "$DIR"
[ -e "$ENVF" ] || install -m 0600 /dev/null "$ENVF"

# ---- what runs here now ----
OVERRIDE=$DIR/docker-compose.override.yml
wait_for_run() { # until no run of update.sh, the nightly one for example, is under way
  if [ ! -e "$DIR/.update.lock" ] || flock -n "$DIR/.update.lock" true; then return; fi
  note "waiting for the update that is running now"
  flock -w 1800 "$DIR/.update.lock" true || die "an update is still running in $DIR. Try again later."
}
wait_for_run
if { docker inspect zap-replaced || docker inspect zap-sidecar-replaced; } >/dev/null 2>&1 &&
   ! grep -q '^CURRENT=.' "$DIR/.state" 2>/dev/null; then
  warn "an earlier run was cut short while it replaced the containers"
  (set +e; trap - ERR; put_back)
fi
OLD=none
if docker inspect zap >/dev/null 2>&1; then
  OLD=other
  [ "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' zap)" != "$DIR" ] || OLD=ours
elif [ -e "$DIR/.state" ]; then
  OLD=ours   # installed before, container removed since
fi
installed() { grep -q '^CURRENT=.' "$DIR/.state" 2>/dev/null; }
# update.sh writes and removes this mark: the build here has yet to work with
# the files as they are now. The nightly runs then try again, and fail.
unproven() { grep -q '^UNPROVEN=.' "$DIR/.state" 2>/dev/null; }
KEPT=$DIR/docker-compose.yml.previous   # the last one that worked, until the new one does
marked=""   # did this run set that mark?
if [ "$OLD" = ours ] && [ -e "$DIR/docker-compose.yml" ]; then
  new=(-f "$TMPD/docker-compose.yml")
  [ ! -e "$OVERRIDE" ] || new+=(-f "$OVERRIDE")
  GEOPHONE_IMAGE=x docker compose --project-directory "$DIR" --env-file "$ENVF" "${new[@]}" config -q ||
    die "this version's compose file does not go with $OVERRIDE and $ENVF (above). Nothing was changed."
  # After a run of this script that was cut short, the file in use may be the
  # one that doesn't work, and the one kept then is still the last that did
  if [ ! -e "$KEPT" ] || ! unproven; then
    cp -p "$DIR/docker-compose.yml" "$KEPT.new"
    mv -f "$KEPT.new" "$KEPT"
  fi
  if installed && ! unproven; then echo "UNPROVEN=1" >>"$DIR/.state"; marked=1; fi
fi
install -m 0755 "$TMPD/deploy/update.sh" "$TMPD/scripts/verify-image.sh" "$DIR/"
install -m 0644 "$TMPD/docker-compose.yml" "$DIR/docker-compose.yml"
# What update.sh compares a new build's files with
(cd "$TMPD" && sha256sum "${files[@]}") >"$DIR/.installed"
ok "docker-compose.yml, update.sh, verify-image.sh"
OLD_SIDE=0
if [ "$OLD" = other ] && docker inspect zap-sidecar >/dev/null 2>&1; then OLD_SIDE=1; fi
if [ "$NO_SIDECAR" = 1 ] || { [ "$OLD" = other ] && [ "$OLD_SIDE" = 0 ]; }; then putval GEOPHONE_SIDECAR 0; fi
SIDECAR=$(getval GEOPHONE_SIDECAR); SIDECAR=${SIDECAR:-1}

free_subnet() { # a /28 no Docker network overlaps; Docker itself is the judge
  local i net=geophone-subnet-probe
  docker network rm "$net" >/dev/null 2>&1 || true
  for i in 0 16 32 48 64 80 96 112 128 144 160 176 192 208 224 240; do
    if docker network create --subnet "172.30.213.$i/28" "$net" >/dev/null 2>&1; then
      docker network rm "$net" >/dev/null
      echo "172.30.213.$i/28"; return
    fi
  done
  return 1
}
# carry NAME SERVICE: the override entries that make the compose service
# behave like the running container NAME. Only what differs from the compose
# file is written. YAML strings are written as JSON, "$" doubled for compose.
carry() {
  local img
  img=$(docker image inspect "$(docker inspect -f '{{.Image}}' "$1")" 2>/dev/null) || img='[{"Config":{}}]'
  docker inspect "$1" | jq -r --argjson img "$img" --argjson base "$base" --arg svc "$2" \
    --arg oldnets "$OLD_NETS" --arg newnet "$SUBNET" --arg sidecar "$SIDECAR" '
    def q: gsub("\\$"; "$$") | @json;
    .[0] as $c | $base.services[$svc] as $b | $img[0].Config as $i
    | ($c.Config.Env // [] | map(select($i.Env != null or test("^(ZAP_|SIDECAR_|JDK_JAVA_OPTIONS=|TZ=)"))) - ($i.Env // [])
       | map(index("=") as $e | {k: .[:$e], v: .[$e + 1:]})
       | map(select(.k != "ZAP_VERSION"))
       | map(if .k == "ZAP_API_ALLOW" and .v != "" then
             .v = (reduce ($oldnets | split(" ")[] | select(. != "")) as $n (.v; split($n) | join($newnet)))
             | if $sidecar == "1" and (.v | contains($newnet) | not) then .v += "," + $newnet else . end
           else . end)) as $all
    | ($all | map(select(.v != ($b.environment[.k] // null)))) as $env
    # Unset, the launcher allows every private range; the stack sets a
    # narrower list, so write the launcher default out
    | (if $svc == "zap" and ($all | any(.k == "ZAP_API_ALLOW") | not) then [{k: "ZAP_API_ALLOW", v: "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"}] else [] end) as $unset
    | ($c.Mounts // [] | map(select(.Type == "bind" or
         (.Type == "volume" and (.Destination | IN("/home/zap", "/share", "/data") | not))))) as $mounts
    | "  \($svc):",
      (if ($env + $unset | length) > 0 then "    environment:", ($env + $unset | .[] | "      \(.k): \(.v | q)") else empty end),
      (if ($mounts | length) > 0 then "    volumes:",
         ($mounts[] | "      - {type: \(.Type), source: \((if .Type == "volume" then "extra-" + (.Name[0:40]) else .Source end) | q), target: \(.Destination | q), read_only: \(.RW | not)}") else empty end),
      (if ($c.Config.Cmd != null and $i.Cmd != null and $c.Config.Cmd != $i.Cmd) then "    command: [\($c.Config.Cmd | map(q) | join(", "))]" else empty end),
      (if ($c.HostConfig.ExtraHosts // [] | length) > 0 then "    extra_hosts: [\($c.HostConfig.ExtraHosts | map(q) | join(", "))]" else empty end),
      (if ($c.HostConfig.Dns // [] | length) > 0 then "    dns: [\($c.HostConfig.Dns | map(q) | join(", "))]" else empty end),
      (if ($c.HostConfig.Memory // 0) > 0 and ($c.HostConfig.Memory | tostring) != ($b.mem_limit // "" | tostring) then "    mem_limit: \($c.HostConfig.Memory)" else empty end)'
}
not_carried() { # container; settings that carry() leaves behind
  local img
  img=$(docker image inspect "$(docker inspect -f '{{.Image}}' "$1")" 2>/dev/null) || img='[{"Config":{}}]'
  docker inspect "$1" | jq -r --argjson img "$img" --arg n "$1" '
    .[0] as $c | $img[0].Config as $i | $c.HostConfig as $h
    | (if ($c.NetworkSettings.Networks | length) > 1 then "\($n): networks \($c.NetworkSettings.Networks | keys | join(", "))" else empty end),
      (if ($h.NetworkMode | IN("host", "none")) then "\($n): network mode \($h.NetworkMode)" else empty end),
      (if $i.User != null and $c.Config.User != $i.User then "\($n): user \($c.Config.User)" else empty end),
      (if ($h.NanoCpus // 0) > 0 or ($h.CpuShares // 0) > 0 or ($h.CpuQuota // 0) > 0 then "\($n): CPU limits" else empty end),
      (if ($h.Devices // [] | length) > 0 then "\($n): devices" else empty end),
      (if ($h.CapAdd // [] | length) > 0 then "\($n): added capabilities \($h.CapAdd | join(", "))" else empty end),
      ($c.Config.Labels // {} | keys[] | select(test("^(com\\.docker\\.|org\\.opencontainers\\.|dev\\.geophone\\.|io\\.portainer\\.)") | not) | "\($n): label \(.)")'
}
volumes_of() { # container; "<compose key> <volume name>" for its named volumes
  docker inspect "$1" | jq -r '.[0].Mounts[]? | select(.Type == "volume")
    | "\({"/home/zap": "zap-data", "/share": "zap-share", "/data": "zap-sidecar-data"}[.Destination] // ("extra-" + .Name[0:40])) \(.Name)"'
}

case "$OLD" in
  ours) ok "an installation from this script; its settings are kept" ;;
  other)
    step "Taking over the running Geophone"
    note "image    $(docker inspect -f '{{.Config.Image}}' zap)"
    [ ! -e "$OVERRIDE" ] || die "$OVERRIDE exists, but the running zap container was not started from $DIR. Move that file away, or remove the container, and run this again."
    docker inspect zap | jq -e '.[0].Mounts | any(.Destination == "/home/zap")' >/dev/null ||
      die "the zap container keeps no data at /home/zap, so this is not a Geophone this script knows. Nothing was changed."
    lost=$({ not_carried zap; [ "$OLD_SIDE" = 0 ] || not_carried zap-sidecar; } | sort -u)
    if [ -n "$lost" ]; then
      warn "these settings of the running containers are NOT carried over; add them to the override file yourself:"
      while read -r l; do warn "  $l"; done <<<"$lost"
    fi
    ask "Replace it (and zap-sidecar), keeping its settings, root CA and data?" || die "left it alone."
    OLD_NETS=$(docker inspect zap | jq -r '.[0].NetworkSettings.Networks | keys[]' | while read -r n; do
      docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' "$n" 2>/dev/null || true; done | tr '\n' ' ')
    SUBNET=$(free_subnet) || die "found no free range in 172.30.213.0/24 for the stack's network."
    putval GEOPHONE_SUBNET "$SUBNET"
    # Compose finds containers by project name: sharing one with the old stack
    # would let either delete the other's
    project=geophone
    [ "$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' zap)" != geophone ] || project=geophone-auto
    putval GEOPHONE_PROJECT "$project"
    rm -f "$DIR/.state"   # from an installation these containers have replaced
    # Its build time, so that it isn't replaced by an older one (update.sh)
    created=$(docker image inspect -f '{{.Created}}' "$(docker inspect -f '{{.Image}}' zap)" 2>/dev/null) || created=""
    REPLACES_BUILT=""
    [ -z "$created" ] || REPLACES_BUILT=$(date -d "$created" +%s 2>/dev/null) || REPLACES_BUILT=""
    export REPLACES_BUILT
    port=$(docker inspect zap | jq -r '[.[0].HostConfig.PortBindings // {} | to_entries[] | .key as $k | .value[]?
      | (if (.HostIp // "") == "" then "" elif (.HostIp | contains(":")) then "[\(.HostIp)]:" else "\(.HostIp):" end) + "\(.HostPort):\($k | sub("/tcp$"; ""))"] | .[]')
    [ "$(grep -c . <<<"$port")" = 1 ] || die "the zap container publishes $(grep -c . <<<"$port") ports; this script handles one. Nothing was changed."
    putval GEOPHONE_PORT "$port"
    {
      echo "# This machine's settings, taken over from the containers that ran here"
      echo "# before. Compose reads this after docker-compose.yml; updates and the"
      echo "# installer leave it alone. After a change: $DIR/update.sh --apply"
      echo "services:"
      carry zap zap
      if [ "$SIDECAR" = 1 ]; then carry zap-sidecar sidecar; fi
      vols=$({ volumes_of zap; if [ "$SIDECAR" = 1 ]; then volumes_of zap-sidecar; fi; } | sort -u)
      if [ -n "$vols" ]; then
        echo "volumes:"
        while read -r key name; do printf '  %s: {external: true, name: "%s"}\n' "$key" "$name"; done <<<"$vols"
      fi
    } >"$TMPD/override.yml"
    (cd "$DIR" && GEOPHONE_IMAGE=x docker compose -f docker-compose.yml -f "$TMPD/override.yml" config -q) ||
      { install -m 0600 "$TMPD/override.yml" "$OVERRIDE.failed"; die "the settings of the running container did not carry over cleanly; see $OVERRIDE.failed. The container was not touched."; }
    ok "port $port and volumes: $(volumes_of zap | awk '{print $2}' | sort -u | paste -sd' ')"
    ok "settings for $OVERRIDE:"
    sed -n '/^services:/,$p' "$TMPD/override.yml" | sed -E 's/^( +ZAP_API_KEY: ).*/\1(not shown)/; s/^/       /'
    ;;
  none)
    step "New installation"
    user=$(docker ps --filter publish=8090 --format '{{.Names}}')
    [ -z "$user" ] || die "the container '$user' already publishes port 8090. If it is a Geophone, rename it to \"zap\" (docker rename $user zap) and run this again to take it over."
    lan=$( (ip -4 route get 1.1.1.1 2>/dev/null || true) | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1)
    LISTEN=${LISTEN:-$lan}
    [ -n "$LISTEN" ] || die "could not find this machine's LAN address; give it with --listen."
    if [ "$LISTEN" = all ]; then putval GEOPHONE_PORT 8090:8090; else putval GEOPHONE_PORT "$LISTEN:8090:8090"; fi
    SUBNET=$(free_subnet) || die "found no free range in 172.30.213.0/24 for the stack's network."
    putval GEOPHONE_SUBNET "$SUBNET"
    if [ ! -e "$OVERRIDE" ]; then
      {
        echo "# This machine's settings. Compose reads this after docker-compose.yml, whose"
        echo "# comments explain each one; updates and the installer leave it alone."
        echo "# After a change: $DIR/update.sh --apply"
        echo "services:"
        echo "  zap:"
        echo "    environment:"
        # The LAN's /24 and this stack's network
        echo "      ZAP_API_ALLOW: \"${lan:+${lan%.*}.0/24,}$SUBNET\""
        echo "      ZAP_PASSTHROUGH: \"\""
        echo "      ZAP_TLS_SKIP_VERIFY: \"\""
      } >"$TMPD/override.yml"
      install -m 0600 "$TMPD/override.yml" "$OVERRIDE"
    fi
    ok "the proxy will listen on $(getval GEOPHONE_PORT)"
    ;;
esac
putval GEOPHONE_REPO "$REPO"
[ -z "$SOAK" ] || putval MIN_RELEASE_AGE_HOURS "$SOAK"
[ -z "$NOTIFY" ] || putval NOTIFY_URL "$NOTIFY"
[ -z "$HCURL" ] || putval HEALTHCHECK_URL "$HCURL"

# ---- start ----
export GEOPHONE_DIR=$DIR MIN_RELEASE_AGE_HOURS=0
updater() { # fails when update.sh does (pipefail)
  wait_for_run
  "$DIR/update.sh" "$@" 2>&1 | sed 's/^/       /'
}
if [ "$OLD" = ours ] && installed; then
  step "Starting the build that runs here with the new files"
  was=$(docker inspect -f '{{.State.Health.Status}}' zap 2>/dev/null) || was=missing
  rc=0; updater --apply || rc=$?
  if [ "$rc" = 0 ]; then
    :
  elif [ "$rc" = 3 ]; then
    # ZAP would not come back from a restart, so the files from before stay, too
    [ ! -e "$KEPT" ] || mv -f "$KEPT" "$DIR/docker-compose.yml"
    [ -z "$marked" ] || sed -i '/^UNPROVEN=/d' "$DIR/.state"
    die "the running containers were not touched. Put a copy of the keys back first (above), then run this again."
  elif [ -e "$KEPT" ] && ! cmp -s "$KEPT" "$DIR/docker-compose.yml"; then
    note "trying it with the docker-compose.yml from before"
    cp -p "$KEPT" "$DIR/docker-compose.yml"
    if updater --apply; then
      rm -f "$KEPT"
      die "it does not work with this version's docker-compose.yml. The previous one is back, and works."
    elif [ "$was" = healthy ]; then
      rm -f "$KEPT"
      die "it works neither with this version's docker-compose.yml nor with the previous one, which is back. See $OVERRIDE and $ENVF, and the messages above."
    fi
    warn "that isn't it, and it was $was before, too; going on to the newest build"
    install -m 0644 "$TMPD/docker-compose.yml" "$DIR/docker-compose.yml"
  elif [ "$was" = healthy ]; then
    die "it does not work with this machine's settings as they are now, $OVERRIDE and $ENVF (above)."
  else
    warn "but it was $was before, too; going on to the newest build"
  fi
fi
step "Verifying the newest images and starting them (a few minutes)"
if [ "$OLD" = other ]; then
  # Verify and download while the old proxy still runs, to keep the gap short
  updater --pull || die "the newest images were not verified and downloaded (above). The running container was not touched."
  # From here until the new ones pass, any exit puts the old containers back
  SWITCHING=1
  for c in zap-sidecar zap; do
    docker inspect "$c" >/dev/null 2>&1 || continue
    docker rm -f "$c-replaced" >/dev/null 2>&1 || true
    docker stop -t 60 "$c" >/dev/null
    docker rename "$c" "$c-replaced"
  done
  # Only now: after a power cut, the containers under their new names tell the
  # next run to undo this first. A run cut short before that left nothing behind
  install -m 0600 "$TMPD/override.yml" "$OVERRIDE"
fi
updater || die "the update did not go through (above)."
# update.sh also ends well when it had nothing to do or another run held its lock
installed || die "update.sh installed nothing (above). Run this again in a few minutes."
! unproven || die "Geophone $(getval GEOPHONE_VERSION) does not work here (above)."
[ "$(docker inspect -f '{{.Config.Image}}' zap 2>/dev/null)" = "$(getval GEOPHONE_IMAGE)" ] || die "the zap container does not run the image that was just installed. See: docker ps -a"
SWITCHING=0
rm -f "$KEPT"
docker rm zap-replaced zap-sidecar-replaced >/dev/null 2>&1 || true
ok "Geophone $(getval GEOPHONE_VERSION) is running"

# ---- timer ----
if [ "$TIMER" = 1 ] && [ -d /run/systemd/system ]; then
  step "Installing the nightly timer"
  for f in geophone-update.service geophone-update-notify.service geophone-update.timer; do
    sed "s#/opt/geophone#$DIR#g" "$TMPD/deploy/$f" >"/etc/systemd/system/$f"
  done
  # The empty OnCalendar= drops every time set before, OnBootSec= included. The
  # first version of this script didn't put that back.
  conf=/etc/systemd/system/geophone-update.timer.d/time.conf
  if [ -n "$UPDATE_TIME" ]; then
    install -d "${conf%/*}"
    printf '[Timer]\nOnCalendar=\nOnCalendar=*-*-* %s\nOnBootSec=2min\n' "$UPDATE_TIME" >"$conf"
  elif [ -e "$conf" ] && ! grep -q '^OnBootSec=' "$conf"; then
    echo "OnBootSec=2min" >>"$conf"
  fi
  systemctl daemon-reload
  systemctl enable --now geophone-update.timer >/dev/null 2>&1 || die "could not enable geophone-update.timer."
  ok "$(systemctl show -p NextElapseUSecRealtime --value geophone-update.timer | sed 's/^/next run: /')"
elif [ "$TIMER" = 1 ]; then
  warn "no systemd here, so no timer. Run $DIR/update.sh on a schedule yourself."
fi
if [ -n "$NOTIFY" ]; then
  if curl -fsS -m 20 -H "Title: Geophone on $(hostname)" --data-binary "Automatic updates are set up. Updates and failures will be reported here." "$NOTIFY" >/dev/null 2>&1
  then ok "test notification sent"; else warn "could not send a test notification to $NOTIFY"; fi
fi

cat <<END

Done. A new build is installed $(getval MIN_RELEASE_AGE_HOURS | grep . || echo 48) hours after this machine first sees it.
  Does the proxy work?              sudo $DIR/update.sh --status
  What would a run install?         sudo $DIR/update.sh --check
  Update now, without the wait:     sudo MIN_RELEASE_AGE_HOURS=0 $DIR/update.sh
  Go back to the previous build:    sudo $DIR/update.sh --rollback
  Log of the nightly runs:          journalctl -u geophone-update
  This machine's settings:          $OVERRIDE
  Copies of the root CA and key:    $DIR/backup (keep them on another machine, too)
END
if [ "$OLD" = other ]; then
  echo "
If the old containers came from a Portainer or Arcane stack, delete that stack
there now, WITHOUT its volumes: they hold the root CA and sessions this
installation uses."
else
  echo "  Root CA for the browser:          docker exec zap zap-launcher ca > zap-root-ca.crt"
fi

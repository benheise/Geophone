#!/usr/bin/env bash
# Tests for deploy/install.sh (with update.sh and verify-image.sh, which it
# installs), with stand-ins for docker, cosign, curl and the package manager:
# no containers, no network. Only "docker compose config" is the real thing,
# so that .env, the override file and the compose file are read and merged as
# on a Pi. Needs root, because the installer does; it writes to a folder under
# /opt and removes it. Run by the Lint job.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "test-install.sh: run this as root"; exit 2; }
t=$(mktemp -d); opt=$(mktemp -d /opt/geophone-test.XXXXXX); trap 'rm -rf "$t" "$opt"' EXIT
mkdir "$t/bin"
REAL_DOCKER=$(command -v docker); export REAL_DOCKER
export T=$t PAGE_WAIT_SECONDS=1 CHECK_URLS=https://page.test/ PATH="$t/bin:$PATH"

# A world is a folder, $S:
#   c/NAME.json  the containers, as "docker inspect" shows them
#   img/, net/   images and networks
#   vol/NAME/    what ZAP keeps of the keys in a volume, made at the first look
#   latest       the newest build: "number age-in-hours"
#   mixed        exists: the sidecar's tag is still on the build before
#   unsigned     exists: nothing verifies
#   broken       a jq condition on a container: such a one keeps restarting
#   upfails      a pattern: "docker compose up" fails while it is in the
#                compose file
#   signal       "HUP up": the next "up" sends this signal to the installer
#                (pid); "pull" and "stop" can, too
#   powercut     exists: the installer and update.sh are killed when that first
#                looks at the compose files
#   log          what was done
cat >"$t/bin/docker" <<'E'
#!/usr/bin/env bash
set -uo pipefail
file() { echo "$S/c/$1.json"; }
has() { [ -e "$(file "$1")" ]; }
log() { echo "$*" >>"$S/log"; }
change() { jq "$2" "$(file "$1")" >"$S/tmp" && mv "$S/tmp" "$(file "$1")"; }
hit() { # up, pull or stop: does a signal come now?
  local sig cmd
  [ -e "$S/signal" ] && read -r sig cmd <"$S/signal" && [ "$cmd" = "$1" ] || return 0
  rm "$S/signal"; kill "-$sig" "$(cat "$S/pid")"
  [ "$sig" != KILL ] || kill -KILL "$PPID" 2>/dev/null
}
broken() { [ -e "$S/broken" ] && jq -e "$(cat "$S/broken")" "$(file "$1")" >/dev/null; }
volume() { # container: the folder of what it has at /home/zap
  local name dir
  name=$(jq -r '.Mounts[] | select(.Destination == "/home/zap") | .Name' "$(file "$1")") dir=$S/vol/$name
  if [ ! -e "$dir" ]; then
    mkdir -p "$dir/ca"; echo "the-key-of-$name" >"$dir/api-key"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$name" -keyout "$S/key" -out "$dir/ca/zap-root-ca.crt" 2>/dev/null
    cat "$dir/ca/zap-root-ca.crt" "$S/key" >"$dir/ca/zap-root-ca.pem"
  fi
  echo "$dir"
}
args=("$@"); last=${args[-1]}
case "$*" in
  info | version | "compose version" | "buildx version") ;;
  "buildx imagetools inspect "*)
    ref=$4 k=1; read -r n age <"$S/latest"
    case "$ref" in *@*) n=$((16#${ref: -4:3})) ;; esac   # a digest: 0…0<number, 3 digits><1 zap, 2 sidecar>
    case "$ref" in *-sidecar[:@]*) k=2; [ ! -e "$S/mixed" ] || [ "${ref#*@}" != "$ref" ] || n=$((n - 1)) ;; esac
    case "$*" in
      *Manifest*) printf '{"digest":"sha256:%063x%d"}\n' "$n" "$k" ;;
      *--raw*) jq -n --arg d "$(printf '%062x%d' "$n" "$k")" --arg rev "$(printf '%07x%033d' "$n" 0)" '{annotations: {"org.opencontainers.image.revision": $rev},
          manifests: [("amd64", "arm64") | {digest: "sha256:\($d)\(if . == "amd64" then "a" else "b" end)", platform: {os: "linux", architecture: .}}]}' ;;
      *) jq -n --arg c "$(date -u -d "-$age hours" +%FT%TZ)" --arg rev "$(printf '%07x%033d' "$n" 0)" \
          '{created: $c, config: {Labels: {"org.opencontainers.image.revision": $rev, "dev.geophone.zap.version": "2.17.1"}}} | {"linux/amd64": ., "linux/arm64": .}' ;;
    esac ;;
  "image inspect "*) f=$S/img/${last#sha256:}.json; [ -e "$f" ] || exit 1
    case "$*" in *Created*) jq -r .Created "$f" ;; *) jq -s . "$f" ;; esac ;;
  "image rm "*) log "$1 $last" ;;
  "pull "*) log "$1 $last"; hit pull ;;
  "network inspect "*) cat "$S/net/$last" 2>/dev/null ;;
  "network rm "*) rm -f "$S/net/$last" ;;
  "network create --subnet "*) ! grep -qsxF "$4 " "$S"/net/* && echo "$4 " >"$S/net/$5" ;;
  "ps --filter publish=8090"*) ;;
  "port zap") has zap && jq -r '.HostConfig.PortBindings | to_entries[] | .key as $k | .value[] | "\($k) -> \(.HostIp):\(.HostPort)"' "$(file zap)" ;;
  "exec zap zap-launcher ca") has zap && jq -r '"CA of \(.Mounts[] | select(.Destination == "/home/zap") | .Name)"' "$(file zap)" ;;
  "cp "*:/home/zap/*" -") name=${2%%:*}; has "$name" || { echo "Error response from daemon: No such container: $name" >&2; exit 1; }
    tar -c -C "$(volume "$name")" "${2#*:/home/zap/}" ;;
  "cp - zap:/home/zap") tar -x --no-same-owner -C "$(volume zap)" ;;
  "restart "*) log "$*" ;;
  inspect*) has "$last" || { echo "Error: No such object: $last" >&2; exit 1; }
    f=$(file "$last")
    case "$*" in
      *"{{.State.ExitCode}}"*) jq -r '"\(.Config.Image) \(.State.Status) 0 "' "$f" ;;
      *"{{.Config.Image}}"*) jq -r .Config.Image "$f" ;;
      *"{{.Image}}"*) jq -r .Image "$f" ;;
      *working_dir*) jq -r '.Config.Labels["com.docker.compose.project.working_dir"]' "$f" ;;
      *compose.project*) jq -r '.Config.Labels["com.docker.compose.project"]' "$f" ;;
      *"{{.State.Running}}"*) jq '.State.Status == "running"' "$f" ;;
      *"{{with .State.Health}}"*) ;;
      *RestartCount*) k=$(($(cat "$S/restarts" 2>/dev/null || echo 0) + 1)); echo $k | tee "$S/restarts" ;;
      *State*) st=$(jq -r .State.Status "$f"); if [ "$st" != running ]; then echo "$st"; elif broken "$last"; then echo restarting; else echo healthy; fi ;;
      *) jq -s . "$f" ;;
    esac ;;
  "stop "*) has "$last" && change "$last" '.State.Status = "exited"' && log "stop $last"; hit stop ;;
  "start "*) has "$last" && change "$last" '.State.Status = "running"' && log "start $last" ;;
  "rename "*) has "$2" && ! has "$3" && change "$2" ".Name = \"/$3\"" && mv "$(file "$2")" "$(file "$3")" && log "rename $2 $3" ;;
  "rm "*) rc=1; for n in "${args[@]:1}"; do if has "$n"; then rm "$(file "$n")"; log "rm $n"; rc=0; fi; done; exit $rc ;;
  compose*" config "* | *" config")
    if [ -e "$S/powercut" ] && [ "$*" = "compose config -q" ]; then rm "$S/powercut"; kill -KILL "$PPID" "$(cat "$S/pid")"; exit; fi
    exec "$REAL_DOCKER" "$@" ;;
  compose*" logs "*) ;;
  compose*" up "*)
    if [ -e "$S/upfails" ] && grep -q "$(cat "$S/upfails")" docker-compose.yml; then echo "Error response from daemon: cannot do that" >&2; exit 1; fi
    model=$("$REAL_DOCKER" compose config --format json) || exit 1
    for svc in $(jq -r '.services | keys[]' <<<"$model"); do
      jq --arg s "$svc" --arg wd "$PWD" '.volumes as $v | .name as $p | .services[$s] | {
        Name: "/\(.container_name)", Image: "sha256:of-\(.image)", State: {Status: "running"},
        Config: {Image: .image, User: "65532:65532", Cmd: (.command // ["run"]), Env: (.environment // {} | to_entries | map("\(.key)=\(.value // "")")),
                 Labels: {"com.docker.compose.project": $p, "com.docker.compose.project.working_dir": $wd}},
        HostConfig: {Memory: (.mem_limit // "0" | tonumber), PidsLimit: .pids_limit, ExtraHosts: (.extra_hosts // [] | map(sub("="; ":"))), Dns: (.dns // []), NetworkMode: "\($p)_zapnet",
                     PortBindings: (.ports // [] | map({key: "\(.target)/\(.protocol)", value: [{HostIp: (.host_ip // "0.0.0.0"), HostPort: .published}]}) | from_entries)},
        Mounts: (.volumes // [] | map({Type: .type, Name: $v[.source].name, Source: .source, Destination: .target, RW: (.read_only | not)})),
        NetworkSettings: {Networks: {"\($p)_zapnet": {}}}} | walk(if type == "string" then gsub("\\$\\$"; "$") else . end)' <<<"$model" >"$S/new"
      name=$(jq -r '.Name[1:]' "$S/new")
      if has "$name" && [ "$(jq -r '.Config.Labels["com.docker.compose.project"]' "$(file "$name")")" != "$(jq -r .name <<<"$model")" ]; then
        echo "Error response from daemon: Conflict. The container name \"/$name\" is already in use" >&2; exit 1; fi
      mv "$S/new" "$(file "$name")"; log "up $name"
    done
    hit up ;;
  compose*" down"*) for f in "$S"/c/*.json; do
      if [ "$(jq -r '.Config.Labels["com.docker.compose.project.working_dir"]' "$f")" = "$PWD" ]; then rm "$f"; log "down $(basename "$f" .json)"; fi; done ;;
  *) echo "stand-in docker: $*" >&2; exit 97 ;;
esac
E
cat >"$t/bin/cosign" <<'E'
#!/usr/bin/env bash
[ "$1" != version ] || { echo "GitVersion: v3.1.6"; exit 0; }
[ ! -e "$S/unsigned" ] || exit 1
case "$*" in *slsaprovenance1*) jq -cn '{predicate: {buildDefinition: {
    externalParameters: {workflow: {ref: "refs/heads/main", repository: "https://github.com/benheise/Geophone", path: ".github/workflows/build.yml"}},
    internalParameters: {github: {runner_environment: "github-hosted"}}}}}' | jq -cR '{payload: @base64}' ;; esac
E
cat >"$t/bin/curl" <<'E'
#!/usr/bin/env bash
case "$*" in
  *page.test*) echo 200 ;;
  *raw.githubusercontent.com*) # the installer's files, as GitHub serves them at a commit
    while [ $# -gt 1 ]; do [ "$1" != -o ] || out=$2; shift; done
    cp "$T/src/$(cut -d/ -f7- <<<"$1")" "$out" ;;
  *) exit 22 ;;
esac
E
for c in sleep gh systemctl apt-get; do printf '#!/bin/sh\nexit %d\n' "$([ $c = sleep ] && echo 0 || echo 1)" >"$t/bin/$c"; done
chmod +x "$t"/bin/*

n=0 w=0
fail() { echo "FAIL  $1"; sed 's/^/      /' "$S/out"; [ ! -e "$S/log" ] || { echo "      done: $(paste -sd, "$S/log")"; }; exit 1; }
world() { # what
  what=$1 w=$((w + 1)); export S=$t/world$w DIR=$opt/$w
  mkdir -p "$S/c" "$S/img" "$S/net"; echo "1 100" >"$S/latest"
  rm -rf "$t/src"; mkdir "$t/src"; cp -R "$root/deploy" "$root/scripts" "$t/src/"
}
expect() { # wanted exit code, wanted output (regex), command...
  local rc=$1 re=$2 got=0; shift 2
  rm -f "$S/log"
  # shellcheck disable=SC2016
  { bash -c 'echo $$ >"$S/pid"; exec "$@"' _ "$@" >"$S/out" 2>&1 </dev/null || got=$?; } 2>/dev/null
  if [ "$got" != "$rc" ] || ! grep -Eq -- "$re" "$S/out"; then fail "$what (exit $got, wanted $rc and \"$re\")"; fi
  n=$((n + 1)); echo "PASS  $what${note:+: $note}"; note=""
}
note=""
install=(bash "$t/src/deploy/install.sh" --no-timer --yes)
is() { # container, jq condition, what it means
  jq -e "$2" "$S/c/$1.json" >/dev/null 2>&1 || fail "$what: $3"
}
untouched() { cmp -s "$S/before" <(cat "$S"/c/*.json) || fail "$what: the old containers are not as they were"; [ ! -e "$S/log" ] || ! grep -qE '^(stop|rename|rm|up)' "$S/log" || fail "$what: they were touched"; }
back() { cmp -s "$S/before" <(cat "$S"/c/*.json) || fail "$what: the old containers are not back and running"; }

# The Portainer stack as the README has it set up, and running
portainer() { # [jq filter for the zap container]
  local img=ghcr.io/benheise/geophone env='["PATH=/usr/bin:/bin", "HOME=/home/zap", "ZAP_VERSION=2.17.1"]'
  jq -n --argjson e "$env" '{Created: "2026-12-01T05:40:00Z", Config: {Env: $e, Cmd: ["run"], User: "65532:65532"}}' | tee "$S/img/old1.json" >"$S/img/old2.json"
  echo "172.30.213.0/28 " >"$S/net/zap_zapnet"
  jq -n --argjson e "$env" --arg img "$img@sha256:$(printf '%064x' 9)" '{Name: "/zap", Image: "sha256:old1", State: {Status: "running"},
    Config: {Image: $img, Cmd: ["run"], User: "65532:65532", Labels: {"com.docker.compose.project": "zap", "com.docker.compose.project.working_dir": "/data/compose/3"},
      Env: (["ZAP_API_ALLOW=192.168.1.0/24,172.30.213.0/28", "ZAP_PASSTHROUGH=mybank.com", "ZAP_PSCAN_DISABLE=", "ZAP_SHARE_DIR=/share", "TZ=Europe/Vienna", "JDK_JAVA_OPTIONS=-Dcost=$5 #1"] + $e)},
    HostConfig: {Memory: 1073741824, ExtraHosts: ["nas.lan:192.168.1.9"], Dns: ["192.168.1.1"], NetworkMode: "zap_zapnet", PortBindings: {"8090/tcp": [{HostIp: "192.168.1.3", HostPort: "8090"}]}},
    Mounts: [{Type: "volume", Name: "zap_zap-data", Destination: "/home/zap", RW: true}, {Type: "volume", Name: "zap_zap-share", Destination: "/share", RW: true},
             {Type: "bind", Source: "/srv/pki/ca.pem", Destination: "/certs/ca.pem", RW: false}],
    NetworkSettings: {Networks: {zap_zapnet: {}}}} | '"${1:-.}" >"$S/c/zap.json"
  jq --arg img "$img-sidecar@sha256:$(printf '%064x' 9)" '.Name = "/zap-sidecar" | .Image = "sha256:old2" | .Config.Image = $img
    | .Config.Env = ["PATH=/usr/bin:/bin", "SIDECAR_DETECTORS=-params"] | .HostConfig.PortBindings = {} | .HostConfig.ExtraHosts = [] | .HostConfig.Dns = [] | .HostConfig.Memory = 402653184
    | .Mounts = [{Type: "volume", Name: "zap_zap-share", Destination: "/share", RW: false}, {Type: "volume", Name: "zap_zap-sidecar-data", Destination: "/data", RW: true}]' \
    "$S/c/zap.json" >"$S/c/zap-sidecar.json"
  cat "$S"/c/*.json >"$S/before"
}

world "a new installation"
expect 0 "is running" "${install[@]}" --dir "$DIR" --listen 192.168.1.3
is zap '.HostConfig.PortBindings["8090/tcp"][0].HostIp == "192.168.1.3"' "the address it listens on"
is zap '.Config.Image | endswith("11")' "its image"; is zap-sidecar '.Config.Image | endswith("12")' "the sidecar's image"
is zap '.Config.Env | any(test("^ZAP_API_ALLOW=.*172.30.213.0/28"))' "the sidecar may use the API"

what="run again"
expect 0 "is running" "${install[@]}" --dir "$DIR"
what="run again while an update is under way"
nap() { env PATH=/usr/bin:/bin sleep 0.05; }
{ flock 9; touch "$S/held"; for _ in {1..1200}; do ! grep -q "waiting for the update" "$S/out" || break; nap; done; } 9>"$DIR/.update.lock" &
until [ -e "$S/held" ]; do nap; done
expect 0 "waiting for the update that is running now" "${install[@]}" --dir "$DIR"
wait
sed -i 's/pids_limit: 256/pids_limit: 300/' "$t/src/deploy/portainer-stack.yml"
echo "pids_limit: 300" >"$S/upfails"
what="run again with a compose file that docker compose fails on"
expect 1 "The previous one is back" "${install[@]}" --dir "$DIR"
is zap '.HostConfig.PidsLimit == 256' "the proxy runs with the old file"
rm "$S/upfails"; echo '.HostConfig.PidsLimit == 300' >"$S/broken"
what="run again with a compose file that makes the proxy unhealthy"
expect 1 "The previous one is back" "${install[@]}" --dir "$DIR"
is zap '.HostConfig.PidsLimit == 256' "the proxy runs with the old file"
rm "$S/broken"; cp "$DIR/docker-compose.override.yml" "$S/override"; echo "  nonsense: [" >>"$DIR/docker-compose.override.yml"
what="run again with a mistake in the override file"
expect 1 "Nothing was changed" "${install[@]}" --dir "$DIR"
cp "$S/override" "$DIR/docker-compose.override.yml"; echo "2 50" >"$S/latest"
what="the commands that the installer names work"
expect 0 "will be installed 48 h after that" "$DIR/update.sh" --check
what="run again with a new compose file and a new build"
expect 0 "is running" "${install[@]}" --dir "$DIR" --no-sidecar
is zap '.HostConfig.PidsLimit == 300 and (.Config.Image | endswith("21"))' "both are in use"
[ ! -e "$S/c/zap-sidecar.json" ] || fail "$what: --no-sidecar leaves the sidecar running"

world "run again, and cut short with a compose file that the proxy doesn't work with"
expect 0 "is running" "${install[@]}" --dir "$DIR" --listen 192.168.1.3
sed -i 's/pids_limit: 256/pids_limit: 300/' "$t/src/deploy/portainer-stack.yml"
echo '.HostConfig.PidsLimit == 300' >"$S/broken"; touch "$S/powercut"
note="before it is in use" expect 137 "Starting the build" "${install[@]}" --dir "$DIR"
is zap '.HostConfig.PidsLimit == 256' "the proxy still runs with the old file"
what="the nightly run after that"
expect 1 "does not work: the zap container is restarting" "$DIR/update.sh"
what="the installer, cut short again while the containers start"; echo KILL up >"$S/signal"
expect 137 "Starting the build" "${install[@]}" --dir "$DIR"
until flock -n "$DIR/.update.lock" true; do nap; done   # update.sh outlives the installer here
what="the installer, once more"
expect 1 "The previous one is back, and works" "${install[@]}" --dir "$DIR"
is zap '.HostConfig.PidsLimit == 256' "the proxy runs with the last file that worked"
what="and the night after that"
expect 0 "up to date" "$DIR/update.sh"

world "run again with a proxy that doesn't work"
expect 0 "is running" "${install[@]}" --dir "$DIR" --listen 192.168.1.3
echo '.Config.Image | endswith("11")' >"$S/broken"
note="no other build" expect 1 "restarting over and over" "${install[@]}" --dir "$DIR"
! grep -q "is running" "$S/out" || fail "$what: it says that it runs"
echo "2 50" >"$S/latest"
note="a build that fixes it" expect 0 "is running" "${install[@]}" --dir "$DIR"
sed -i 's/pids_limit: 256/pids_limit: 300/' "$t/src/deploy/portainer-stack.yml"
echo '.Config.Image | endswith("21")' >"$S/broken"; echo "3 40" >"$S/latest"
note="with a new compose file, too" expect 0 "is running" "${install[@]}" --dir "$DIR"
is zap '.HostConfig.PidsLimit == 300 and (.Config.Image | endswith("31"))' "both are in use"
sed -i 's/ZAP_PASSTHROUGH: ""/ZAP_PASSTHROUGH: "oops"/' "$DIR/docker-compose.override.yml"
sed -i 's/pids_limit: 300/pids_limit: 400/' "$t/src/deploy/portainer-stack.yml"
echo '.Config.Env | any(. == "ZAP_PASSTHROUGH=oops")' >"$S/broken"
what="run again with a new compose file and a setting that the proxy doesn't work with"
expect 1 "works neither with" "${install[@]}" --dir "$DIR"
is zap '.HostConfig.PidsLimit == 300' "the compose file from before is back"

world "run again while ZAP's root CA is damaged"
expect 0 "is running" "${install[@]}" --dir "$DIR" --listen 192.168.1.3
sed -i 's/pids_limit: 256/pids_limit: 300/' "$t/src/deploy/portainer-stack.yml"
cp "$DIR/docker-compose.yml" "$S/compose.yml"; echo x >"$S/vol/geophone_zap-data/ca/zap-root-ca.pem"
note="a restart would be the end of it" expect 1 "not touched. Put a copy of the keys back first" "${install[@]}" --dir "$DIR"
cmp -s "$S/compose.yml" "$DIR/docker-compose.yml" || fail "$what: the compose file from before is not back"
! grep -q '^up' "$S/log" 2>/dev/null || fail "$what: it is started again"
what="the night after that"
expect 1 "has a damaged ca" "$DIR/update.sh"; grep -q "works: healthy" "$S/out" || fail "$what: the proxy isn't looked at"
what="a copy is put back"
expect 0 "the proxy works with them" "$DIR/update.sh" --restore "$(ls "$DIR/backup")"
what="and then the installer"
expect 0 "is running" "${install[@]}" --dir "$DIR"
is zap '.HostConfig.PidsLimit == 300' "the new compose file is in use"

world "the timer"
cat >"$t/timer.sh" <<'E'
# With folders for systemd that only this process sees
set -e
mount -t tmpfs none /run; mkdir -p /run/systemd/system; mount -t tmpfs none /etc/systemd/system
printf '#!/bin/sh\nexit 0\n' >"$S/systemctl"; chmod +x "$S/systemctl"; mkdir "$S/bin"; mv "$S/systemctl" "$S/bin/"; export PATH="$S/bin:$PATH"
conf=/etc/systemd/system/geophone-update.timer.d/time.conf
show() { echo "$1: $(paste -sd' ' "$conf")"; }
"$@" --update-time 04:00; show "with --update-time"
printf '[Timer]\nOnCalendar=\nOnCalendar=*-*-* 04:00\n' >"$conf"
"$@"; show "from the first version"
"$@"; show "and again"
E
install=(bash "$t/src/deploy/install.sh" --yes)
expect 0 "is running" unshare -m bash "$t/timer.sh" "${install[@]}" --dir "$DIR" --listen 192.168.1.3
for when in "with --update-time" "from the first version" "and again"; do
  grep -qxF "$when: [Timer] OnCalendar= OnCalendar=*-*-* 04:00 OnBootSec=2min" "$S/out" || fail "$what: no run after a boot, $when"
done
install+=(--no-timer)

world "the one-line form, with an option right after it"
expect 0 "taken from commit 000000100000" bash -c "$(cat "$t/src/deploy/install.sh")" --no-sidecar --dir "$DIR" --no-timer --yes --listen all
[ ! -e "$S/c/zap-sidecar.json" ] || fail "$what: the option is lost"
world "the one-line form with --help"
expect 0 "--soak-hours N" bash -c "$(cat "$t/src/deploy/install.sh")" --help --dir "$DIR" --no-timer --yes
[ ! -e "$S/c/zap.json" ] || fail "$what: it installs"

world "a takeover"; portainer
expect 0 "is running" "${install[@]}" --dir "$DIR"
is zap '.Config.Image | endswith("11")' "its image"
for c in zap zap-sidecar; do   # the stack's defaults aside, all is as before; its network has another range
  same=$(jq -n --slurpfile old <(jq -s --arg c "/$c" '.[] | select(.Name == $c)' "$S/before") --slurpfile new "$S/c/$c.json" '
    def shape: {env: (.Config.Env | map(sub("172\\.30\\.213\\.\\d+/28"; "NET"))), cmd: .Config.Cmd, ports: .HostConfig.PortBindings, mem: .HostConfig.Memory, hosts: .HostConfig.ExtraHosts, dns: .HostConfig.Dns,
      mounts: (.Mounts | map({Type, d: .Destination, RW, s: (if .Type == "volume" then .Name else .Source end)}) | sort_by(.d))};
    ($old[0] | shape) as $o | ($new[0] | shape) as $n
    | ($o | del(.env)) == ($n | del(.env)) and ($o.env - $n.env | map(select(test("^(PATH|HOME|ZAP_VERSION)=") | not))) == []')
  [ "$same" = true ] || fail "$what: the $c container's settings changed"
done
[ ! -e "$S/c/zap-replaced.json" ] || fail "$what: the old container is still there"
cmp -s "$S/vol/zap_zap-data/ca/zap-root-ca.pem" "$DIR"/backup/*/ca/zap-root-ca.pem || fail "$what: no copy of the root CA, or another one"

world "a takeover by a build that doesn't work"; portainer; echo '.Config.Image | endswith("11")' >"$S/broken"
expect 1 "putting the previous containers back" "${install[@]}" --dir "$DIR"; back
world "a takeover by images that don't verify"; portainer; touch "$S/unsigned"
expect 1 "The running container was not touched" "${install[@]}" --dir "$DIR"; untouched
world "a takeover of a proxy whose root CA is damaged"; portainer; mkdir -p "$S/vol/zap_zap-data/ca"; echo x | tee "$S/vol/zap_zap-data/ca/zap-root-ca.pem" >"$S/vol/zap_zap-data/api-key"
expect 1 "The running container was not touched" "${install[@]}" --dir "$DIR"; untouched
world "a takeover while a publish is under way"; portainer; echo "5 20" >"$S/latest"; touch "$S/mixed"
expect 1 "The running container was not touched" "${install[@]}" --dir "$DIR"; untouched
world "a takeover with settings that compose can't read"; portainer; mkdir "$DIR"; echo 'CHECK_URLS=https://page.test/${b' >"$DIR/.env"
expect 1 "The (running )?container was not touched" "${install[@]}" --dir "$DIR"; untouched
world "a takeover from a container whose image is gone"; portainer; rm "$S/img/old1.json"
expect 0 "is running" "${install[@]}" --dir "$DIR"
world "a takeover from a newer build"; portainer; echo "1 9999" >"$S/latest"
expect 1 "refusing to go back" "${install[@]}" --dir "$DIR"; untouched
world "a takeover cut off by a lost connection"; portainer; echo HUP up >"$S/signal"
expect 129 "putting the previous containers back" "${install[@]}" --dir "$DIR"; back
for when in up stop; do   # while the new containers start, or the old ones stop
  world "a takeover cut off by a power cut (docker $when)"; portainer; echo "KILL $when" >"$S/signal"
  expect 137 "Verifying" "${install[@]}" --dir "$DIR"
  what="and run again"
  expect 0 "is running" "${install[@]}" --dir "$DIR"
  is zap '.Mounts | any(.Name == "zap_zap-data")' "the data is still in use"
done
for sig in KILL HUP; do
  world "a takeover cut off during the download ($sig)"; portainer; echo "$sig pull" >"$S/signal"
  expect $((128 + $(kill -l "$sig"))) "Verifying" "${install[@]}" --dir "$DIR"; untouched
  what="and run again"
  expect 0 "is running" "${install[@]}" --dir "$DIR"
  is zap '.Mounts | any(.Name == "zap_zap-data")' "the data is still in use"
done

# The lines install.sh fills in
stack=$root/deploy/portainer-stack.yml
for re in '^ +image: .*/geophone@sha256:' '^ +image: .*/geophone-sidecar@sha256:' '^ +- "8090:8090"$' '^ +- subnet: 172\.30\.213\.0/28$' '^  sidecar:$'; do
  [ "$(grep -Ec "$re" "$stack")" = 1 ] || { echo "FAIL  $stack needs exactly one line matching $re"; exit 1; }
done
echo "test-install.sh: $n runs passed"

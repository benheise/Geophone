#!/usr/bin/env bash
# Fingerprint lab: run real products in containers, fetch a page from each,
# and check that the sidecar's fingerprint database recognises them (with a
# version where the product shows one). Each passing page is saved to
# sidecar/fingerprints/corpus/lab/ and becomes a regression test (go test
# runs the whole corpus). Entries confirmed here get basis "lab".
#
#   scripts/fingerprint-lab.sh [NAME...]     all products, or only these
#
#   LAB_RECORDED=1      run the image that each saved page came from, by its
#                       digest: tells a changed rule from a changed product
#   LAB_KEEP_IMAGES=1   keep the images (default: remove those that this run
#                       pulled, as soon as the next product needs another)
#   LAB_HUB_MIRROR      registry to pull Docker Hub images through
#                       (default mirror.gcr.io; "docker.io" for Docker Hub)
#
# The tags below move on purpose, so that the lab notices a product that has
# changed; the saved page records the digest it came from. Containers here get
# no IPv6, so products that bind "::" by default are told to listen on 0.0.0.0.
# Needs docker, curl and Go. Pulls images from Docker Hub and quay.io; the
# products run on 127.0.0.1 only, for a minute or two each.
set -uo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root/sidecar" || exit 1
only=" $* " known=' ' step=list ctr='' pulled=''
pass=() fail=()
mirror=${LAB_HUB_MIRROR:-mirror.gcr.io}
tmp=$(mktemp -d) || exit 1

cleanup() {
  drop_container
  drop_image
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

drop_container() {
  [[ -n "$ctr" ]] && docker rm -fv "$ctr" >/dev/null 2>&1
  ctr=''
}

# drop_image [IMAGE]: remove the image this run has pulled, unless it is IMAGE.
drop_image() {
  [[ -z "$pulled" || "$pulled" == "${1:-}" ]] && return
  [[ -z "${LAB_KEEP_IMAGES:-}" ]] && docker image rm "$pulled" >/dev/null 2>&1
  pulled=''
}

# hub IMAGE: Docker Hub references go through the mirror; others are kept.
hub() {
  local ref=$1 first=${1%%/*}
  if [[ "$ref" == */* && ( "$first" == *.* || "$first" == *:* ) ]]; then echo "$ref"; return; fi
  [[ "$ref" != */* ]] && ref="library/$ref"
  echo "$mirror/$ref"
}

# lab NAME CONTAINER_PORT PATH EXPECT TIMEOUT "DOCKER RUN OPTIONS" IMAGE [COMMAND...]
lab() {
  local name=$1 cport=$2 path=$3 expect=$4 timeout=$5 opts=$6 image
  if [[ $step == list ]]; then known+="$name "; return; fi
  [[ "$only" != "  " && "$only" != *" $name "* ]] && return
  image=$(hub "$7")
  shift 7
  if [[ -n "${LAB_RECORDED:-}" ]]; then
    image=$(sed -n 's/^ "source": "lab:\(.*\)",$/\1/p' "fingerprints/corpus/lab/$name.json")
    if [[ "$image" != *@sha256:* ]]; then fail+=("$name: no image recorded"); return; fi
  fi
  echo "== $name ($image)"
  drop_image "$image"
  if [[ "$pulled" != "$image" ]]; then
    local mine=$image
    docker image inspect "$image" >/dev/null 2>&1 && mine='' # it was here before
    if ! docker pull -q "$image" >/dev/null; then fail+=("$name: pull failed"); return; fi
    pulled=$mine
  fi
  ctr="fplab-$name"
  docker rm -fv "$ctr" >/dev/null 2>&1
  # shellcheck disable=SC2086 # opts is a list of options
  if ! docker run -d --name "$ctr" -p "127.0.0.1::$cport" $opts "$image" "$@" >/dev/null; then
    fail+=("$name: did not start"); drop_container; return
  fi
  local port url digest code why='' ok='' deadline=$((SECONDS + timeout))
  port=$(docker port "$ctr" "$cport/tcp" | sed -n '1s/.*://p')
  url="http://127.0.0.1:$port$path"
  digest=$(docker image inspect "$image" --format '{{index .RepoDigests 0}}' 2>/dev/null || echo "$image")
  # Products answer with an error, or with a page that says they're starting,
  # for a while: ask until the page passes.
  while (( SECONDS < deadline )); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$url")
    case $code in
      000 | 502 | 503 | 504) why="$name: status $code at $url" ;;
      *) "$tmp/fpcheck" capture -name "$name" -url "$url" -expect "$expect" -source "$digest" 2>"$tmp/err" && ok=1 && break
         why=$(<"$tmp/err") ;;
    esac
    if [[ $(docker inspect -f '{{.State.Running}}' "$ctr" 2>&1) != true ]]; then why+=" (the container has stopped)"; break; fi
    sleep 1
  done
  if [[ -n "$ok" ]]; then
    pass+=("$name")
  else
    fail+=("$name")
    echo "$why"
    docker logs --tail 5 "$ctr" 2>&1 | sed 's/^/   | /'
  fi
  drop_container
}

products() {
  # Web servers and proxies
  lab nginx 80 / "nginx=*" 30 "" nginx:alpine
  lab apache-httpd 80 / "apache-httpd=*" 30 "" httpd:alpine
  lab caddy 80 / "caddy" 30 "" caddy:alpine
  lab openresty 80 / "openresty=*,nginx" 30 "" openresty/openresty:alpine
  lab tomcat 8080 /no-such-page "tomcat=*,java" 60 "" tomcat:10.1-jre21
  # TomEE's Server header is "Apache TomEE": not Apache httpd.
  lab tomee 8080 / "tomee=*,tomcat,java,apache-httpd=-" 90 "" tomee:latest
  lab tomee-404 8080 /no-such-page "tomee=*,tomcat,java,apache-httpd=-" 90 "" tomee:latest
  lab jetty 8080 /no-such-page "jetty=*,java" 60 "" jetty:12-jre21
  lab varnish 80 / "varnish" 30 "" varnish:stable
  lab kong 8000 / "kong=*" 60 "-e KONG_DATABASE=off" kong:3.9
  lab traefik 8080 /dashboard/ "traefik" 30 "" traefik:v3.3 --api.insecure=true
  lab squid 3128 / "squid=*" 30 "" ubuntu/squid:latest
  lab python-http 8000 / "python-simplehttp,python=*" 30 "" python:3-alpine python -m http.server 8000
  lab couchdb 5984 / "couchdb=*" 60 "-e COUCHDB_USER=admin -e COUCHDB_PASSWORD=labpass" couchdb:3
  lab docker-registry 5000 /v2/ "docker-registry" 30 "" registry:2
  lab wildfly 8080 / "wildfly,java" 90 "" quay.io/wildfly/wildfly:latest

  # DevOps and source control
  lab jenkins 8080 /login "jenkins=*,java" 180 "" jenkins/jenkins:lts-jdk21
  lab gitea 3000 / "gitea=*" 60 "" gitea/gitea:latest
  lab gogs 3000 /install "gogs" 60 "" gogs/gogs:latest
  lab node-red 1880 / "node-red" 60 "" nodered/node-red:latest
  lab n8n 5678 / "n8n" 90 "-e N8N_LISTEN_ADDRESS=0.0.0.0" n8nio/n8n:latest

  # Monitoring and data
  lab grafana 3000 /login "grafana=*" 90 "" grafana/grafana-oss:latest
  lab prometheus 9090 /query "prometheus" 60 "" prom/prometheus:latest
  lab alertmanager 9093 / "alertmanager" 60 "" prom/alertmanager:latest
  lab uptime-kuma 3001 /dashboard "uptime-kuma" 90 "" louislam/uptime-kuma:1
  lab rabbitmq 15672 / "rabbitmq" 90 "" rabbitmq:management-alpine
  lab activemq 8161 / "activemq" 90 "" apache/activemq-classic:latest
  lab solr 8983 /solr/ "solr" 90 "" solr:9
  lab metabase 3000 / "metabase" 180 "" metabase/metabase:latest
  lab adminer 8080 / "adminer=*" 30 "" adminer:latest php -S 0.0.0.0:8080 -t /var/www/html
  lab phpmyadmin 80 / "phpmyadmin" 60 "-e PMA_ARBITRARY=1" phpmyadmin:latest
  lab pgadmin 80 /login "pgadmin" 120 "-e PGADMIN_DEFAULT_EMAIL=lab@example.com -e PGADMIN_DEFAULT_PASSWORD=labpass -e PGADMIN_LISTEN_ADDRESS=0.0.0.0" dpage/pgadmin4:latest

  # Secrets, identity
  lab vault 8200 /ui/ "vault" 60 "-e VAULT_DEV_ROOT_TOKEN_ID=lab" hashicorp/vault:latest
  lab consul 8500 /ui/ "consul" 60 "" hashicorp/consul:latest agent -dev -client 0.0.0.0
  lab keycloak 8080 "/realms/master/protocol/openid-connect/auth?client_id=account-console&response_type=code&scope=openid&redirect_uri=http%3A%2F%2Flocalhost%3A8080%2Frealms%2Fmaster%2Faccount%2F" "keycloak" 120 "-e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=labpass" quay.io/keycloak/keycloak:latest start-dev
  lab vaultwarden 80 / "vaultwarden" 60 "-e I_REALLY_WANT_VOLATILE_STORAGE=true" vaultwarden/server:latest

  # CMS, wikis, apps
  lab mediawiki 80 / "mediawiki=*,php" 60 "" mediawiki:latest
  lab ghost 2368 / "ghost=*" 150 "-e NODE_ENV=development -e server__host=0.0.0.0 -e url=http://localhost:2368" ghost:5-alpine
  lab drupal 80 /core/install.php "drupal" 60 "" drupal:latest
  lab redmine 3000 / "redmine" 120 "" redmine:latest
  lab matomo 80 / "matomo" 60 "" matomo:latest
  lab roundcube 80 / "roundcube" 60 "" roundcube/roundcubemail:latest
  lab nextcloud 80 / "nextcloud" 120 "" nextcloud:latest

  # Home and network
  lab pihole 80 /admin/login "pihole" 90 "-e FTLCONF_webserver_api_password=labpass" pihole/pihole:latest
  lab adguard-home 3000 /install.html "adguard-home" 60 "" adguard/adguardhome:latest
  lab jellyfin 8096 /web/ "jellyfin" 90 "" jellyfin/jellyfin:latest
  lab portainer 9000 / "portainer" 60 "" portainer/portainer-ce:latest
}

products
unknown=''
for name in $only; do [[ "$known" == *" $name "* ]] || unknown+=" $name"; done
if [[ -n "$unknown" ]]; then
  echo "no such product:$unknown (there are:$known)" >&2
  exit 2
fi
go build -o "$tmp/fpcheck" ./cmd/fpcheck || exit 1
step=run
products

echo
echo "passed (${#pass[@]}): ${pass[*]}"
for f in "${fail[@]}"; do echo "FAILED: $f"; done
(( ${#fail[@]} == 0 ))

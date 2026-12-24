# Security policy

## Reporting a vulnerability

**In this repository** (the Dockerfile, the launcher, workflows, scripts or
deployment files): use GitHub's private vulnerability reporting, under this
repository's **Security** tab → **Report a vulnerability**. Please don't open
a public issue.

**In ZAP itself** (ZAP core or an add-on): report it to the ZAP project
following their security policy
(https://github.com/zaproxy/zaproxy/security/policy). Fixes reach this image
through `scripts/bump-versions.sh` and the next build. One exception: the
Netty modules in the network add-on are replaced by this build
(`netty.lock`), so report problems that appear only with those here first.

## Supported versions

Only the latest image is supported. It is rebuilt at least weekly; deploy it
by digest after verifying it with `scripts/verify-image.sh`.

## Accepting a vulnerability

A HIGH or CRITICAL finding with a fix fails the build. To accept one that
doesn't affect this image, add it to `ci/allowlist.txt` through a reviewed
pull request, with an expiry date and the reason. Expired entries stop
applying, so every waiver is revisited.

## What the image protects, and what it doesn't

- **Certificates of the sites ZAP connects to.** ZAP itself accepts any
  certificate (CVE-2022-27820). The launcher's egress guard verifies each
  one, so a bad certificate becomes an error page instead of a padlock.
  Hosts listed in `ZAP_TLS_SKIP_VERIFY` are not checked, and with
  `ZAP_EGRESS_GUARD=false` nothing is.
- **Memory.** The guard caps each response, each WebSocket message a site
  sends, and all of them in flight, so a site cannot crash ZAP with a large
  or compressed response or a huge WebSocket frame. Under a flood, requests
  fail instead. The guard does not see what the browser sends before ZAP
  does: a page's script can still exhaust ZAP by sending a huge WebSocket
  frame from the browser. ZAP restarts with its session intact.
- **The API key** crosses the network only inside TLS (`https://zap/`). It
  is a master key: it reads every captured request and can reconfigure ZAP,
  including its upstream proxy and root CA. Older builds have it in the
  container's log, where ZAP writes its options at every start; since then,
  `docker logs zap 2>&1 | grep api.key` shows `(hidden)`. If others could read
  a log with the key (Portainer users, a log collector), replace it: stop ZAP,
  delete `api-key` from its volume, and start it again.
- **The volume** at `/home/zap` holds the root CA's private key and the
  recorded sessions (the newest `ZAP_SESSION_KEEP`), decrypted. Anyone who can
  read it, a backup or a Portainer admin included, can impersonate any site
  to a browser that trusts the CA, and replay captured sessions.
- **The updater's folder** (`/opt/geophone`, if you use automatic updates)
  holds copies of the root CA's private key and the API key in `backup/`,
  readable by root only, so that a lost volume can be replaced. They stay
  after you delete the volume: delete them, too, when you take the machine
  out of use, or when you replace the root CA because its key may have leaked.
- **The proxy port has no authentication.** Anyone who can reach it can use
  the proxy, and the proxy can reach whatever the host can. Keep it on your
  LAN.
- **The sidecar holds the API key.** With `ZAP_SHARE_DIR` set, the launcher
  copies the API key into the share volume for geophone-sidecar, which
  mounts it read-only. Whoever can read that volume, or take over the
  sidecar, can drive ZAP's API. The share volume never holds the CA's private
  key. The sidecar reads every request and response ZAP recorded; it stores
  findings, never captured traffic. The session cookies and tokens by which
  it recognises a leak (`leaks`) are kept in memory only. Of a secret it
  stores the first four and the last two characters (less of a short one),
  the length, and an HMAC fingerprint keyed by `/data/hmac.key` (`leaks`
  doesn't tell even that of a password). A secret it finds in a message is
  also taken out of the URL and text of every finding about that message, and
  so are the values of parameters and of fields in JSON that are named like a
  credential, and user names and passwords in URLs. Any site can have a text
  taken out this way by using it as a session cookie. Findings keep the rest
  of the URL, query string included: a credential that no rule knows, in the
  path or in a parameter with an ordinary name, is in them as it is in ZAP's
  own session. So is the beginning of a user name and password in an address
  that a page or a detector cut before the `@`, if it can be taken for the
  name of a host.
- **What sites can make the sidecar do** is bounded: findings per site,
  version lookups per site and per hour, time spent scanning one response,
  and the size of script it parses. Only ZAP's Retire.js alerts get KEV and
  EPSS context, so a page cannot earn itself a KEV finding by naming a CVE.
- **The sidecar's outbound requests.** Online (the default), it downloads the
  CISA KEV catalog and EPSS scores, sends component names and versions to
  OSV, the NVD and endoflife.date, and resolves the CNAMEs of sites you
  visit. Set `SIDECAR_ONLINE=false` if that is more than you want to disclose.

## Publishing

Images (Geophone and geophone-sidecar) are signed only by
`build.yml` on `main`, and the publish job runs in
the `release` environment. With a required reviewer set on that environment,
a merged pull request (with or without approvals) cannot publish a signed
image until the reviewer approves the run.

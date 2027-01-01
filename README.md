# Geophone

[OWASP ZAP](https://www.zaproxy.org/) as a passive-scanning HTTP(S) proxy for a home network, built for a Raspberry Pi 5 (arm64) and amd64. Point a browser, or one Firefox container, at it: traffic flows straight through with no interception prompts, ZAP's passive rules analyse every request and response, and the detections are available from ZAP's API and a live HTML report.

The image runs ZAP in daemon mode on a headless OpenJDK 25 (LTS) assembled from signed Wolfi packages. It has no shell and no package manager, runs as UID 65532, and works with a read-only root filesystem, all capabilities dropped and `no-new-privileges`. A small Go launcher (`zap-launcher`) is PID 1. It gives ZAP a root CA and session that survive restarts, turns `docker stop` into a clean ZAP shutdown, and runs an **egress guard** that ZAP sends all its traffic through: the guard verifies every site's certificate, which ZAP itself does not, and caps response sizes so no page can exhaust ZAP's memory.

**Formerly zap-hardened.** The repository was renamed on 2026-12-12, and GitHub redirects the old URLs. Images published before then are `ghcr.io/benheise/zap-hardened` and `ghcr.io/benheise/zap-hardened-sidecar`, signed by `benheise/zap-hardened`. They stay where they are, and `scripts/verify-image.sh` still verifies them. New images are `ghcr.io/benheise/geophone` and `ghcr.io/benheise/geophone-sidecar`. Settings (`ZAP_*`, `SIDECAR_*`), volumes, the `zap` service name and the `zap-launcher` and `zap-sidecar` binaries are unchanged, so a running stack only needs its two image references changed.

## What's different from `zaproxy/zap-stable`

Measured 2026-12-06 on amd64 with the scanners pinned in `ci/scan.sh`. Vulnerability counts change with the scanner databases; every CI run publishes its own.

| | `zaproxy/zap-stable:latest` (ZAP 2.17.1) | Geophone (ZAP 2.17.1) |
|---|---|---|
| Base | Debian 12, 522 deb packages | Wolfi packages only, 34 apk packages (2026-12-24) |
| Java | OpenJDK 17 | OpenJDK 25 (LTS), headless |
| Contents | Firefox ESR, Xvfb, x11vnc, xterm, gcc and make, Python and pip, Webswing, 54 add-ons | ZAP core and 13 pinned add-ons |
| Shell, package manager | bash, apt | none |
| setuid/setgid files | 10 | 0 |
| User | 1000, with a login shell | 65532 |
| Size (uncompressed) | 3.49 GB | 558 MB |
| Trivy | 10 critical, 380 high | none critical or high (4 medium, 1 low) |
| Grype | 20 critical, 193 high | none critical or high (2 medium, 1 low) |
| Certificates of the sites it connects to | not checked (CVE-2022-27820): an expired, self-signed or wrong-host certificate reaches the browser re-signed, with a padlock | verified by the egress guard; a bad certificate becomes a 502 page that says why |
| A 1 MB gzip response that decodes to 1 GiB | exhausts the heap and ZAP exits | cut off at 32 MiB; ZAP stays up |
| API | plain HTTP | HTTPS only (`https://zap/`) |
| Netty inside the network add-on (the proxy engine) | 4.1.134.Final: 1 critical and 8 high advisories with fixes, invisible to scanners | 4.1.142.Final |
| Root CA after `docker stop` | regenerated, unless ZAP happened to shut down cleanly; every browser must re-import it | kept |
| Captured traffic and alerts after a restart | gone (new session each start) | kept (named session in the volume) |

The upstream counts are an undercount: scanners don't open ZAP's `.zap` add-on archives, so the libraries packed inside them (such as that Netty) aren't scanned at all. This image copies each add-on's own CycloneDX SBOM to `/zap/sbom/`, where Trivy, Grype and Syft find them.

Removed add-ons include every browser and webdriver (`selenium`, `webdriverlinux`, `spiderAjax`, `client`), the active scanner rules (`ascanrules`), spiders, fuzzers, the HUD, scripting engines (`graaljs`, `zest`) and the GUI-only helpers. With no active rules and no spider, nothing in the image can attack a site; it only watches.

## How it works

- **Passive only.** ZAP runs headless with no breakpoints, so requests are never held. The passive scanner reads a copy of each message in the background, with the rule sets listed under [What it detects](#what-it-detects). The other pinned add-ons are alert filters, reports and WebSockets.
- **HTTPS needs decryption.** To analyse HTTPS, ZAP terminates TLS and re-signs each site's certificate with its own root CA, which the browser must trust. Without that, ZAP sees only the hostname of each connection and passive rules have nothing to read. `ZAP_PASSTHROUGH` lists sites that are tunnelled untouched instead.
- **Egress guard.** ZAP's own client accepts any certificate. The launcher therefore starts a small forward proxy on loopback and makes it ZAP's upstream proxy, so everything ZAP fetches goes through it. It checks each site's certificate chain, expiry and hostname against the system roots (plus `ZAP_TLS_CA_FILE`). It caps each response at `ZAP_MAX_RESPONSE_MB` after decoding, and all responses in flight at `ZAP_MAX_INFLIGHT_MB`. It asks sites for gzip only, decodes it, and refuses encodings it can't decode. It applies the same cap to each WebSocket message a site sends, at the frame header, before ZAP reads it. It also drops hop-by-hop headers and uses HTTP/2 where the site offers it. See [Egress guard](#egress-guard).
- **One port.** 8090 is both the HTTP proxy and ZAP's API. Through the proxy, `https://zap/` reaches the API, whatever host it runs on. The API answers over HTTPS only, so the key never crosses the network in plaintext.
- **State in one volume** (`/home/zap`): the root CA and its private key, the API key, ZAP's settings, and the session database holding every request and response that went through the proxy.

## What it detects

| Rule set (add-on) | Finds |
|---|---|
| Passive rules, release (55) and beta (6) | Missing or weak security headers (CSP, HSTS, X-Content-Type-Options, anti-clickjacking, Permissions-Policy), cookie flags, version leaks in headers and pages, private IPs, suspicious comments, error and debug output, card numbers, mixed content, missing SRI, cross-domain scripts, reflected input in HTML attributes, script events and redirects, source code disclosure, and more |
| Retire.js (`retire`) | JavaScript libraries with known vulnerabilities, by version |
| Technology Detection (`wappalyzer`) | The frameworks, servers, CMSs, JavaScript libraries and CDNs each site uses, with versions where they can be read. One informational alert per technology, and a per-site list with a CPE for each through the API |
| Image Location and Privacy Scanner (`imagelocationscanner`) | GPS coordinates, camera serial numbers, owner names and similar metadata left in served images |
| Passive rules, alpha (`pscanrulesAlpha`) | Full Path Disclosure: server file paths in error responses. The add-on's other two rules, Base64 Disclosure (10094) and Fetch Metadata Request Headers (90005), are switched off at every start by `ZAP_PSCAN_DISABLE`: the first flags any long base64-looking string, the second checks the browser's own requests rather than the site |

Server-side version findings (rule 20020) and Retire.js tie versions to known vulnerabilities. Technology Detection's CPEs let you look up the rest, for example against the NVD or CISA KEV. The optional [sidecar](#sidecar-geophone-sidecar) does those lookups for you, and adds detectors ZAP doesn't have.

## Egress guard

What a browser in the proxied container sees when a site's certificate is bad:

```text
Geophone egress guard: https://expired.example was not fetched.

certificate verification failed: x509: certificate has expired or is not yet valid: ...
```

The page comes back as a 502, and the launcher logs the scheme and host only (paths and queries can carry tokens). Sites you deliberately reach with certificates that won't verify:

- **An internal CA** (a homelab PKI): mount its certificate read-only and set `ZAP_TLS_CA_FILE` to it.
- **Lab devices with self-signed certificates** (Portainer, a NAS, a router): list them in `ZAP_TLS_SKIP_VERIFY`. A domain covers its subdomains; an IP address matches exactly; a `re:` pattern has to match up to the end of the host name, so `re:nas[0-9]\.home` does not cover `nas1.home.attacker.example`. The launcher logs how many rules skip verification, and refuses a pattern that matches everything.

Size limits, measured in this repository's tests:

- **Without the guard:** at a 2 GB limit, a 1 MB gzip response that decodes to 1 GiB exhausted ZAP's memory. So did two concurrent 400 MB downloads.
- **With the guard at 2 GB:** ZAP stayed up through three gzip bombs, eight concurrent bombs and 24 concurrent 30 MB downloads (peak 1.75 GiB).
- **With the guard at 1 GB:** the same tests passed, with a peak of 945 MiB.

- **WebSockets without the guard's check:** ZAP allocates a frame's declared length when it reads the frame header. At 2 GB, one header declaring 1.5 GiB killed it after 12 MiB had arrived; so did a message sent as 1 MiB fragments, at about 340 MiB. The guard closes the connection before such a header reaches ZAP. It also closes one whose message is split into more than 65,536 frames, because ZAP keeps an object for each: a stream of empty ones, which no size limit sees, had raised its memory from 454 MiB to 1 GiB in 100 seconds.

Under such a flood, some requests fail rather than ZAP: responses beyond the in-flight budget wait, and ZAP's own 20-second upstream timeout drops the ones that wait too long. A page can't hold the budget by parking responses just under the cap: once another response has waited five seconds for room, the guard drops one that has stopped sending, or failing that the one holding the most, and logs it.

- **Responses with a known length over the cap** get a clean 502 that names the limit.
- **Responses of unknown length** (chunked, or gzip decoded on the fly) are cut off at the cap instead.

Fetch large files outside the proxied container; ZAP buffers every response in memory to scan it.

The guard sits between ZAP and the sites, so it limits what sites send. It does not see what the browser sends before ZAP does: a page's own script can still exhaust ZAP by sending a WebSocket frame of 1.5 GiB (measured: ZAP died after 30 MiB of it). ZAP restarts with its session intact; the fix belongs in ZAP.

By default the guard does not restrict where ZAP may connect: anything the Pi can reach, the proxy can reach. `ZAP_EGRESS_PUBLIC_ONLY=true` makes it refuse private, loopback and link-local addresses, judged by the address it actually connects to, so a public name that resolves to your LAN is refused too; that suits a proxy used only for the internet, such as the [field-test](#field-testing-fingerprints) one. `ZAP_EGRESS_READ_ONLY=true` lets only GET and HEAD through, inside HTTPS as well: with it, nothing that goes through the proxy can submit a form or change a site through its API. `ZAP_EGRESS_GUARD=false` turns the guard off. The launcher then warns at every start, and ZAP is back to accepting any certificate.

## Deploy on a Raspberry Pi (Portainer)

1. Verify the published image and note its index digest (see [Verifying an image](#verifying-an-image)):

   ```sh
   scripts/verify-image.sh ghcr.io/benheise/geophone:latest
   ```

2. In Portainer: Stacks > Add stack > name `zap` > Web editor. Paste `deploy/portainer-stack.yml` and replace `REPLACE_WITH_VERIFIED_INDEX_DIGEST` with the digest (`sha256:...` included once, after the `@`).
3. Set `ZAP_API_ALLOW` to your LAN, `ZAP_PASSTHROUGH` for anything you never want decrypted or recorded (banking, health, work SSO), and `ZAP_TLS_SKIP_VERIFY` or `ZAP_TLS_CA_FILE` for internal sites whose certificates won't verify. Leave `ZAP_API_KEY` unset: Portainer and `docker inspect` show environment variables to anyone who can see the container, so the first start generates a key in the volume instead.
4. Deploy the stack.
5. First start takes 15 to 30 seconds longer than later ones: the launcher has ZAP generate a root CA (valid 2 years) and stores it in the volume. Then:

   ```sh
   docker exec zap zap-launcher healthcheck   # healthy: ZAP 2.17.1, passive scan queue 0, egress guard up, root CA expires ...
   docker exec zap zap-launcher api-key
   docker exec zap zap-launcher ca > zap-root-ca.crt
   ```

The stack publishes 8090 on every interface of the Pi. The proxy has no authentication: anyone who can reach the port can browse through it and reach whatever the Pi can reach, including other containers' published ports. Bind it to the Pi's LAN address (`"192.168.1.3:8090:8090"`) or firewall it. Keep the same port number on both sides; ZAP uses the port to tell requests for its API apart from requests to forward.

To update: verify the new digest, paste it into the stack's Editor tab, and Update the stack. The volume keeps the CA, so browsers keep trusting the proxy. Or let the machine do it: see [Automatic updates](#automatic-updates).

**Upgrading from an image before the egress guard (2026-12-06):**

- **API URLs:** they move from `http://zap/` to `https://zap/`.
- **Session:** a weekly session starts (`passive-2026-W49`, and so on). The old `passive` session stays in the volume untouched, and the launcher logs that it is there. Set `ZAP_SESSION_ROTATE=off` to keep using it instead.
- **Internal sites with self-signed certificates** now get the guard's 502 page until you list them in `ZAP_TLS_SKIP_VERIFY`.
- **The existing root CA** keeps its validity; the 2-year default applies only to a newly generated one.

## Automatic updates

`deploy/install.sh` puts Geophone in `/opt/geophone` with a script that checks that the proxy works and verifies and installs new images, and a systemd timer that runs it every night at about 05:30. It works like pihole-hardened's updater. It takes over a Geophone that already runs as containers named `zap` and `zap-sidecar` (the Portainer stack), and also does new installs:

```sh
sudo bash -c "$(curl -fsSL https://raw.githubusercontent.com/benheise/Geophone/main/deploy/install.sh)"
# or, to read it first:
git clone https://github.com/benheise/Geophone && sudo bash Geophone/deploy/install.sh
```

Options go at the end, in both forms: `… install.sh)" --soak-hours 72 --no-sidecar`.

Taking over keeps the root CA, API key, sessions, findings, port and settings: the installer writes what differs from the stack's defaults to `/opt/geophone/docker-compose.override.yml`, and uses the same volumes. The old containers are only stopped and renamed until the new ones pass their checks, and come back if they don't, also after a dropped SSH session; after a power cut, run the installer again. Settings it can't carry over (extra networks, labels, CPU limits and the like) are listed before it asks to go ahead. Afterwards, **delete the old stack in Portainer (or Arcane) without its volumes**. Portainer still shows the containers, but updates and settings now belong to `/opt/geophone`.

| Option | Meaning |
|---|---|
| `--soak-hours 48` | Install a build only this long after the machine first saw it. |
| `--update-time 05:30` | When the nightly run starts (up to 30 minutes later). |
| `--notify https://ntfy.sh/<topic>` | A message after every update and every failed run, when a proxy that didn't work works again, and when it has a new root CA. It has the machine's name, the builds, and why a run failed; never the sites you visit. Any URL that accepts a plain-text POST works. On ntfy.sh, anyone who knows the topic can read it, so make it a long random one. |
| `--healthcheck https://hc-ping.com/<uuid>` | A dead-man's switch, pinged after each successful run, and at `/fail` after a failed one. |
| `--listen 192.168.1.3` | New installs: the address to publish the proxy on (default: the LAN address; `all` for every interface). |
| `--no-sidecar`, `--no-timer`, `--yes`, `--dir`, `--repo` | See `install.sh --help`. |

**What every run begins with**, also when there is nothing to install:

- **A check that the proxy works.** Both containers must be healthy, and a page must load through the proxy. If not, the run fails, which `--notify` and `--healthcheck` report, every night until it works again (or until a build that is due mends it). The report says whether this machine reaches the page without the proxy, so a network problem isn't mistaken for a broken proxy. The run doesn't restart a proxy that Docker did start: what hangs is left as it is for you to look at. `update.sh --status` asks the same at any time.
- **A copy of the root CA, with its private key, and of the API key**, if this machine has no copy of them yet, in `/opt/geophone/backup` (for root only). They are the two things in the volume that no image brings back. If the volume is lost, ZAP makes a new root CA, which no browser trusts; the run reports that, and `update.sh --restore` puts the old one back. If they can't be copied, because the disk is full or the file in the volume is damaged, the run fails, and installs nothing. ZAP works with a damaged file until it is restarted, so `--apply`, `--rollback` and the installer leave it alone, too, until `--restore` has put a copy back. The copies are on the same disk: to survive a dead SD card, copy the folder to another machine, and guard it there like the volume. Sessions and findings are not copied.

**How it updates.** `update.sh` resolves `latest` of both images to digests. A build that is new to this machine is checked with `verify-image.sh`, and once more before it is installed. That happens if both images came from the same build, they are newer than what runs, and this machine first saw them at least 48 hours ago. Images are rebuilt on Mondays, so with the defaults an update normally lands early on Thursday; the delay is your time to notice a bad or unexpected build. The proxy is down for a minute or so during the switch.

- **A newer build** takes the place of one that still waits, and starts its own 48 hours. If builds keep coming like that for a week, or a newer build has only one of its two images, the newest one that has waited long enough is installed.
- **Before switching**, this machine must be online, so an outage isn't blamed on a build. If it is, but the running proxy doesn't work, the update goes ahead: it may be the fix.
- **After switching**, both containers must become healthy and a page must load through the proxy. If not, the previous pair is restored. If that one works, the new build is to blame and is not tried again on this machine. If it doesn't either (the port is taken, the disk is full), or the machine turns out to be offline, the build is not to blame: every run starts by trying again, also when the registry doesn't answer, and fails until the proxy works.
- **After a reboot**, Docker doesn't try again to start a container whose port, address or mounted folder wasn't there yet. The next run starts it. A proxy that you stopped or removed (`docker compose down`) stays off until the next update, and isn't reported; to keep it off, stop the timer, too.
- **A run cut short** after the switch (power loss, reboot) is finished by the next one, which comes within about half an hour of the next boot.
- **Older builds** under `latest` are refused, although their signatures verify.
- **A newest build over 21 days old** gets a warning: the weekly pipeline has stopped.
- **The scripts in `/opt/geophone`** never replace themselves, because they run as root. When a new build's commit carries different ones, the run says so; run the installer again to get them. If the proxy doesn't work with the new compose file, the installer puts the old one back.

```sh
sudo /opt/geophone/update.sh --status                    # does the proxy work, what runs, what waits; changes nothing
sudo /opt/geophone/update.sh --check                     # verify the newest build, say what a run would do
sudo MIN_RELEASE_AGE_HOURS=0 /opt/geophone/update.sh     # update now, without the wait
sudo /opt/geophone/update.sh --rollback                  # back to the previous pair (kept on disk); if it is cut short, run it again
sudo /opt/geophone/update.sh --apply                     # use changed settings, and check that the proxy works
sudo /opt/geophone/update.sh --restore                   # list the copies of the root CA; with a name, put that one back
systemctl list-timers geophone-update.timer              # next run
journalctl -u geophone-update                            # what the runs did
```

Change this machine's settings in `docker-compose.override.yml`, then run `update.sh --apply`. The updater's own settings are in `.env`; the top of `update.sh` lists them. (After turning the sidecar on there, run `update.sh` without an option: it has to be downloaded.) The journal of a failed run includes the last lines of the containers' logs, which can name sites you visited; it stays on the machine. Each run fetches one of three public `robots.txt` pages through the proxy, which shows up in ZAP's session; `CHECK_URLS` changes which. Take pages that the machine can load without the proxy, too: that is how it tells what is at fault.

To stop: `sudo systemctl disable --now geophone-update.timer`. The containers keep running.

Two limits. Automatic updates trust this repository's workflow: whatever `main` builds and signs reaches the Pi after the soak, so a required reviewer on the `release` environment matters more. And the installer's files come from GitHub over HTTPS, at the commit the signed image names; they are not themselves signed.

## Set up Firefox

**Route one container through the proxy.** In Multi-Account Containers, open the container's settings, choose *Advanced proxy settings*, and enter `http://<pi-address>:8090`. The field accepts `http`, `https`, `socks` and `socks4` URLs; ZAP is an HTTP proxy, so use `http://`. Traffic from other containers goes direct. If the built-in field gives you trouble, the "Container proxy" extension does the same job.

**Trust the root CA.** Firefox > Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import `zap-root-ca.crt`, and tick *Trust this CA to identify websites*. (The API, including its CA link, is HTTPS-only, so import the file first; `https://zap/` works once the CA is trusted.)

Two consequences to accept knowingly:

- Firefox trusts a CA for the whole profile, not per container. Only the proxied container's traffic is actually re-signed by ZAP, but anyone holding the CA's private key (it's in the Pi's volume) could impersonate any site to every container in that profile. If that matters to you, use a dedicated Firefox profile for the analysis container.
- Everything you do in that container (session cookies, bearer tokens, form posts, passwords) is stored decrypted in the session database on the Pi.

Firefox talks HTTP/1.1 to ZAP (ZAP doesn't offer HTTP/2 to clients); sites behave normally. Sites that pin certificates will refuse ZAP's; add them to `ZAP_PASSTHROUGH`.

## Viewing detections

From a tab in the proxied container (the API key goes in the query string here, so it ends up in that container's history; it never crosses the network in plaintext, because the API is HTTPS-only):

| What | URL |
|---|---|
| Live HTML report (all alerts, with requests and evidence) | `https://zap/OTHER/core/other/htmlreport/?apikey=KEY` |
| Alert counts by risk | `https://zap/JSON/alert/view/alertsSummary/?apikey=KEY` |
| Alerts as JSON (paged) | `https://zap/JSON/alert/view/alerts/?start=0&count=100&apikey=KEY` |
| Sites with detected technologies | `https://zap/JSON/wappalyzer/view/listSites/?apikey=KEY` |
| Technologies on one site (name, version, category, CPE) | `https://zap/JSON/wappalyzer/view/listSite/?site=https://example.com&apikey=KEY` |
| ZAP's API browser | `https://zap/UI/` |
| Markdown and JSON reports | `https://zap/OTHER/core/other/mdreport/?apikey=KEY`, `.../jsonreport/...` |

From a shell, through the proxy, with the key in a header:

```sh
curl -s -x http://<pi>:8090 --cacert zap-root-ca.crt -H "X-ZAP-API-Key: $KEY" https://zap/JSON/alert/view/alertsSummary/
curl -s -x http://<pi>:8090 --cacert zap-root-ca.crt -H "X-ZAP-API-Key: $KEY" https://zap/OTHER/core/other/jsonreport/ > zap-report.json
```

To feed a SIEM (an EFK stack, for example), poll `/JSON/alert/view/alerts/` on a timer and index the JSON.

The API refuses requests without the key, plaintext requests, and requests from clients outside `ZAP_API_ALLOW`, by closing the connection (curl reports an empty reply). ZAP checks the client address and, for direct requests, the Host header against that list.

## Sidecar (geophone-sidecar)

A second, optional container that reads what ZAP recorded, runs detectors ZAP doesn't have, looks up vulnerability data, and raises its findings as ZAP alerts (named `Sidecar: ...`). It is one static Go binary (18 MB image, no shell, UID 65532), built, tested, scanned, signed and published with the ZAP image as `ghcr.io/benheise/geophone-sidecar`.

| Detector | Finds | Risk |
|---|---|---|
| `tech` | Servers, frameworks, CMSs, JavaScript libraries, admin consoles, edge appliances and third-party services, with versions, from headers, cookies, meta tags, page titles, script and stylesheet URLs (including the version in jsDelivr, unpkg, esm.sh, cdnjs and Google CDN URLs) and content. A CDN alias such as `jquery@3` stands for the newest 3.x, so that library is listed without a version; a page that loads a library in several versions is listed with each. Its own fingerprint database: 657 technologies, written for this project and not derived from Wappalyzer's GPL-3.0 data (see [Fingerprint database](#fingerprint-database)) | Info |
| `tephra` | Products by the IDs of the [Tephra](#product-ids-from-tephra) library, which Outcrop, Hinterland and Craton use as well, so results of several tools can be joined. Many of its rules came from `tech`'s database, so the two agreeing is not two independent sources. One finding (`Product Identified: ...`) per product and version on a site, beside that of `tech` if both know it | Info |
| `enrich` | For each version found by `tech`: known vulnerabilities from OSV (npm packages) or the NVD (by CPE), with CISA KEV and EPSS for each CVE, and end-of-life status from endoflife.date. Also adds KEV and EPSS context to the CVEs in ZAP's Retire.js alerts (rule 10003). Other rules' alerts are left alone, because they quote the page: a comment that names a CVE must not earn the page a KEV finding (`SIDECAR_CVE_ALERT_PLUGINS` adds rules) | KEV: High. Vulnerable component: High at EPSS ≥ 10% or CVSS ≥ 9, else Medium, or Low when every known CVE is rated low. End of life: Medium |
| `secrets` | Credentials in responses and in URLs (as sent and decoded), with gitleaks' default rules (221 content patterns, with their entropy checks, paths and allowlists). The value is never stored or sent to ZAP: alerts carry its first four and last two characters, its length and an HMAC fingerprint. The strings that `js-endpoints` puts together are read too, for secrets that a script spells in pieces or with escapes. A message is scanned for at most 3 seconds (and those strings for 3 more); if that runs out, an Info finding says the scan was incomplete | High in a response, Medium in a URL, Low for gitleaks' generic rule |
| `leaks` | Credentials that a page sends to another site, in the address, the name of the host, the headers or the body of a request: the page's own session cookies and access tokens, recognised by their value where they turn up again (also escaped, in JSON, or in base64); an address of the page's site that has a credential in it (`?reset_password_token=…`, `/reset/<token>`, `#access_token=…`, an OAuth `code`), as analytics scripts and `Referer` headers send it; keys that belong on a server (gitleaks' rules that know a key by its look, without the public kinds); passwords, OAuth client secrets, and the secret of an authenticator app, which some pages have an outside service draw as a QR code. "Another site" is another registrable domain than that of the page. The values are redacted as for `secrets`, and nothing is told of a password | Medium. Low for a token in a header of its own, which the other site has to allow (so it is often one of the application's services), or that goes from one of Amazon's API gateways to another; for a token or cookie if the browser doesn't say which page made the request; for an OAuth `code`, a `sid`, or a UUID in a link (which can be the number of an order); for a password that goes to an address for user accounts or sessions; and for an address of the site's own in a link that opened a page (someone can have shared it on purpose) |
| `exposure` | OpenAPI/Swagger documents, GraphQL introspection, source maps (served or referenced), phpinfo, the Werkzeug debugger, Django/Laravel/Rails debug pages, Spring Boot Actuator, `.git`, `.env`, Apache server-status, nginx stub_status, Prometheus metrics, backup files | Werkzeug, `.git` and `.env`: High. Others Low to Medium; an API specification or a mere reference to a source map: Info |
| `jwt` | Tokens with `alg: none` or no signature, key-source headers (`jku`, `x5u`, `jwk`), path characters in `kid`, no expiry or a long life, tokens in URLs, sensitive claims. Tokens of one kind (issuer, header, claim names, place) are one finding | High to Low |
| `oauth` | Implicit flow, missing `state` and PKCE, `plain` PKCE, HTTP redirect URIs, tokens in URLs | Medium to Low |
| `cors` | `null` origin allowed with credentials; any cross-site origin reflected with credentials | Medium |
| `bigip` | Back-end addresses decoded from F5 BIG-IP persistence cookies | Low |
| `tls` | From the egress guard's log of each site's real certificate (ZAP only sees its own re-signed one): failed verification, expiry within 30 or 7 days, weak keys and signatures, no forward secrecy, `ZAP_TLS_SKIP_VERIFY` hosts | Medium to Info |
| `cdn` | The CDN, WAF or cloud provider in front of each site, from the address the guard connected to (ProjectDiscovery cdncheck's ranges) or its CNAME | Info |
| `takeover` | A provider's "unclaimed resource" page on a host whose CNAME points at that provider (can-i-take-over-xyz fingerprints). Needs DNS, so it is off when offline | High, or Medium with Low confidence if the page came with a success status: it may only quote the message |
| `refs` | Cloud storage buckets (S3, GCS, Azure, DigitalOcean, Firebase) and internal hostnames named in pages and scripts; Azure SAS URLs | Info, Low, Medium |
| `js-endpoints` | Paths and URLs a script refers to, read from its syntax tree, so concatenated and template-literal paths (`/api/orders/{var}/lines`) are found. Scripts over 256 KiB are not parsed (a syntax tree can take 200 times the script's size), nor are those the parser doesn't understand: their quoted paths and URLs are still listed, without the joined ones. If the check for secrets among them can't finish, the finding only says how many there are | Info |
| `favicon` | Each site's favicon hash in Shodan's format (`http.favicon.hash:`), to find other hosts running the same thing | Info |
| `params` | Parameters of addresses and forms named like redirect, URL-fetch, file and command inputs, worth a manual look. What was entered in a form is not quoted | Info |

**Secrets in findings.** Whatever `secrets`, `leaks`, `jwt`, `oauth` and `refs` recognise as a credential in a message is replaced with `[redacted]` in every finding about that message: in its URL (with the name of the host, also in what `tls` and `cdn` find about that), texts and data, also where it is percent-encoded, written with the escapes of JavaScript or HTML, or cut short. In every URL that a finding names, also one inside another, the values of parameters that carry credentials by name (such as `token`, `access_token`, `authorization`, `api_key`, `sig`, `X-Amz-Signature`, `password`, `user[password]`, `sid`, `jsessionid`, and `code` in an OAuth callback) are replaced whatever they look like. So are texts in JSON whose field has such a name (in a list, those before the first thing that isn't a text), a user name and password, and a user name alone from 16 characters, because that is how tokens are passed. Two things stay: a credential that no rule knows, in a path or in a parameter with an ordinary name, and the beginning of a user name and password in an address that is cut before its `@`, if it can be taken for the name of a host. On the other hand, a site can have a text that looks like a token (16 characters or more, letters and digits) replaced in findings about requests from one site to another, and about hosts that have it in their name, by using it as its session cookie or sending it as a password. ZAP's own history still has the messages as they were.

**How it connects.** Set `ZAP_SHARE_DIR=/share` on ZAP and give both containers a shared volume there. The launcher writes the API key, the public root CA and the egress guard's per-site TLS log (`origins.jsonl`) into it; the sidecar mounts it read-only. The sidecar dials ZAP's API on the stack network over HTTPS (Host and SNI `zap`) and checks ZAP's certificate against that CA. It follows ZAP's history by message ID (each response once, ZAP's hidden types included), follows the TLS log, and polls ZAP's alerts for CVEs. For its lists of messages and alerts ZAP reads the whole session from disk, seconds of work after a few days of browsing, so the sidecar asks for those rarely, and never has ZAP busy with them for more than about 7% of the time; new messages are found one by one, which costs almost nothing. It notices session rotation and starts in the new session; when you load an older one, it goes on where it had stopped there. Findings are deduplicated per site and session, survive restarts, and are raised at most `SIDECAR_ALERTS_PER_MINUTE` a minute, always on the message they are about.

The container is `healthy` while ZAP answers and its history is being read.

**Deploy.** `deploy/portainer-stack.yml` includes it: verify the sidecar's digest like the ZAP image's (`scripts/verify-image.sh ghcr.io/benheise/geophone-sidecar:latest`) and replace `REPLACE_WITH_VERIFIED_SIDECAR_INDEX_DIGEST`. The stack puts both on a network with a fixed range (`172.30.213.0/28`) and adds that range to `ZAP_API_ALLOW`; change both if the range is taken. Without `ZAP_API_ALLOW` (the private-range default), no change is needed. To run ZAP alone, delete the `sidecar` service.

| Variable | Default | Meaning |
|---|---|---|
| `SIDECAR_ZAP_ADDR` | `zap:8090` | Where to dial ZAP's API. |
| `SIDECAR_ONLINE` | `true` | `false`: no downloads, lookups or DNS. KEV and EPSS come from what is already cached, versions found later aren't looked up, and the takeover check is off. |
| `SIDECAR_DETECTORS` | `all` | A list (`tech,secrets,exposure`) or exclusions (`-params,-js-endpoints`). Unknown names are refused. |
| `SIDECAR_ALERT_PREFIX` | `Sidecar: ` | Put in front of each alert name. |
| `SIDECAR_ALERTS_PER_MINUTE` | `120` | Rate at which findings become ZAP alerts, the gravest first. The rest wait in a queue that survives restarts and holds at most 5,000 of them and 16 MiB, the gravest ones; every finding is in `findings.jsonl` either way. |
| `SIDECAR_MAX_FINDINGS_PER_HOST` | `200` | Findings one detector records for one site in a session (10–100000). The last one says the limit was reached; further ones are counted in the log only. |
| `SIDECAR_CVE_ALERT_PLUGINS` | `10003` | ZAP scan rules whose alerts get KEV and EPSS context. List only rules that take their CVEs from their own data, not from the page. |
| `SIDECAR_NVD_API_KEY_FILE` | unset | File holding an NVD API key. Without one, NVD lookups are spaced 6 s apart. |
| `SIDECAR_POLL_SECONDS` | `3` | How often to look for new messages. |
| `SIDECAR_MAX_BODY_MB` | `4` | How much of each response the detectors read. |
| `SIDECAR_MAX_HAR_MB` | `64` | Largest message to fetch from ZAP (base64 makes it a third larger than the response). Larger ones are skipped and logged. Bodies are cut to `SIDECAR_MAX_BODY_MB` while they are read, so a higher limit costs hardly any memory. |
| `SIDECAR_SHARE_DIR`, `SIDECAR_DATA_DIR` | `/share`, `/data` | Mount points. |

**Its volume** (`/data`): `findings.jsonl` (every finding as JSON, rotated at 32 MiB, three old files kept), `cache/` (KEV, EPSS and lookup answers, refreshed daily and used beyond that while a source is down), `state.json` (position in ZAP's history and the TLS log), `seen-*.txt` and `alerts-*.jsonl` (what was already found in each of the last eight sessions, and what is still to be raised in ZAP), `lookups.json` (versions that still waited for their lookup when the sidecar stopped) and `hmac.key` (0600, the key secrets are fingerprinted with). To feed a SIEM, ship `findings.jsonl`.

### Fingerprint database

`sidecar/fingerprints/technologies.json` holds 657 technologies and 1,088 rules: 340 CPE names, 48 endoflife.date products and 104 npm packages, so the `enrich` detector can look versions up. Every entry records how its rules were checked (`basis`), and findings say so:

| Basis | Entries | Meaning |
|---|---|---|
| `npm` | 70 | Run against the files the package publishes on npm, latest and older releases (77 probes in `npm-probes.json`). This found patterns that didn't match the real files (the AngularJS, Handlebars and Select2 banners, jQuery before 1.9) and releases whose minified files carry no banner or put the version elsewhere (Moment 2.29, Axios 1.x, Lodash 4.17.15, TinyMCE 5, pdf.js 2–4) |
| `lab` | 54 | Seen in a running copy of the product: `scripts/fingerprint-lab.sh` fetches 47 pages from products in containers (Jenkins, Grafana, Gitea, Keycloak, Nextcloud, Drupal, Tomcat, Kong, Vault, Pi-hole, Jellyfin and more) and saves the page |
| `field` | 0 | Detected on public hosts that search engines identified as the product independently, by `scripts/fingerprint-field.py` (see [Field-testing fingerprints](#field-testing-fingerprints)), which writes the counts to `fingerprints/field.json` |
| `docs` | 533 | From vendor documentation or documented product behaviour (server banners, cookie names, embed URLs, appliance login paths), not checked here |

`sidecar/fingerprints/corpus/` keeps what was checked: 189 excerpts of published library files (permissively licensed packages only; the others are checked but not stored) and 47 lab pages. `go test` runs the database over all of them, so a pattern change that breaks a detection or a version fails CI. Where the address alone shows a technology, the page itself has to show it as well. A case can also name a technology that must not be detected (`-` in `-expect`, as `apache-httpd=-` on TomEE's pages, whose `Server: Apache TomEE` once read as Apache httpd), so a fixed false positive stays fixed. `fingerprints/verified.json` records that every CPE was found in the NVD CPE dictionary, every slug at endoflife.date and every package on npm; the lint test fails on metadata that isn't there.

A literal prefilter keeps the cost down: one pass over a body finds the texts that the rules need, and only the regexps of rules whose text is there run. A 480 KiB page and a 390 KiB script made of all corpus files take 24–33 ms together on a 2.1 GHz amd64 core, against 390–400 ms without it (`go test -bench Fingerprint ./internal/detect`). Ordinary pages name fewer products and take a fraction of that; a Pi 5 core is slower. The secrets scan works the same way.

To add or change a fingerprint, from `sidecar/`:

```sh
go run ./cmd/fpcheck lint                     # offline checks; also run by go test
go run ./cmd/fpcheck verify                   # new CPEs, EOL slugs, npm names (NVD_API_KEY speeds it up)
go run ./cmd/fpcheck npm -only <id>           # library: check against npm-probes.json packages
../scripts/fingerprint-lab.sh <name>          # product: check against a running container
go run ./cmd/fpcheck show fingerprints/corpus/lab/<name>.json
go run ./cmd/fpcheck har page.har             # what the database detects in a HAR file, and where
```

`fingerprint-lab.sh` saves each page that passes, with everything detected on it as the expectation from then on. It runs the newest release of a product, to notice what changed; `LAB_RECORDED=1` runs the image that the saved page came from, by its digest.

Rules (`in`): `header`, `cookie` (name regex, optional value regex), `meta`, `title`, `html`, `script` (script `src`), `url`, `js`, `css`. A `(?P<v>...)` group captures the version; a later rule may refine it (`11` to `11.1.2`). `version_only` rules never detect on their own, for markers several products share (Atlassian's `ajs-version-number`). A `url` rule counts only for an address that the site has, not for one it answers with 404, 410 or a server error. A cookie name starts with `^`, or it would match the end of other names. In `npm-probes.json`, `shows` is for a file that names another version than its package's, and `no_version` for files that name none.

### Product IDs from Tephra

`sidecar/internal/tephra/` is an unchanged copy of the Tephra fingerprint library and its Go engine (MIT; release and checksums in `VENDORED.txt` and `SHA256SUMS`, checked in CI): 1,145 products, 2,293 rules. The `tephra` detector runs it over every response and puts the product's Tephra ID, version, confidence, CPE names and the rules that matched into the finding's `data` (in `findings.jsonl`) and its text (in ZAP). Several tools that use the library name the same page alike.

- It reads what came through the proxy and nothing else. The other tools ask for `/`, and for some fixed addresses; here such an address counts only if the browser asked for it. They also read a chain of redirects as one answer, and the sidecar reads each answer by itself.
- It costs about four times what `tech` does on pages and scripts, and it reads JSON and plain text, too, which `tech` doesn't. A 30 KiB page took 6 ms and the large corpus page and script 130 ms together, on one amd64 core; the worst page of 1 MiB we could make took 0.6 s. A Pi is slower. The sidecar reads ZAP's history after the fact, so no response waits for this, but both containers share the Pi's processor. `SIDECAR_DETECTORS=-tephra` turns it off, and with it the second finding for what both databases know.
- `enrich` looks up the versions that `tech` found, not those that only `tephra` found.
- Each rule says what it rests on, and the finding repeats it (`basis`). For 1,040 of them that is `unrecorded`: they come from earlier tools of the same author, which didn't write down where a pattern came from. Treat these as leads. Most of them are this repository's own earlier fingerprints.
- The finding quotes what matched only for the title, the generator and application names, and the `Server`, `X-Powered-By` and `X-Generator` headers. Of anything else, such as a cookie, an address or another header, it names the field, because the value can be a secret.
- A page that is quoted in JSON or plain text doesn't count as the site's: there, its title and tags aren't read.

To take a newer release, copy it with Tephra's `tools/vendor.sh` from a `tephra-v*` tag; don't edit the files.

**Offline use.** `zap-sidecar scan-har FILE` runs the detectors over a HAR file exported from a browser or from ZAP and prints findings as JSON lines:

```sh
docker run --rm -v "$PWD/site.har:/in.har:ro" ghcr.io/benheise/geophone-sidecar:latest scan-har /in.har
```

**Limits.**

- Versions come from what sites show, so a backported fix looks vulnerable. The vulnerable-component alert says so, and its confidence is Medium. Some packages ship banners a release behind (DataTables 1.13.8 says 1.13.7, Hammer.js 2.0.8 says 2.0.7, Stimulus 3.2.2 says 3.2.1); the database reports what the file says.
- Most fingerprints (533 of 657) are from documentation, not tested here; edge appliances (Citrix, Fortinet, Ivanti, Palo Alto) can't be run in the lab. Treat a detection from a `docs` entry as a lead until [field-testing](#field-testing-fingerprints) confirms it.
- `leaks` knows a page's session cookies by their names, and its tokens from the `Authorization` header (or `X-Auth-Token`, `X-Access-Token` and `X-Session-Token`), if they have 16 to 8,192 characters. It remembers 2,000 of them (50 for each site), in memory only. After a restart it knows a token again when the page uses it next, and a cookie if a framework gave it its name (`PHPSESSID`, `connect.sid`, `_app_session`); others when the site sets them anew. It finds passwords by the name of their field, which has to end with `password`, `pwd` or the like (`passwordInput` doesn't), and credentials in an address by the name of the parameter or, in the path, by what stands before them. A label or an error message in such a field isn't a password, so it misses one that is a word with an accent or in another alphabet, and one of a few words in a list, while a label of one word in another language (`Pflichtfeld`) looks like one; it also misses a number in JSON, and all but the first in a list. It can't look into compressed or encrypted bodies, into what is sent over a WebSocket once that is open, or into session recordings that don't name the field, and it takes a tracker behind a subdomain of the page's own site for a part of that. It can't know who runs a site, either: a sign-in shared by `example.com` and `example.net` looks like a leak. What sign-ins and payments send on purpose is left out as far as it can be told: tokens that go back to the site that issued them or that a token names, addresses to return to (`redirect_uri`, `return_url`), and passwords for an address that looks like a sign-in, which that of a site that steals them can do as well.
- The NVD's matching can over- or under-report for a product; OSV is used instead for npm packages because it matches package versions exactly.
- `cors` sees only the origins your browser sends. A reflected cross-site origin may be an allow-listed partner, so that alert has Low confidence until you repeat the request with an unrelated `Origin`.
- `js-endpoints` and `params` are leads for manual testing, not vulnerabilities.
- Sites choose much of what the detectors read, so all of it has bounds. With a log line when one is reached: 200 findings per detector, site and session (the last one says so in ZAP, too), 20,000 per session for a domain with all its subdomains, 200,000 per session in all, 40 component versions per site looked up between feed refreshes, and 300 lookups an hour in all (the rest follow when they are seen again). Without one: a message's first 5,000 headers and its first 5,000 parameters in the address and in a form, 50 tokens of it and at most ten in one header or body, and 20 secrets per rule. `tephra` reads a message's first 1,000 header names with 100 values each and 300 cookies of the request, leaves out tags with more than 8 KiB of attributes, and reports the 100 surest products of a page (more than that is logged). Cached lookups are deleted after 30 days.
- A message that ends the sidecar twice while the detectors read it (by using up its memory, for example) is left out after that, with a warning in the log. If ZAP can't give the message that one of its alerts is about, the sidecar tries again for about an hour; after that, what it found is in `findings.jsonl` and the log, but not in ZAP.
- Text from pages is stored with control characters written as escapes. ZAP's Markdown and JSON reports do not escape `<` and `>` in alert text (its HTML report does), for its own alerts as for the sidecar's: treat those two formats as untrusted input wherever they are rendered.
- Online, the sidecar tells OSV, the NVD and endoflife.date which components and versions you came across, and resolves the hostnames you visit.
- Data it bundles, pinned by SHA-256 in `sidecar/data.lock`: gitleaks' rules (MIT), cdncheck's ranges (MIT), can-i-take-over-xyz's fingerprints (CC BY 4.0). Attribution and licences are in `/usr/share/zap-sidecar/` (`NOTICE`, `licenses/`).

### Field-testing fingerprints

`scripts/fingerprint-field.py` tests `docs` entries on real hosts. It asks search engines for hosts running the product, opens each one in a browser that goes through a throwaway Geophone, runs this checkout's database over the browser's HAR (`fpcheck har`), and records whether the detection fired. An entry confirmed on two or more hosts, with no false positives, can move to basis `field`.

How a host was identified decides what its result proves:

| Oracle | The host was found by | Counts as confirmed |
|---|---|---|
| `cpe` | the engine's own fingerprinting: Shodan `cpe:`, Censys `software.cpe` | yes |
| `engine` | a curated query on the engine's product field (`fingerprints/field-queries.json`), or the engine's own labels for the host naming the product | yes |
| `vendor-domain` | the page loading a script or URL from the vendor's domain (urlscan `domain:`, HTML searches) | yes, unless `--strict` |
| `self` | the page containing one of the rule's own strings | only if you say so (`--confirm self`) |
| `listed` | you, in a `--targets` file | yes |

254 of the 533 `docs` entries have a CPE. Most of the rest are hosted services detected by their embed script, which urlscan finds by the domain it's loaded from. Wappalyzer-derived labels (Shodan's `http.components`) are never used, so nothing from Wappalyzer reaches the database.

**Set-up**, on the machine where the browser will run:

1. Keys for any of the engines; each is used when its key is set: `SHODAN_API_KEY`, `CENSYS_API_TOKEN` and `CENSYS_ORG_ID` (Censys Platform personal access token), `NETLAS_API_KEY`, `URLSCAN_API_KEY`, `ZOOMEYE_API_KEY`, `FOFA_KEY`. Free tiers are small: `--budget` caps uncached queries per engine per run (20), results are cached for 30 days in `fieldtest/cache/`, and Shodan reads only the first page of results (a query with a filter costs one query credit).
2. Go, to build `fpcheck` from the checkout, and Playwright: `pip install playwright && python -m playwright install chromium`. `--browser-path` uses an installed Chrome or Chromium instead; `--browser firefox` works too.
3. A throwaway Geophone with a temporary session:

```sh
docker run -d --rm --name zap-field -p 127.0.0.1:8090:8090 \
  -e ZAP_SESSION=none -e ZAP_API_ALLOW=127.0.0.1 \
  -e ZAP_EGRESS_PUBLIC_ONLY=true -e ZAP_EGRESS_READ_ONLY=true \
  -e 'ZAP_TLS_SKIP_VERIFY=re:^[0-9.]+$' \
  ghcr.io/benheise/geophone:latest
```

Verify the image first with `scripts/verify-image.sh`, as for the Pi.

Appliances found by address present self-signed certificates, which the egress guard refuses. `ZAP_TLS_SKIP_VERIFY` here skips the check for IP addresses only; names are still verified (one with a bad certificate counts as unreachable), and the size limits stay. `ZAP_EGRESS_PUBLIC_ONLY` makes the guard refuse private addresses itself, and `ZAP_EGRESS_READ_ONLY` everything but GET and HEAD; the script stops if the proxy doesn't. Leave the first out only for `visit --targets` runs against your own LAN hosts, and the second only for `--allow-posts`. Keep 8090 on both sides. Don't point the script at your everyday instance: the guard there refuses those hosts, and the session would fill with third-party traffic.

**Running it**, from the repository root:

```sh
scripts/fingerprint-field.py plan --category "Web server" --limit 10   # the queries it would send; no API calls
scripts/fingerprint-field.py run --limit 10 --confirm self             # search, visit, ask you about self hosts
scripts/fingerprint-field.py run --tech citrix-adc,fortigate-sslvpn --per-tech 6
scripts/fingerprint-field.py visit --targets mylab.txt                 # your own hosts: "<id> <url>" per line
scripts/fingerprint-field.py summary                                   # rebuild field.json and the report
scripts/fingerprint-field.py apply                                     # docs -> field where confirmed
```

A run visits up to `--max-hosts` (40) hosts and `--per-tech` (4) per technology. It leaves a technology alone once it has `--want` (2) confirmed hosts, and never visits a host twice for the same technology. Each visit ends as `confirmed`, `missed` (identified independently but not detected: the rule needs work), `false_positive` (detected, but you said it isn't the product), `unconfirmed` or `not_detected` (self hosts nobody confirmed), `blocked` (401, 403, 406, 429 or 503) or `unreachable`.

A detection counts where the visited host shows the product, or a host of the same domain or address that it led the browser to. A script, stylesheet or embed of the product counts from anywhere, because the page loads it. What doesn't count: a third party's server, the error page of ZAP or its guard about a host that can't be reached, and an address that matches only because the script itself asked for it, the one from the engine or from `--targets` included. The report says where such a detection was seen (`detected only at`). What you once said about a host holds for later visits.

`fieldtest/report.md` lists misses with what the page showed (title, `Server`, `X-Powered-By`, generator, cookie names) to write a better rule from. Read a miss before changing the rule: a CPE can be broader than the entry (FortiOS covers every FortiGate web interface, not only the SSL VPN portal), and an engine's data can be weeks old. After `apply`, run `go test ./...` in `sidecar/`.

`fieldtest/` is git-ignored: its results, HARs, cache and report name third-party hosts, so keep them to yourself. `fingerprints/field.json` holds only per-technology counts, the versions seen and which engines and oracles confirmed them. `fpcheck lint` requires basis `field` to have at least two confirmed hosts and no false positives there. Third-party pages never go into the corpus.

**Safeguards.** The browser only reads. It sends GET and HEAD only (anything else is blocked unless `--allow-posts`), fills in no forms, and uses no credentials. It opens the page the engine found plus at most two paths taken from `url` rules or `field-queries.json`. Each host gets a fresh browser context; pop-ups are closed, downloads refused and service workers blocked; it waits 3 seconds between hosts.

Never visited: government and military names (`.gov`, `.mil` and national equivalents), organizations matching `--exclude-org`, the US DoD's /8 networks, hosts tagged as honeypots, urlscan pages with a malicious verdict, and anything in `fieldtest/exclude.txt` (domains, addresses and CIDR ranges, one per line). `--include-gov` lifts the government exclusions. Names, networks and `exclude.txt` also hold for every address that a name resolves to and for whatever a page loads or redirects to, and so does the rule that an address must be public: a page can't steer the browser onto your network or to a host you left out. A host in `--targets` may be on your network, but the rest holds for it as well.

That is checked in the browser, and again in a small proxy that the script puts between the browser and ZAP, because the browser's filter sees neither the later hops of a redirect nor a worker's WebSockets. Shared workers, `fetchLater` and WebRTC, which it doesn't see either, are off; the script stops if the browser sends WebRTC packets around the proxy all the same.

Two things only ZAP's guard can check, which is why the script insists on a ZAP with both settings above. A name can answer differently when ZAP connects than when the script looked it up; the guard judges the address that it connects to. And the browser itself sends some POST requests that its filter doesn't see, for a page that is being left (`sendBeacon`) and to report what a site asked it to report; over HTTPS, only the guard sees the method. `--unguarded-proxy` goes on without: then a page can do both.

This still visits hosts you don't own. They are public pages that search engines have already fetched, and the script only views them. Even so, check the engines' terms and your employer's policy, and run it from your own connection, not a work network or VPN. Pages can carry hostile script; the browser profile is fresh each time, but a VM is better still.

The engine clients follow each API's documentation and are tested against recorded responses, not live accounts. Start with `--limit 2`, and look in `fieldtest/cache/` if an engine returns nothing.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `ZAP_API_KEY` | unset | API key. If neither this nor `ZAP_API_KEY_FILE` is set, the first start generates a 64-character key in `/home/zap/api-key` (`docker exec zap zap-launcher api-key` prints it). Prefer that, or `ZAP_API_KEY_FILE`: an environment variable is visible to anyone who can inspect the container, and the launcher warns when the key comes from one. |
| `ZAP_API_KEY_FILE` | unset | Read the key from a file instead (a Docker secret, for example). |
| `ZAP_API_ALLOW` | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` | Who may use the API: IPv4 addresses or CIDR ranges, IPv6 addresses, hostnames, `re:<regex>` (ZAP matches it against the whole address or name). `127.0.0.1`, `localhost` and `zap` are always added. A pattern that matches every address is refused. The proxy is not restricted by this. Left unset, the launcher warns: the default includes every Docker network. |
| `ZAP_API_HTTPS` | `true` | The API answers over HTTPS only (ZAP's `api.secure`); the launcher's own calls use HTTPS on loopback and check ZAP's certificate. `false` restores plain HTTP. |
| `ZAP_PASSTHROUGH` | empty | Sites not to decrypt or record. A domain covers itself and its subdomains on any port; `re:<regex>` is matched against `host:port`. HTTPS to them is tunnelled untouched; plain HTTP is forwarded but kept out of the session (ZAP's "exclude from proxy" list, re-applied at every start and session change). Separate entries with commas or spaces. |
| `ZAP_EGRESS_GUARD` | `true` | Route ZAP's outbound traffic through the egress guard. `false` makes ZAP connect directly, without certificate checks or size limits. |
| `ZAP_EGRESS_PUBLIC_ONLY` | `false` | The guard refuses connections to addresses that are not public (private, loopback, link-local, carrier-grade NAT, and IPv4 addresses of those kinds carried in IPv6). Leave it off to browse LAN sites through the proxy. |
| `ZAP_EGRESS_READ_ONLY` | `false` | The guard refuses every method but GET and HEAD, with a 502 page that says so. WebSockets still open, and HTTPS to sites in `ZAP_PASSTHROUGH` goes around the guard. |
| `ZAP_TLS_CA_FILE` | unset | PEM file of extra CA certificates the guard trusts, on top of the system roots. |
| `ZAP_TLS_SKIP_VERIFY` | empty | Hosts whose certificates the guard does not check: domains (with subdomains), IP addresses, `re:<regex>` on the host name. The regex has to match up to the end of the name, with or without a `$`. |
| `ZAP_MAX_RESPONSE_MB` | `32` | Largest response the guard passes to ZAP, after decoding (1–1024). Also the largest WebSocket message from a site. |
| `ZAP_MAX_INFLIGHT_MB` | an eighth of the memory limit, 64–1024 (256 at 2 GB) | All responses and unfinished WebSocket messages the guard is passing at once. Beyond it, responses wait (the oldest that holds anything always proceeds), and after five seconds of waiting the guard drops a stalled one, or the largest, to make room. At least `ZAP_MAX_RESPONSE_MB`. |
| `ZAP_PSCAN_DISABLE` | `10094,90005` | Passive rule IDs to switch off at every start (commas or spaces). Empty switches nothing off; rules already off stay off until re-enabled through the API (`/JSON/pscan/action/enableScanners/?ids=...`). Rule IDs are listed by `/JSON/pscan/view/scanners/`. Technology Detection isn't in that list; to drop it, remove it from `addons.lock` and rebuild. |
| `ZAP_SESSION` | `passive` | Base name of the persistent session in `/home/zap/session`. `none` gives a fresh, temporary session on every start. |
| `ZAP_SESSION_ROTATE` | `weekly` | `off`, `daily`, `weekly` (ISO week) or `monthly`. The period is appended to the name (`passive-2026-W49`); when it changes, the launcher switches ZAP to a new session through the API. |
| `ZAP_SESSION_KEEP` | `4` | Rotated sessions to keep, the current one included. Older ones are deleted at start and at each rotation. Sessions under other names, and the unrotated base name, are never touched. |
| `ZAP_SHARE_DIR` | unset | A directory (a volume shared with [the sidecar](#sidecar-geophone-sidecar)) where the launcher writes the API key (0600), the public root CA and the egress guard's per-site TLS log `origins.jsonl` (0600, rolled at 8 MiB). Must be writable by UID 65532; a volume mounted at `/share` is. |
| `ZAP_STOP_TIMEOUT` | `45` | Seconds ZAP gets to shut down before the launcher signals it; 10 seconds after that it is killed. Keep the stack's `stop_grace_period` more than 10 seconds above this. |
| `ZAP_CA_DAYS` | `730` | Validity of a newly generated root CA (2 years). A shorter life limits how long a stolen CA key is useful; replacing it means re-importing it in Firefox. |
| `ZAP_CA_FILE` | unset | Use your own root CA: a PEM file with the certificate and its unencrypted PKCS#8 RSA key. ZAP accepts only RSA root CAs. |
| `JDK_JAVA_OPTIONS` | unset | Extra JVM options, for example `-Xmx1g`. By default the heap is 70% of the container's memory limit and Netty's off-heap buffers are capped at an eighth of it: at 75% and uncapped, the kernel killed ZAP under concurrent large responses. |

`regex` entries are checked with Go's RE2 syntax before use, which is a subset of the Java syntax ZAP applies, and must not contain commas or spaces.

Further ZAP options can be passed as the container command, after `run`, for example `command: ["run", "-config", "pscans.maxAlertsPerRule=10"]`. The launcher refuses options it controls (every `api.*` key, `network.connection.httpProxy.*`, `network.localServers.mainProxy.*`, `-host`, `-port`, `-dir`, `-session` and similar) rather than let them silently weaken the setup. It also refuses `-addoninstall`, `-addoninstallall`, `-addonuninstall` and `-addonupdate`: they make ZAP download add-ons at start, which are not pinned or checked, and could bring in the active scan rules the image leaves out. Settings changed through the API (alert filters, passive rule thresholds) are saved in the volume when ZAP shuts down cleanly.

The launcher fails closed. It stops the container with a message saying what to fix on any of these:

- a short or malformed key;
- an allowlist, or a skip-verify list, that matches everything;
- an unreadable `ZAP_TLS_CA_FILE`;
- an unknown rotation period;
- an in-flight budget below the response cap;
- an expired root CA;
- a non-writable `/home/zap` or `/tmp`;
- a forbidden extra option.

## The volume

With `ZAP_SHARE_DIR`, a second volume holds copies of the API key and the public root CA, and the egress guard's TLS log, for the sidecar (see [Sidecar](#sidecar-geophone-sidecar)). The volume below is ZAP's own.

| Path | Contents |
|---|---|
| `/home/zap/ca/zap-root-ca.pem` | Root CA certificate and private key (0600) |
| `/home/zap/ca/zap-root-ca.crt` | Public certificate, for browsers |
| `/home/zap/api-key` | Generated API key (0600), only if you didn't set one |
| `/home/zap/session/` | Session databases (`passive-2026-W49.session` and its files): every request, response and alert, one session per period |
| `/home/zap/.ZAP/` | ZAP's home: settings, logs |

Sessions rotate weekly and the four newest are kept, so captured traffic doesn't pile up on the Pi (see `ZAP_SESSION_ROTATE`). Alerts in a deleted session are gone with it; export a report first if you want to keep them. To look at an older week while the stack runs:

```sh
curl -s -x http://<pi>:8090 --cacert zap-root-ca.crt -H "X-ZAP-API-Key: $KEY" \
  "https://zap/JSON/core/action/loadSession/?name=/home/zap/session/passive-2026-W48"
```

The launcher switches back to the current period's session at the next period change, or at restart.

Back up the volume with the stack stopped. Treat backups like the live volume: they hold the CA key and captured credentials. So does anything that can read the volume, Portainer's admins included. With [automatic updates](#automatic-updates), `/opt/geophone/backup` holds a copy of `ca/zap-root-ca.pem` and `api-key` from every volume the proxy has had, readable by root only.

### Root CA lifecycle

ZAP keeps its root CA in `config.xml` and only saves that on a clean shutdown, so a container that is ever killed comes back with a new CA. The launcher avoids this: on first start it has ZAP generate a CA with `-certfulldump`, saves it in the volume, and loads it with `-certload` on every start. The smoke test checks that the CA survives both `docker stop` and `docker kill`.

The healthcheck reports the days left. The launcher warns 30 days before expiry and refuses to start once the CA has expired. To replace it: stop the stack, delete `ca/zap-root-ca.pem` from the volume (or set `ZAP_CA_FILE`), start it, and import the new certificate into Firefox.

If the CA changed because the volume was lost, the one that your browsers trust can come back: `sudo /opt/geophone/update.sh --restore` lists the copies that the [nightly run](#automatic-updates) made, with the beginning of each certificate's SHA-256 fingerprint (Firefox shows it in the certificate viewer), and with one of the names it puts that CA and its API key into the volume, restarts the containers (or starts new ones, if they are gone, too) and checks that the proxy works. If it doesn't, the keys from before come back. A copy whose root CA is damaged is refused from the start; if only its API key is, that is left out, and ZAP keeps the one that it has, or gets a new one. To use copies that you keep on another machine, put them into `/opt/geophone/backup` first (`sudo sh -c 'umask 077; cp -R COPIES/. /opt/geophone/backup/'`). Without the updater, copy your backup's `ca/zap-root-ca.pem` into the volume (owner 65532, mode 0600) and restart ZAP.

## Launcher commands

```sh
docker exec zap zap-launcher healthcheck   # API answers with the key (HTTPS); queue length; egress guard; CA expiry
docker exec zap zap-launcher api-key       # print the API key
docker exec zap zap-launcher ca            # print the root CA certificate (PEM)
docker run --rm IMAGE version              # launcher and ZAP versions
```

There is no shell. For anything else, read the logs (`docker logs zap`) or inspect the volume from a throwaway container.

## Build

```sh
docker buildx build -t geophone .
docker compose up -d        # local build and run, from compose.yaml
```

Behind a TLS-inspecting proxy, pass its CA as a BuildKit secret; it is used only in build stages and never reaches the final image:

```sh
docker buildx build --secret id=ca,src=/path/to/corp-ca.pem -t geophone .
```

Only the build stages run commands, and they run on the build platform: the final stage only copies files. The runtime's root filesystem is assembled in a build stage with `apk --root --arch <target> --no-scripts` from Wolfi packages. An arm64 image therefore builds on an amd64 machine without emulation (`--platform linux/arm64`), and the reverse. The Netty jars come from `MAVEN_REPO` (Maven Central by default); when a download from there fails, the build tries `MAVEN_MIRROR` (Google's copy of Central by default; empty turns it off) before it waits and retries. Point either at your own mirror if you need to. Every jar is checked against the SHA-256 in `netty.lock`, whichever host served it.

### Supply chain

- **ZAP**: the Linux release archive from GitHub, checked against the SHA-256 that ZAP publishes in `ZapVersions.xml` (pinned as `ZAP_SHA256`). Every bundled add-on is deleted.
- **Add-ons**: exactly the ones in `addons.lock`, each downloaded from the zap-extensions releases and checked against the marketplace SHA-256. The build fails if a URL doesn't match the add-on's ID and version, or if the count is off.
- **Netty**: the network add-on (the proxy engine) shades Netty 4.1.134.Final, which has fixable critical and high advisories in the HTTP, HTTP/2 and TLS handlers, the code that parses whatever sites send. The build removes that copy, unpacks the modules pinned in `netty.lock` (4.1.142.Final, same 4.1 line, each checked against its SHA-256) in its place, and corrects the add-on's SBOM to match. The build fails if the add-on's SBOM lists a Netty module that `netty.lock` doesn't cover. Empty `netty.lock` once a network release ships a fixed Netty; `scripts/bump-versions.sh` tells you when.
- **SBOMs**: each add-on's CycloneDX SBOM goes to `/zap/sbom/`, so scanners see the libraries inside the add-ons.
- **Build images** (`cgr.dev/chainguard/go`, `wolfi-base`): in CI, `ci/resolve-bases.sh` resolves each to its digest, verifies Chainguard's keyless signature on that digest (`chainguard-images/images` release workflow), and the build uses exactly those digests. The image labels `dev.geophone.build.*` record them. The tests in CI use the same digests.
- **Build tools**: BuildKit (in the workflow) and the image that reads the Dockerfile syntax (first line of each Dockerfile) are pinned by digest, because they run every build step.
- **Launcher**: Go standard library only, static, built with `-trimpath`. `go vet`, the unit tests and govulncheck run in the build; govulncheck fails it on any reachable vulnerability (override deliberately with `--build-arg GOVULNCHECK=0`).
- **Runtime**: no base image. `wolfi-baselayout`, `ca-certificates-bundle`, `java-cacerts`, `openjdk-25-jre-headless` and its dependencies, installed from the Wolfi repository with apk, which checks every package signature against the keys in the verified `wolfi-base`. The JDK major is pinned (`JDK_MAJOR=25`, an LTS release); patch releases arrive with the weekly rebuild. Headless means no X11, font or ALSA libraries.

### Keeping it current

```sh
scripts/bump-versions.sh           # pinned vs latest: ZAP, every add-on, Netty, and every tool pin
scripts/bump-versions.sh --apply   # rewrite ZAP_VERSION/ZAP_SHA256, addons.lock and netty.lock
```

After `--apply`, rebuild, run the smoke test and re-scan before publishing.

## CI

`.github/workflows/build.yml` runs on pull requests, on pushes to `main`, every Monday at 05:23 UTC, and on demand. Every build starts from scratch (no cache), so the weekly run picks up fixes in the Wolfi packages and build images even when nothing in the repository changed.

| Job | Pull request | `main` (push, schedule, manual) |
|---|---|---|
| Lint | hadolint (both Dockerfiles), shellcheck, launcher and sidecar `go vet`/tests, the tests of the scripts (field test, vulnerability gate, publishing, updater, installer), actionlint, zizmor (pedantic) | same |
| Build (amd64 and arm64, native runners) | build both images, smoke tests, scan, gate; nothing pushed, and the job's token can't write packages | the same steps with that right: builds pushed **by digest only**, then pulled back and smoke-tested, scanned and gated as pushed |
| Publish (environment `release`) | — | after approval: for each image, index, sign, attest; verify both, then move tags |
| Pinned versions | — | report which pins have newer releases (`scripts/bump-versions.sh`); a failure shows, but doesn't fail the run |

A newer run on `main` ends the builds of an older one. Publishing runs one at a time and is never cut short, and an older run (one that somebody re-runs, for example) can't take the tags back from a newer one. Don't re-run an older run while a newer one still builds, though: GitHub lets the last one started win, so that would end the newer one's builds.

The smoke test (`ci/smoke-test.sh`) needs no internet. It starts a local target (`ci/target`) that serves HTTP and HTTPS responses built to trip passive rules, then runs the image read-only with no capabilities and checks:

- the image itself: the user, no shell, the version label;
- health and process users; that the API key is not on the java command line; volume and key file permissions;
- the API: refused without the key; refused, even with the key, for a client outside `ZAP_API_ALLOW`;
- the API over HTTPS only (plaintext refused even with the key); the launcher's warnings about the default allowlist and an environment-variable key;
- the root CA export (2-year validity), and that ZAP serves the same CA;
- the egress guard: self-signed, wrong-name and expired certificates refused with the reason; a `ZAP_TLS_SKIP_VERIFY` host and a `ZAP_TLS_CA_FILE` CA accepted; HTTP/2 to the origin; hop-by-hop headers dropped; a 64 MiB response and an unrequested encoding refused; three 1 GiB gzip bombs survived; a WebSocket frame declaring 1.5 GiB closed at its header; WebSockets (ws and wss) through ZAP and the guard;
- plain HTTP to a pass-through site forwarded but not recorded;
- session rotation: the week's session opened, and old sessions pruned to `ZAP_SESSION_KEEP` on restart;
- proxying: HTTP; HTTPS intercepted and trusted through the exported CA; HTTP/2 fallback; a pass-through host left untouched;
- passive alerts on HTTP and on decrypted HTTPS (including the Retire.js finding), no alerts for the pass-through host, and the HTML report;
- the added rule sets: Technology Detection names jQuery and WordPress and its API lists jQuery 1.8.1, the image scanner flags a JPEG carrying GPS Exif data (built by the target at start), Full Path Disclosure flags an error page, and the two rules switched off by default stay quiet;
- a clean `docker stop` (exit 0 through ZAP's API shutdown);
- restarts: the same API key, CA and alerts after a restart, and the same CA after `docker kill`;
- that the launcher refuses to start on bad configuration, including extra options that would bypass the guard or the HTTPS-only API.

The sidecar's unit tests include the fingerprint corpus and the database lint ([Fingerprint database](#fingerprint-database)); the lab itself pulls products from registries, so it runs by hand, not in CI. The sidecar's smoke test (`ci/sidecar-smoke.sh ZAP_IMAGE SIDECAR_IMAGE`) is offline too: it runs both images hardened, seeds the KEV and EPSS caches with two entries, sends traffic to fixtures under the target's `/sc/` (a GitHub token and a password generated at start, exposed documents, a Werkzeug page, an unsigned JWT, a BIG-IP cookie, reflected CORS, an OAuth implicit flow, an expiring and an expired certificate) and checks:

- the image: user, no shell, the bundled data files matching `sidecar/data.lock`; refusal to start without the share volume or with an unknown detector;
- the share volume's permissions, and that it holds no private key;
- one finding from every detector except `takeover` and `cdn` (which need DNS or a provider address) and the lookups (which need the internet), including the KEV finding from ZAP's own Retire.js alert;
- that neither planted secret reaches `findings.jsonl` or ZAP, and that the secret's ZAP alert is High with redacted evidence;
- alerts raised in ZAP with plugin ID -1; the healthcheck; no duplicates after a restart; `scan-har` on a HAR exported from ZAP.

The vulnerability gate (`ci/gate.sh`) fails on any HIGH or CRITICAL finding from Trivy or Grype that has a fix, and on a report that shows the scanner never looked at the operating system's packages. Unfixed findings are reported but don't fail. To accept a finding, add it to `ci/allowlist.txt` with an expiry date and a reason; expired entries stop applying.

Publishing happens only if every platform passed, and in the `release` environment: once a required reviewer is set there, a merge alone cannot publish a signed image; the run waits for that person's approval (weekly scheduled runs too). `ci/publish.sh` then:

1. Creates the multi-platform index with only the tag `candidate` (not for use: nothing about it has been verified yet), and checks that it references exactly the digests that were tested and scanned. It stops if either platform is missing.
2. Signs the index and each platform image with keyless cosign (the GitHub OIDC identity of this workflow on `main`).
3. Attests each platform's SPDX SBOM (Syft) and vulnerability report (Trivy, cosign-vuln format), and adds GitHub build provenance for the index.
4. Runs `scripts/verify-image.sh` against the digests of both images. Only if every signature and attestation of both verifies does it move `latest`, `zap-<version>`, `<YYYY-MM-DD>` and `sha-<commit>`, and it then checks that each tag resolves to the signed digest.

The sidecar goes through the same steps under `ghcr.io/benheise/geophone-sidecar`, tagged `latest`, `<YYYY-MM-DD>` and `sha-<commit>` (the same commit tag as the ZAP image it was tested with). Its build provenance is checked with cosign, as on a machine without `gh`, and the ZAP image's with `gh`.

Where the results go:

- **Images and attestations:** GHCR. Signatures, SBOMs and vulnerability reports are attached to each image as OCI referrers, or as `sha256-…` tags on registries without the referrers API.
- **Code scanning:** Trivy and Grype SARIF per platform, in the Security tab.
- **Workflow artifacts** (90 days): `scan-<arch>` (and `sidecar-scan-<arch>`) holds all scan outputs, both SBOM formats (SPDX and CycloneDX) and the gate summary. `verified-attestations` holds the SBOMs and reports as extracted from the signed attestations.
- **Run summary:** per-platform scan counts, digests and tags, plus the report on pinned versions.

### Verifying an image

```sh
scripts/verify-image.sh ghcr.io/benheise/geophone:latest ./attestations
scripts/verify-image.sh ghcr.io/benheise/geophone-sidecar:latest ./attestations-sidecar
```

This checks the keyless signature on the index and each platform, the SBOM and vulnerability attestations, and the GitHub build provenance (with `gh` when it is installed and logged in, else with cosign, from the copy of the attestation in the registry). `SKIP_PROVENANCE=1` leaves the provenance out on purpose, and the last line then says so. A tag is resolved once and everything is then checked by digest. It accepts only signatures from `build.yml` on `refs/heads/main` of the repository in the image path (for the sidecar, the repository without `-sidecar`), and rejects provenance from self-hosted runners. Signatures record the repository as GitHub spells it, so the script checks `ghcr.io/benheise/geophone` against `benheise/Geophone`, and images published before the rename against `benheise/zap-hardened`. For a fork, set `GITHUB_REPOSITORY` to its exact `owner/name`. With a directory argument, it writes each platform's verified SBOM and vulnerability report there. It needs docker (buildx), cosign 3.x and jq. On the Pi, a wrapper that runs the cosign image works.

### Setting up the repository

- Actions only needs the default read-only `GITHUB_TOKEN`; each job requests what it uses. The workflow sets `permissions: {}` and pins every action to a commit SHA, and Dependabot (`.github/dependabot.yml`) keeps those pins current with a 7-day cooldown.
- The first publish creates a private GHCR package. Make it public in the package settings if you want anonymous pulls. It links to the repository through the `org.opencontainers.image.source` label. Image names follow the repository name, so the first publish after a rename creates new private packages too; the old ones keep their images.
- `ubuntu-24.04-arm` runners are free on public repositories. On private repositories they have 2 vCPUs and use the plan's included Actions minutes.
- Code scanning needs a public repository or GitHub Advanced Security. Without it the SARIF upload is skipped, and the SARIF is still in the artifact.
- Require the `Lint`, `Build amd64` and `Build arm64` checks in branch protection for `main`.
- The sidecar's first publish creates a second private GHCR package, `geophone-sidecar`; make it public too if you want anonymous pulls.
- Settings > Environments > `release` (created by the first run that reaches it): add yourself as a required reviewer and limit deployment branches to `main`. Until then the publish job runs unattended. The cosign identity doesn't change: it is the workflow file and ref.
- GitHub disables scheduled workflows after 60 days without repository activity. Re-enable the workflow from the Actions tab if that happens.
- On `main`, each build pushes platform images by digest before testing them. A run that fails the smoke test or gate leaves those untagged, unsigned digests in GHCR, and nothing references them. **Don't clean up by "delete untagged versions":** the platform images behind `latest`, their signatures, SBOMs and provenance are untagged versions too, and deleting them breaks every pull and every verification. A cleanup has to keep whatever a tagged index, or a referrer of it, points to.
- Harden-Runner runs in `audit` mode. After a few runs, its insights list the endpoints the jobs reach, and you can switch to `egress-policy: block` with those as `allowed-endpoints`.

### Running the CI steps locally

```sh
docker buildx build -t geophone:local .
ci/smoke-test.sh geophone:local
ci/scan.sh geophone:local scan && ci/gate.sh scan
docker buildx build -t geophone-sidecar:local sidecar
ci/sidecar-smoke.sh geophone:local geophone-sidecar:local
ci/scan.sh geophone-sidecar:local sidecar-scan && ci/gate.sh sidecar-scan
```

The scanners run as digest-pinned containers, so local results match CI.

## Caveats

- **The egress guard is this repository's code in the TLS path.** It uses only Go's standard library (`crypto/tls`, `net/http/httputil`). Unit tests and the smoke test cover bad certificates, size limits and WebSockets, but report problems here.
- **The guard passes only WebSocket upgrades, without extensions.** Another protocol after a 101, or a WebSocket extension the server chose (ZAP offers none), gets a 502: the guard could not tell how large a message is.
- **A page can still exhaust ZAP from the browser side** by sending a huge WebSocket frame; see [Egress guard](#egress-guard). ZAP restarts and the session survives.
- **ZAP sometimes drops a WebSocket frame** sent the instant the handshake completes, with or without the guard: 19 of 30 immediate sends were echoed through the published image without the guard. The smoke test waits 0.3 s after the handshake. This is ZAP's behaviour, not the guard's.
- **The Netty replacement is a deviation from upstream.** The network add-on runs with Netty modules it wasn't released with. They are patch releases of the same 4.1 line, and the smoke test exercises HTTP, HTTPS interception and pass-through through them, but report problems here first, not to ZAP.
- **Not yet run on the Pi itself.** CI builds and smoke-tests arm64 on a native GitHub runner before anything is published, and that passed from the first run; a run on the Pi is still to come.
- **Technology Detection costs CPU and memory.** It matches thousands of fingerprints against every response. Measured on amd64 with the container held to one CPU: 600 responses took the passive scanner 19 s to clear instead of 8 s, and memory in use rose from 450 MiB to 1.1 GiB under a 2 GB limit (850 MiB under 1 GB). A Pi 5 core is slower, so expect the queue to lag behind heavy browsing and catch up between pages; `zap-launcher healthcheck` shows its length.
- **Technology Detection's fingerprints are GPL-3.0.** The add-on (Apache-2.0) ships fingerprint data from [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer), licensed GPL-3.0; the image carries it unmodified inside the add-on.
- **Remaining findings** (none fixable at HIGH or above): `commons-lang` 2.6, `commons-configuration` 1.10 and `json-lib` 2.4 in ZAP's core libraries (no fix); `commons-httpclient` 3.1 in ZAP core (fixed only in the 4.x rewrite); `ognl` 3.3.4 inside the reports add-on (medium, fixed in 3.4.13). They are reported in every scan and gated only if they become HIGH or CRITICAL with a fix.
- **The HTML report endpoints** (`/OTHER/core/other/htmlreport/` and friends) are ZAP's older built-in reports. The newer `reports` add-on writes files inside the container instead of serving them, so the old endpoints are the convenient live view.
- **`ZAP_API_ALLOW` covers IPv4 ranges only.** IPv6 clients need exact addresses or `re:` entries; Docker's default bridge is IPv4.

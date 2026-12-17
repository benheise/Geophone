#!/usr/bin/env python3
"""Field-test the sidecar's fingerprints on real hosts.

Most fingerprints in sidecar/fingerprints/technologies.json have basis "docs":
they were written from vendor documentation and have never been seen matching
a live copy of the product. This script finds hosts that search engines say
run such a product, opens each one in a browser that goes through a ZAP proxy,
runs the repository's fingerprint database over the browser's HAR, and
records whether the detection fired.

  fingerprint-field.py plan    [selection]   show the queries it would run; no API calls
  fingerprint-field.py search  [selection]   run the searches and cache the hits
  fingerprint-field.py visit   [selection]   visit cached hits only (no API calls)
  fingerprint-field.py run     [selection]   search, then visit
  fingerprint-field.py summary               rewrite field.json and report.md from the results
  fingerprint-field.py apply   [--min N]     move docs -> field where confirmed (and back)

A search engine is used when its key is in the environment:
  SHODAN_API_KEY, CENSYS_API_TOKEN and CENSYS_ORG_ID, NETLAS_API_KEY,
  URLSCAN_API_KEY, ZOOMEYE_API_KEY, FOFA_KEY

--targets FILE skips the search engines and visits hosts you list yourself
("<technology-id> <url>" per line), such as your own lab.

Results, HARs and the search cache go to fieldtest/ (git-ignored: they hold
third-party host names). Only counts reach sidecar/fingerprints/field.json.
README.md, "Field-testing fingerprints", explains the set-up and the safeguards.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
SIDECAR = ROOT / "sidecar"
DB_PATH = SIDECAR / "fingerprints" / "technologies.json"
FIELD_PATH = SIDECAR / "fingerprints" / "field.json"
QUERIES_PATH = SIDECAR / "fingerprints" / "field-queries.json"
DEFAULT_WORK = ROOT / "fieldtest"

FIELD_MIN = 2  # fieldMinConfirmed in sidecar/cmd/fpcheck/field.go
FIELD_KEYS = ("confirmed", "missed", "false_positive", "unconfirmed", "not_detected",
              "versions", "sources", "oracles", "last")  # FieldResult in field.go
SOURCES = ("censys", "shodan", "netlas", "urlscan", "zoomeye", "fofa")
USER_AGENT = "geophone-fingerprint-field/1 (+https://github.com/benheise/Geophone)"

# Oracles: how a host was identified as running the product.
#   cpe            the engine's own fingerprinting gave the product's CPE
#   engine         a curated query on the engine's product field, or the
#                  engine's labels for the host name the product
#   listed         you listed the host in --targets
#   human          you looked at the page and said it is the product
#   vendor-domain  the page loads a script or URL from the vendor's own
#                  domain (independent unless --strict)
#   self           the page contains one of our own rule's strings: says
#                  nothing about the product until someone confirms it
INDEPENDENT = {"cpe", "engine", "listed", "human"}
ORACLE_RANK = {"listed": 0, "cpe": 1, "engine": 2, "vendor-domain": 3, "self": 4}

NOT_REACHED = {"unreachable", "blocked", "skipped"}


def log(*a: Any) -> None:
    print(*a, file=sys.stderr, flush=True)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def die(msg: str) -> None:
    log("fingerprint-field:", msg)
    sys.exit(1)


# ----------------------------------------------------------------- HTTP -----

class ProviderError(Exception):
    def __init__(self, msg: str, status: int | None = None):
        super().__init__(msg)
        self.status = status


def redact(text: str, secrets: list[str]) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "***")
    return text


def http_json(method: str, url: str, headers: dict[str, str] | None = None, body: Any = None,
              secrets: list[str] | None = None, timeout: int = 60, retries: int = 2) -> Any:
    """One API call with retries on 429/5xx. Keys never appear in errors."""
    secrets = secrets or []
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    hdrs.update(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read(64 << 20)
        except urllib.error.HTTPError as e:
            text = e.read(2048).decode("utf-8", "replace")
            if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                wait = min(int(e.headers.get("Retry-After", "0") or 0) or 20 * (attempt + 1), 300)
                log(f"    HTTP {e.code}; retrying in {wait}s")
                time.sleep(wait)
                continue
            raise ProviderError(redact(f"HTTP {e.code}: {' '.join(text.split())[:300]}", secrets), e.code) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            if attempt < retries:
                time.sleep(10 * (attempt + 1))
                continue
            raise ProviderError(redact(str(e), secrets)) from None
        try:
            return json.loads(raw.decode("utf-8", "replace"))
        except json.JSONDecodeError:
            raise ProviderError("the response is not JSON") from None
    raise ProviderError("no response")


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def dq(s: str) -> str:
    """A double-quoted string with backslash escapes (CenQL, FOFA, ZoomEye, Lucene)."""
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def header_name(key: str) -> str:
    return "-".join(p[:1].upper() + p[1:] for p in key.split("-"))


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


# ----------------------------------------------------------------- hits -----

@dataclasses.dataclass
class Hit:
    """A web service a search engine returned."""
    source: str
    scheme: str
    host: str  # host name or IP address, as it will be visited
    port: int
    path: str = "/"
    ip: str = ""
    names: list[str] = dataclasses.field(default_factory=list)  # other names for exclusion checks
    org: str = ""
    title: str = ""
    server: str = ""
    labels: list[str] = dataclasses.field(default_factory=list)  # the engine's product names and CPEs
    honeypot: bool = False
    seen: str = ""

    @property
    def key(self) -> str:
        return f"{self.host.lower()}:{self.port}"

    def url(self, path: str | None = None) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        default = (self.scheme, self.port) in (("https", 443), ("http", 80))
        return f"{self.scheme}://{host}{'' if default else f':{self.port}'}{path or self.path or '/'}"


def hit_from_url(source: str, url: str, **kw: Any) -> Hit | None:
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not u.hostname:
        return None
    return Hit(source, u.scheme, u.hostname, port or (443 if u.scheme == "https" else 80),
               path=u.path or "/", **kw)


@dataclasses.dataclass
class Query:
    source: str
    q: str
    oracle: str
    why: str  # what the query is built from, for the log and the report
    needle: str = ""  # lower-case text a matching service contains (Censys: which port)
    fallback: str = ""  # simpler query if the engine rejects q


# ------------------------------------------------------------ providers -----

class Provider:
    name = ""
    env: tuple[str, ...] = ()

    def __init__(self, environ: dict[str, str] | None = None):
        environ = os.environ if environ is None else environ
        self.keys = {k: environ.get(k, "") for k in self.env}

    @property
    def enabled(self) -> bool:
        return all(self.keys.values())

    @property
    def secrets(self) -> list[str]:
        return [v for v in self.keys.values() if v]

    # Query builders return None where the engine can't express the marker.
    def q_cpe(self, cpe: str) -> tuple[str, str] | None:
        return None

    def q_title(self, text: str) -> str | None:
        return None

    def q_header(self, key: str, text: str) -> str | None:
        return None

    def q_body(self, text: str) -> str | None:
        return None

    def q_domain(self, domain: str) -> str | None:
        return self.q_body(domain)

    def search(self, query: Query, limit: int) -> list[Hit]:
        raise NotImplementedError


class Shodan(Provider):
    """api.shodan.io host search. A query with a filter costs one query credit
    per page of 100 results, so only the first page is read."""
    name = "shodan"
    env = ("SHODAN_API_KEY",)

    def q_cpe(self, cpe):
        return f'cpe:"{cpe}" -tag:honeypot', ""

    def q_title(self, text):
        return None if '"' in text else f'http.title:"{text}" -tag:honeypot'

    def q_header(self, key, text):
        if '"' in text:
            return None
        if not text:
            return f'"{header_name(key)}:" -tag:honeypot'
        return f'"{header_name(key)}" "{text}" -tag:honeypot'  # the value may sit anywhere in the header

    def q_body(self, text):
        return None if '"' in text else f'http.html:"{text}" -tag:honeypot'

    def search(self, query, limit):
        url = "https://api.shodan.io/shodan/host/search?" + urllib.parse.urlencode(
            {"key": self.keys["SHODAN_API_KEY"], "query": query.q})
        js = http_json("GET", url, secrets=self.secrets)
        if isinstance(js, dict) and js.get("error"):
            raise ProviderError(str(js["error"]))
        hits = []
        for m in js.get("matches") or []:
            http = m.get("http")
            if not isinstance(http, dict):
                continue  # not a web service
            ip = m.get("ip_str") or ""
            host = http.get("host") or ip
            if is_ip(host):
                host = ip
            labels = [m.get("product") or ""] + list(m.get("cpe23") or []) + list(m.get("cpe") or [])
            hits.append(Hit("shodan", "https" if "ssl" in m else "http", host, int(m.get("port") or 0),
                            ip=ip, names=list(m.get("hostnames") or []) + list(m.get("domains") or []),
                            org=m.get("org") or m.get("isp") or "", title=http.get("title") or "",
                            server=http.get("server") or "", labels=[x for x in labels if x],
                            honeypot="honeypot" in (m.get("tags") or []), seen=m.get("timestamp") or ""))
        return hits


class Censys(Provider):
    """Censys Platform API v3 (api.platform.censys.io) with a personal access
    token and organization ID. Hits are hosts or web properties."""
    name = "censys"
    env = ("CENSYS_API_TOKEN", "CENSYS_ORG_ID")
    URL = "https://api.platform.censys.io/v3/global/search/query"

    def q_cpe(self, cpe):
        # Applications are software; cpe:2.3:o: is an operating system and
        # cpe:2.3:h: hardware, which Censys files separately.
        part = cpe.split(":")[2] if cpe.count(":") >= 2 else "a"
        if part == "o":
            return (f'host.services: (operating_systems.cpe: {dq(cpe)} and protocol = "HTTP")',
                    f"host.operating_system.cpe: {dq(cpe)}")
        if part == "h":
            return (f'host.services: (hardware.cpe: {dq(cpe)} and protocol = "HTTP")',
                    f"host.hardware.cpe: {dq(cpe)}")
        return (f'host.services: (software.cpe: {dq(cpe)} and protocol = "HTTP") or web.software.cpe: {dq(cpe)}',
                f"host.services.software.cpe: {dq(cpe)}")

    def q_title(self, text):
        return f"host.services.endpoints.http.html_title: {dq(text)}"

    def q_header(self, key, text):
        inner = f"key: {dq(header_name(key))}" + (f" and value: {dq(text)}" if text else "")
        return f"host.services.endpoints.http.headers: ({inner})"

    def q_body(self, text):
        return f"web.endpoints.http.body: {dq(text)}"

    def search(self, query, limit):
        org = self.keys["CENSYS_ORG_ID"]
        js = http_json("POST", self.URL + "?" + urllib.parse.urlencode({"organization_id": org}),
                       headers={"Authorization": f"Bearer {self.keys['CENSYS_API_TOKEN']}",
                                "X-Organization-ID": org},
                       body={"query": query.q, "page_size": max(1, min(limit, 100))}, secrets=self.secrets)
        hits: list[Hit] = []
        for h in (js.get("result") or {}).get("hits") or []:
            if "host_v1" in h:
                hits += self._host(h["host_v1"].get("resource", h["host_v1"]), query.needle)
            elif "webproperty_v1" in h:
                hit = self._web(h["webproperty_v1"].get("resource", h["webproperty_v1"]))
                if hit:
                    hits.append(hit)
        return hits

    @staticmethod
    def _software(obj: dict) -> list[str]:
        out = []
        for s in obj.get("software") or []:
            out += [s.get("product") or "", s.get("cpe") or ""]
        return [x for x in out if x]

    def _host(self, r: dict, needle: str) -> list[Hit]:
        ip = r.get("ip") or ""
        names = list((r.get("dns") or {}).get("names") or []) + list(
            ((r.get("dns") or {}).get("reverse_dns") or {}).get("names") or [])
        org = (r.get("autonomous_system") or {}).get("name") or ""
        services = [s for s in r.get("services") or [] if str(s.get("protocol", "")).upper() in ("HTTP", "HTTPS")]
        if needle:
            services = [s for s in services if needle in json.dumps(s).lower()] or services[:1]
        hits = []
        for s in services[:2]:
            port = int(s.get("port") or 0)
            tls = bool(s.get("tls") or s.get("cert")) or port in (443, 8443, 9443)
            title = ""
            for e in s.get("endpoints") or []:
                title = title or ((e.get("http") or {}).get("html_title") or "")
            hits.append(Hit("censys", "https" if tls else "http", ip, port, ip=ip, names=names, org=org,
                            title=title, labels=self._software(s), seen=s.get("scan_time") or ""))
        return hits

    def _web(self, r: dict) -> Hit | None:
        host, port = r.get("hostname") or "", int(r.get("port") or 0)
        if not host or not port:
            return None
        tls = bool(r.get("tls") or r.get("cert")) or port in (443, 8443, 9443)
        title = ""
        for e in r.get("endpoints") or []:
            title = title or ((e.get("http") or {}).get("html_title") or "")
        return Hit("censys", "https" if tls else "http", host, port, title=title, labels=self._software(r),
                   seen=r.get("scan_time") or "")


class Netlas(Provider):
    """app.netlas.io responses search (Lucene syntax, Bearer key)."""
    name = "netlas"
    env = ("NETLAS_API_KEY",)

    def q_title(self, text):
        return f"http.title:{dq(text)}"

    def q_header(self, key, text):
        field = "http.headers." + key.lower().replace("-", "_")
        return f"{field}:{dq(text)}" if text else f"{field}:*"

    def q_body(self, text):
        return f"http.body:{dq(text)}"

    def search(self, query, limit):
        js = http_json("GET", "https://app.netlas.io/api/responses/?" + urllib.parse.urlencode(
            {"q": query.q, "start": 0}), headers={"Authorization": f"Bearer {self.keys['NETLAS_API_KEY']}"},
            secrets=self.secrets)
        hits = []
        for item in (js.get("items") or [])[:limit]:
            d = item.get("data") or item
            uri = d.get("uri") or ""
            if not uri and d.get("ip") and d.get("port"):
                uri = f"{d.get('protocol') or 'http'}://{d['ip']}:{d['port']}/"
            host = d.get("host") or ""
            hit = hit_from_url("netlas", uri, ip=d.get("ip") or "", names=[host] if host and not is_ip(host) else [],
                               title=(d.get("http") or {}).get("title") or "", seen=d.get("last_updated") or "")
            if hit:
                hits.append(hit)
        return hits


class URLScan(Provider):
    """urlscan.io search: pages someone submitted for scanning. Pages with a
    malicious verdict are left out; the page found is visited, not just /."""
    name = "urlscan"
    env = ("URLSCAN_API_KEY",)
    CLEAN = " AND NOT verdicts.malicious:true"

    def q_title(self, text):
        return f"page.title:{dq(text)}{self.CLEAN}"

    def q_header(self, key, text):
        return f"page.server:{dq(text)}{self.CLEAN}" if key == "server" and text else None

    def q_domain(self, domain):
        return f"domain:{domain} AND NOT page.domain:{domain}{self.CLEAN}"

    def search(self, query, limit):
        js = http_json("GET", "https://urlscan.io/api/v1/search/?" + urllib.parse.urlencode(
            {"q": query.q, "size": max(1, min(limit, 100))}), headers={"API-Key": self.keys["URLSCAN_API_KEY"]},
            secrets=self.secrets)
        hits = []
        for r in js.get("results") or []:
            page = r.get("page") or {}
            hit = hit_from_url("urlscan", page.get("url") or (r.get("task") or {}).get("url") or "",
                               ip=page.get("ip") or "", title=page.get("title") or "",
                               server=page.get("server") or "", seen=(r.get("task") or {}).get("time") or "")
            if hit:
                hits.append(hit)
        return hits


class ZoomEye(Provider):
    """api.zoomeye.ai v2 search (base64 query, API-KEY header)."""
    name = "zoomeye"
    env = ("ZOOMEYE_API_KEY",)
    FIELDS = "ip,port,domain,url,title,service,honeypot,update_time"

    def q_title(self, text):
        return f"title={dq(text)}"

    def q_header(self, key, text):
        return f"http.header={dq(text or header_name(key))}"

    def q_body(self, text):
        return f"http.body={dq(text)}"

    def search(self, query, limit):
        body = {"qbase64": b64(query.q), "page": 1, "pagesize": max(1, min(limit, 100)), "fields": self.FIELDS}
        hdrs = {"API-KEY": self.keys["ZOOMEYE_API_KEY"]}
        js = http_json("POST", "https://api.zoomeye.ai/v2/search", headers=hdrs, body=body, secrets=self.secrets)
        if js.get("code") != 60000 and "fields" in body:
            body.pop("fields")  # an account may not get every field: retry with the defaults
            js = http_json("POST", "https://api.zoomeye.ai/v2/search", headers=hdrs, body=body, secrets=self.secrets)
        if js.get("code") != 60000:
            raise ProviderError(str(js.get("message") or f"code {js.get('code')}"))
        hits = []
        for d in js.get("data") or []:
            title = d.get("title") or ""
            if isinstance(title, list):
                title = title[0] if title else ""
            kw = dict(ip=d.get("ip") or "", title=str(title), seen=str(d.get("update_time") or ""),
                      honeypot=str(d.get("honeypot", "")).lower() in ("1", "true"),
                      names=[x for x in [d.get("domain")] if x])
            hit = hit_from_url("zoomeye", d["url"], **kw) if d.get("url") else None
            if not hit and d.get("ip") and d.get("port"):
                service, port = str(d.get("service") or "").lower(), int(d["port"])
                if "http" not in service and "ssl" not in service and port not in (80, 443, 8080, 8443):
                    continue
                scheme = "https" if ("https" in service or "ssl" in service or port in (443, 8443)) else "http"
                hit = Hit("zoomeye", scheme, d["ip"], port, **kw)
            if hit:
                hits.append(hit)
        return hits


class Fofa(Provider):
    """fofa.info search/all (base64 query, key parameter)."""
    name = "fofa"
    env = ("FOFA_KEY",)
    FIELDS = ("host", "ip", "port", "protocol", "domain", "title", "server")

    def q_title(self, text):
        return f"title={dq(text)}"

    def q_header(self, key, text):
        return f"header={dq(text or header_name(key))}"

    def q_body(self, text):
        return f"body={dq(text)}"

    def search(self, query, limit):
        js = http_json("GET", "https://fofa.info/api/v1/search/all?" + urllib.parse.urlencode(
            {"key": self.keys["FOFA_KEY"], "qbase64": b64(query.q), "fields": ",".join(self.FIELDS),
             "size": max(1, min(limit, 100)), "page": 1}), secrets=self.secrets)
        if js.get("error"):
            raise ProviderError(str(js.get("errmsg") or "error"))
        hits = []
        for row in js.get("results") or []:
            rec = dict(zip(self.FIELDS, row))
            proto = str(rec.get("protocol") or "").lower()
            if proto not in ("http", "https"):
                continue
            host = str(rec.get("host") or "")
            hit = hit_from_url("fofa", host if "://" in host else f"{proto}://{host}", ip=rec.get("ip") or "",
                               title=rec.get("title") or "", server=rec.get("server") or "",
                               names=[x for x in [rec.get("domain")] if x])
            if hit:
                hits.append(hit)
        return hits


PROVIDERS: dict[str, type[Provider]] = {p.name: p for p in (Censys, Shodan, Netlas, URLScan, ZoomEye, Fofa)}


# ------------------------------------------------------------- planning -----

# Header names too common to mean anything without a value.
COMMON_HEADERS = {
    "server", "x-powered-by", "set-cookie", "via", "x-generator", "link", "content-security-policy",
    "x-frame-options", "x-content-type-options", "cache-control", "location", "www-authenticate",
    "x-cache", "x-served-by", "x-request-id", "strict-transport-security", "access-control-allow-origin",
    "report-to", "nel", "alt-svc", "x-xss-protection", "content-type", "vary", "etag", "expires", "pragma",
}
# Strings that would find any web page.
GENERIC = {
    "login", "log in", "sign in", "signin", "admin", "administrator", "dashboard", "index", "home", "welcome",
    "powered by", "version", "content", "generator", "static", "assets", "api", "min.js", "jquery",
    "bootstrap", "script", "javascript", "window.", "function", "http", "https", "www", "html", "head",
    "body", "title", "error", "portal", "console", "management", "web", "server", "loading", "main.js",
    "app.js", "bundle.js", "wp-content", "wp-includes", "themes", "plugins", "modules", "vendor", "cdn",
}
# Domains many unrelated sites load from: not a vendor's own domain.
SHARED_DOMAIN = re.compile(
    r"(?:^|\.)(?:cloudflare\.com|cloudfront\.net|amazonaws\.com|jsdelivr\.net|unpkg\.com|googleapis\.com|"
    r"gstatic\.com|azureedge\.net|akamaihd\.net|akamaized\.net|fastly\.net|github\.io|githubusercontent\.com|"
    r"googleusercontent\.com|herokuapp\.com|azurewebsites\.net|wp\.com|w3\.org|schema\.org|example\.com)$")
DOMAIN_IN = re.compile(r"(?:^|[^a-z0-9-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?=$|[/:?#\"'\\])",
                       re.I)
PATH_RULE = re.compile(r"^/[A-Za-z0-9._~%/-]{3,80}$")


@dataclasses.dataclass
class Marker:
    kind: str  # title, header, body, domain
    key: str  # header name for header markers
    text: str
    rule: str  # the rule type it came from
    oracle: str
    score: float

    def describe(self) -> str:
        if self.kind == "header":
            return f"header {header_name(self.key)}" + (f": {self.text}" if self.text else "")
        return f"{self.kind} {self.text!r} ({self.rule} rule)"


def domains_in(text: str) -> list[str]:
    out = []
    for m in DOMAIN_IN.finditer(text.lower()):
        d = m.group(1).strip(".")
        if d.count(".") >= 1 and not SHARED_DOMAIN.search(d) and not re.search(r"\.(?:js|css|php|html?|aspx?|json)$", d):
            out.append(d)
    return out


def generic(text: str, min_len: int) -> bool:
    t = text.strip().lower().strip("/<>=\"' .:;,-_")
    return len(t) < min_len or t in GENERIC or not re.search(r"[a-z]", t)


def piece(text: str, names: set[str], min_len: int) -> str:
    """A literal short enough to search for and free of quotes and markup.
    Any part of a string every match contains is itself in every match, so
    the part naming the product (or the longest) is kept."""
    if len(text) <= 40 and not re.search(r"[\"<>\n]", text):
        return text
    parts = [p.strip(" !-/;,") for p in re.split(r"[\"<>=\n]|\s{2,}", text)]
    parts = [p for p in parts if len(p) >= min_len and re.search(r"[A-Za-z]", p)]
    if not parts:
        return ""
    named = [p for p in parts if any(n in p.lower() for n in names)]
    best = max(named or parts, key=lambda p: ("://" not in p, len(p)))  # visible text over a URL
    if len(best) > 60:
        best = best[:60].rsplit(" ", 1)[0] if " " in best[:60] else best[:60]
    return best


def markers(tech: dict) -> list[Marker]:
    """Search markers from a technology's rules, best first."""
    names = {w for w in re.split(r"[^a-z0-9]+", tech["name"].lower()) if len(w) >= 4}
    if len(tech["id"].split("-")[0]) >= 4:
        names.add(tech["id"].split("-")[0])
    found: dict[tuple, Marker] = {}

    def add(kind: str, key: str, text: str, rule: str, oracle: str, base: float, min_len: int) -> None:
        if text:
            text = piece(text, names, min_len)
            if not text or generic(text, min_len):
                return
        score = base + min(len(text), 30) / 10
        if any(n in text.lower() or n in key for n in names):
            score += 3
        k = (kind, key, text.lower())
        if k not in found or found[k].score < score:
            found[k] = Marker(kind, key, text, rule, oracle, score)

    for r in tech.get("rules") or []:
        if r.get("version_only"):
            continue
        lits = r.get("literals") or []
        if r["in"] == "title":
            for lit in lits:
                add("title", "", lit, "title", "self", 6, 4)
        elif r["in"] == "header":
            if lits:
                for lit in lits:
                    add("header", r["key"], lit, "header", "self", 5, 3)
            elif r["key"] not in COMMON_HEADERS:
                add("header", r["key"], "", "header", "self", 4.5, 0)
        elif r["in"] == "cookie":
            for lit in r.get("key_literals") or []:
                add("header", "set-cookie", lit, "cookie", "self", 4, 4)
        elif r["in"] == "meta":
            for lit in lits:
                add("body", "", lit, "meta", "self", 3, 4)
        elif r["in"] in ("html", "script", "url"):
            for lit in lits:
                if r["in"] == "html" and lit.lower().startswith("<title>"):
                    add("title", "", lit[7:], "html", "self", 6, 4)
                    continue
                # A script or URL from the vendor's domain is something the
                # page loads; a domain in HTML may only be a link.
                doms = domains_in(lit) if r["in"] in ("script", "url") else []
                for d in doms:
                    add("domain", "", d, r["in"], "vendor-domain", 6, 5)
                if not doms:  # the domain marker covers the rest
                    add("body", "", lit, r["in"], "self", 3, 5)
    return sorted(found.values(), key=lambda m: -m.score)


def rule_paths(tech: dict, curated: dict) -> list[str]:
    """Extra paths to open: curated ones, then plain paths from url rules."""
    paths = list(curated.get("paths") or [])
    for r in tech.get("rules") or []:
        if r["in"] == "url":
            paths += [lit for lit in r.get("literals") or [] if PATH_RULE.match(lit)]
    out: list[str] = []
    for p in paths:
        if p not in out:
            out.append(p)
    return out[:2]


def plan_queries(tech: dict, providers: list[Provider], curated: dict, max_markers: int = 2) -> list[Query]:
    """Queries for one technology, strongest identification first."""
    qs: list[Query] = []
    by_name = {p.name: p for p in providers}
    for item in curated.get("queries") or []:
        if item.get("source") in by_name and item.get("q"):
            qs.append(Query(item["source"], item["q"], item.get("oracle") or "engine", "curated query",
                            needle=str(item.get("needle") or "").lower()))
    for cpe in (tech.get("cpe") or [])[:2]:
        vendor_product = ":".join(cpe.split(":")[3:5]).lower()
        for p in providers:
            built = p.q_cpe(cpe)
            if built:
                qs.append(Query(p.name, built[0], "cpe", f"CPE {cpe}", needle=vendor_product, fallback=built[1]))
    for m in markers(tech)[:max_markers]:
        for p in providers:
            if m.kind == "title":
                q = p.q_title(m.text)
            elif m.kind == "header":
                q = p.q_header(m.key, m.text)
            elif m.kind == "domain":
                q = p.q_domain(m.text)
            else:
                q = p.q_body(m.text)
            if q:
                qs.append(Query(p.name, q, m.oracle, m.describe(), needle=(m.text or m.key).lower()))
    return qs


def norm(s: str) -> str:
    return " ".join(re.split(r"[^a-z0-9]+", s.lower())).strip()


def labels_name(tech: dict, hit: Hit) -> bool:
    """Whether the engine's own labels for the host name the product."""
    want = {":".join(c.split(":")[3:5]).lower() for c in tech.get("cpe") or []}
    name = norm(tech["name"])
    for label in hit.labels:
        low = label.lower()
        if low.startswith("cpe:"):
            parts = [p for p in re.split(r"[:/]", low) if p]
            vp = ":".join(parts[3:5]) if len(parts) > 1 and parts[1] == "2.3" else ":".join(parts[2:4])
            if vp in want:
                return True
        elif norm(label) == name or (len(name) >= 5 and re.search(rf"\b{re.escape(name)}\b", norm(label))):
            return True
    return False


# ----------------------------------------------------------- exclusions -----

GOV = re.compile(r"(?:^|\.)(?:gov|mil)(?:\.[a-z]{2})?$|\.(?:gouv|gob|govt|gc|go)\.[a-z]{2}$|\.gc\.ca$", re.I)
# US Department of Defense /8 allocations. Left out unless --include-gov.
DOD_NETS = [ipaddress.ip_network(f"{n}.0.0.0/8") for n in (6, 7, 11, 21, 22, 26, 28, 29, 30, 33, 55, 214, 215)]
ORG_DEFAULT = r"(?i)\b(?:government|ministry|ministerio|defen[cs]e|military|armed forces|DoD Network)\b"


class Exclusions:
    """Hosts never visited: government and military names and networks
    (unless --include-gov), addresses that aren't public, honeypots, and
    the domains, addresses and networks in the exclude file."""

    def __init__(self, path: Path | None = None, include_gov: bool = False, org: str = ORG_DEFAULT):
        self.include_gov = include_gov
        self.org = re.compile(org) if org else None
        self.domains: list[str] = []
        self.nets = [] if include_gov else list(DOD_NETS)
        if path and path.exists():
            for line in path.read_text().splitlines():
                item = line.split("#", 1)[0].strip().lower()
                if not item:
                    continue
                try:
                    self.nets.append(ipaddress.ip_network(item, strict=False))
                except ValueError:
                    self.domains.append(item.lstrip("*."))

    def why(self, hit: Hit, listed: bool = False) -> str | None:
        for n in [hit.host] + hit.names:
            n = n.lower().rstrip(".")
            if not n or is_ip(n):
                continue
            if not self.include_gov and GOV.search(n):
                return f"government or military name {n}"
            for d in self.domains:
                if n == d or n.endswith("." + d):
                    return f"excluded domain {d}"
        for a in {hit.ip, hit.host if is_ip(hit.host) else ""} - {""}:
            ip = ipaddress.ip_address(a.strip("[]"))
            if not ip.is_global and not listed:
                return f"{a} is not a public address"
            for net in self.nets:
                if ip.version == net.version and ip in net:
                    return f"{a} is in excluded network {net}"
        if hit.honeypot:
            return "tagged as a honeypot"
        if self.org and hit.org and self.org.search(hit.org) and not self.include_gov:
            return f"organization {hit.org!r}"
        return None


_resolved: dict[str, bool] = {}


def public_host(host: str) -> bool:
    """True when every address the name resolves to is public. Run before a
    visit and on every request the page makes, so a public name pointing at
    your LAN (or a redirect to 192.168.x.x) is not fetched. The answer is
    this machine's resolver's, at this moment: ZAP resolves the name again
    when it connects, and a hostile name can answer differently then. Run
    the field-test ZAP with ZAP_EGRESS_PUBLIC_ONLY=true (README), whose guard
    checks the address it actually connects to."""
    host = host.strip("[]").lower()
    if host in _resolved:
        return _resolved[host]
    ok = False
    if host and host != "localhost" and not host.endswith((".local", ".internal", ".lan", ".home.arpa")):
        try:
            if is_ip(host):
                ok = ipaddress.ip_address(host).is_global
            else:
                addrs = {ai[4][0] for ai in socket.getaddrinfo(host, None)}
                ok = bool(addrs) and all(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs)
        except (OSError, ValueError, UnicodeError):
            ok = False
    _resolved[host] = ok
    return ok


# ------------------------------------------------------------- searching -----

class Searcher:
    """Runs queries with a cache and a per-engine budget of uncached queries."""

    def __init__(self, providers: dict[str, Provider], cache: Path, days: float, budget: int,
                 offline: bool, per_query: int):
        self.providers, self.cache, self.days = providers, cache, days
        self.budget, self.offline, self.per_query = budget, offline, per_query
        self.spent = {n: 0 for n in providers}
        self.disabled: dict[str, str] = {}

    def _path(self, q: Query) -> Path:
        return self.cache / q.source / (hashlib.sha256(q.q.encode()).hexdigest()[:24] + ".json")

    def cached(self, q: Query) -> list[Hit] | None:
        p = self._path(q)
        if not p.exists() or (self.days >= 0 and time.time() - p.stat().st_mtime > self.days * 86400):
            return None
        try:
            return [Hit(**h) for h in json.loads(p.read_text())["hits"]]
        except (ValueError, KeyError, TypeError):
            return None

    def search(self, q: Query) -> list[Hit] | None:
        hits = self.cached(q)
        if hits is not None or self.offline:
            return hits
        if q.source in self.disabled:
            return None
        if self.spent[q.source] >= self.budget:
            self.disabled[q.source] = f"budget of {self.budget} queries used"
            log(f"    {q.source}: {self.disabled[q.source]} for this run (--budget)")
            return None
        provider = self.providers[q.source]
        self.spent[q.source] += 1
        try:
            hits = provider.search(q, self.per_query)
        except ProviderError as e:
            if q.fallback and e.status in (400, 422) and self.spent[q.source] < self.budget:
                self.spent[q.source] += 1
                try:
                    hits = provider.search(dataclasses.replace(q, q=q.fallback), self.per_query)
                except ProviderError as e2:
                    e = e2
                    hits = None
            else:
                hits = None
            if hits is None:
                log(f"    {q.source}: {e}")
                if e.status in (401, 402, 403):
                    self.disabled[q.source] = str(e)
                    log(f"    {q.source}: switched off for this run (check the key and the plan)")
                return None
        p = self._path(q)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"source": q.source, "q": q.q, "time": now(),
                                 "hits": [dataclasses.asdict(h) for h in hits]}, indent=1))
        return hits


@dataclasses.dataclass
class Candidate:
    hit: Hit
    query: Query
    oracle: str


def gather(tech: dict, queries: list[Query], searcher: Searcher, excl: Exclusions, done: set[str],
           need: int, stats: dict[str, int]) -> list[Candidate]:
    """Hosts for one technology, from the strongest queries first, until
    there are enough. Hosts already visited for it are left out."""
    seen: dict[str, Candidate] = {}
    for q in queries:
        if len(seen) >= need:
            break
        hits = searcher.search(q)
        for h in hits or []:
            if not h.host or not h.port or h.key in done or h.key in seen:
                continue
            reason = excl.why(h)
            if reason:
                stats["excluded"] = stats.get("excluded", 0) + 1
                continue
            oracle = q.oracle
            if oracle in ("self", "vendor-domain") and labels_name(tech, h):
                oracle = "engine"
            seen[h.key] = Candidate(h, q, oracle)
    # Strongest identification first; then spread over networks; then the
    # most recently seen.
    def net(c: Candidate) -> str:
        a = c.hit.ip or (c.hit.host if is_ip(c.hit.host) else "")
        if a and ":" not in a:
            return ".".join(a.split(".")[:3])
        return ".".join(c.hit.host.lower().split(".")[-2:])

    ranked = sorted(seen.values(), key=lambda c: c.hit.seen, reverse=True)
    ranked.sort(key=lambda c: ORACLE_RANK.get(c.oracle, 9))  # stable: recency kept within a rank
    out, nets = [], set()
    for c in ranked:  # first pass: one per network
        if net(c) not in nets:
            nets.add(net(c))
            out.append(c)
    out += [c for c in ranked if c not in out]
    return out


# ------------------------------------------------------------- visiting -----

class Browser:
    """A Playwright browser whose traffic goes through ZAP. Each host gets a
    fresh context (no cookies carried over) that records a HAR. Requests to
    names that don't resolve to public addresses are blocked, and so are
    methods other than GET and HEAD unless allow_posts."""

    warned_ws = False

    def __init__(self, proxy: str, kind: str, headless: bool, timeout: int, settle: float,
                 allow_posts: bool, executable: str | None):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            die("visiting needs Playwright: pip install playwright && python -m playwright install chromium")
        self.timeout, self.settle, self.allow_posts = timeout, settle, allow_posts
        self.pw = sync_playwright().start()
        opts: dict[str, Any] = {"headless": headless, "proxy": {"server": proxy}}
        if executable:
            opts["executable_path"] = executable
        self.browser = getattr(self.pw, kind).launch(**opts)

    def close(self) -> None:
        try:
            self.browser.close()
        finally:
            self.pw.stop()

    def visit(self, urls: list[str], har: Path, allow_private: set[str],
              while_open: Callable[[Any], str | None] | None = None) -> dict:
        har.parent.mkdir(parents=True, exist_ok=True)
        ctx = self.browser.new_context(ignore_https_errors=True, record_har_path=str(har),
                                       record_har_content="embed", service_workers="block",
                                       accept_downloads=False, viewport={"width": 1280, "height": 900},
                                       locale="en-US")
        ctx.set_default_navigation_timeout(self.timeout * 1000)
        blocked: list[str] = []

        def guard(route: Any, request: Any) -> None:
            url = request.url
            host = urllib.parse.urlsplit(url).hostname or ""
            if url.startswith(("data:", "blob:")):
                route.continue_()
            elif host.lower() not in allow_private and not public_host(host):
                blocked.append(f"non-public {host}")
                route.abort("blockedbyclient")
            elif request.method not in ("GET", "HEAD") and not self.allow_posts:
                blocked.append(f"{request.method} {url[:120]}")
                route.abort("blockedbyclient")
            else:
                route.continue_()

        # WebSockets do not pass through route(): without this a page could
        # open ws://192.168.1.1/ through ZAP whatever guard() says.
        def ws_guard(ws: Any) -> None:
            host = urllib.parse.urlsplit(ws.url).hostname or ""
            if host.lower() not in allow_private and not public_host(host):
                blocked.append(f"non-public {host} (websocket)")
                ws.close()
            else:
                ws.connect_to_server()

        ctx.route("**/*", guard)
        if hasattr(ctx, "route_web_socket"):
            ctx.route_web_socket("**/*", ws_guard)
        elif not Browser.warned_ws:
            Browser.warned_ws = True
            log("warning: this Playwright cannot filter WebSockets (needs 1.48 or newer); "
                "run ZAP with ZAP_EGRESS_PUBLIC_ONLY=true so it refuses private addresses itself")
        page = ctx.new_page()
        ctx.on("page", lambda p: p.close() if p != page else None)  # no pop-ups
        result: dict[str, Any] = {"error": None, "blocked": blocked, "answer": None, "title": ""}
        try:
            for i, url in enumerate(urls):
                try:
                    page.goto(url, wait_until="load")
                except Exception as e:  # timeouts, DNS, refused: the HAR still has what loaded
                    if i == 0:
                        result["error"] = str(e).splitlines()[0][:200]
                page.wait_for_timeout(int(self.settle * 1000))
            try:
                result["title"] = page.title()[:200]
            except Exception:
                pass
            if while_open:
                result["answer"] = while_open(page)
        finally:
            ctx.close()  # writes the HAR
        return result


def har_evidence(har: Path) -> dict:
    """What the main document showed, for the report (local only)."""
    try:
        entries = json.loads(har.read_text(encoding="utf-8"))["log"]["entries"]
    except (OSError, ValueError, KeyError):
        return {}
    doc = None
    for e in entries:
        mime = (e.get("response", {}).get("content", {}).get("mimeType") or "").lower()
        if e.get("_resourceType") == "document" or (e.get("_resourceType") is None and "html" in mime):
            status = e.get("response", {}).get("status", 0)
            if doc is None or 300 <= doc["response"].get("status", 0) < 400:
                doc = e
            if status and not 300 <= status < 400:
                break
    if not doc:
        return {"entries": len(entries)}
    resp = doc["response"]
    hdrs: dict[str, str] = {}
    for h in resp.get("headers") or []:
        hdrs.setdefault(h["name"].lower(), h["value"])
    content = resp.get("content") or {}
    body = content.get("text") or ""
    if content.get("encoding") == "base64":
        try:
            body = base64.b64decode(body[:200000]).decode("utf-8", "replace")
        except ValueError:
            body = ""
    body = body[:200000]
    host = urllib.parse.urlsplit(doc["request"]["url"]).hostname
    cookies = set()
    for e in entries:
        if urllib.parse.urlsplit(e.get("request", {}).get("url", "")).hostname != host:
            continue
        for h in e.get("response", {}).get("headers") or []:
            if h["name"].lower() == "set-cookie":
                cookies.add(h["value"].split("=", 1)[0].strip())
    title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    gen = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]*content=[\"']([^\"']+)", body, re.I) or re.search(
        r"<meta[^>]+content=[\"']([^\"']+)[\"'][^>]*name=[\"']generator[\"']", body, re.I)
    scripts = re.findall(r"<script[^>]+src=[\"']([^\"']+)", body, re.I)[:8]
    ev = {"status": resp.get("status"), "url": doc["request"]["url"], "entries": len(entries),
          "title": " ".join(title.group(1).split())[:200] if title else "",
          "server": hdrs.get("server", "")[:120], "powered_by": hdrs.get("x-powered-by", "")[:120],
          "generator": gen.group(1)[:120] if gen else "", "cookies": sorted(cookies)[:12],
          "scripts": [s[:160] for s in scripts]}
    if resp.get("status") == 502 and "egress" in body.lower():
        ev["guard"] = " ".join(re.sub(r"<[^>]+>", " ", body).split())[:300]
    return ev


def classify(row: dict, strict: bool = False) -> str:
    """The outcome of one visit, from the facts recorded for it."""
    if row.get("skipped"):
        return "skipped"
    oracle, human, detected = row.get("oracle"), row.get("human"), row.get("detected")
    independent = oracle in INDEPENDENT or (oracle == "vendor-domain" and not strict)
    if human == "yes":
        independent = True
    ev = row.get("evidence") or {}
    status = ev.get("status")
    reached = isinstance(status, int) and status > 0 and not ev.get("guard")
    if not detected and not reached:
        return "unreachable"
    if human == "no":
        return "false_positive" if detected else "not_product"
    if detected:
        return "confirmed" if independent else "unconfirmed"
    if ev.get("status") in (401, 403, 406, 429, 503):
        return "blocked"
    return "missed" if independent else "not_detected"


class FPCheck:
    """sidecar/cmd/fpcheck, built from this checkout, so the field test runs
    the database and matcher of the branch you're on."""

    def __init__(self, path: str | None, work: Path):
        if path:
            self.cmd = [path]
            return
        go = shutil.which("go")
        if not go:
            die("building fpcheck needs Go (1.21 or later fetches the toolchain go.mod asks for); "
                "or pass --fpcheck PATH")
        out = work / "bin" / ("fpcheck.exe" if os.name == "nt" else "fpcheck")
        out.parent.mkdir(parents=True, exist_ok=True)
        p = subprocess.run([go, "build", "-o", str(out), "./cmd/fpcheck"], cwd=SIDECAR,
                           capture_output=True, text=True)
        if p.returncode:
            die("go build ./cmd/fpcheck failed:\n" + p.stderr)
        self.cmd = [str(out)]

    def _run(self, *args: str) -> Any:
        p = subprocess.run(self.cmd + list(args), cwd=SIDECAR, capture_output=True, text=True)
        if p.returncode:
            raise RuntimeError(f"fpcheck {args[0]}: {p.stderr.strip()}")
        return json.loads(p.stdout)

    def plan(self, basis: str) -> list[dict]:
        return self._run("field-plan", "-basis", basis)["techs"]

    def har(self, path: Path) -> dict:
        return self._run("har", str(path.resolve()))[0]


# --------------------------------------------------------------- results -----

class Results:
    """fieldtest/results.jsonl: one line per visit, with the host (local only)."""

    def __init__(self, work: Path):
        self.path = work / "results.jsonl"
        self.rows: list[dict] = []
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    try:
                        self.rows.append(json.loads(line))
                    except ValueError:
                        pass

    def add(self, row: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, sort_keys=True) + "\n")
        self.rows.append(row)

    def latest(self, strict: bool = False) -> dict[str, dict[str, dict]]:
        """tech -> host -> the latest visit that reached the host (or the
        latest visit, when none did)."""
        out: dict[str, dict[str, dict]] = {}
        for r in sorted(self.rows, key=lambda r: r.get("time", "")):
            r = dict(r, outcome=classify(r, strict))
            hosts = out.setdefault(r["tech"], {})
            prev = hosts.get(r["host"])
            if prev is None or r["outcome"] not in NOT_REACHED or prev["outcome"] in NOT_REACHED:
                hosts[r["host"]] = r
        return out

    def visited(self, tech: str) -> set[str]:
        return {r["host"] for r in self.rows if r.get("tech") == tech}

    def confirmed(self, tech: str) -> int:
        return sum(1 for r in self.latest().get(tech, {}).values() if r["outcome"] == "confirmed")


def summarize(results: Results, field_path: Path, report_path: Path, db: dict, strict: bool) -> dict:
    """Recompute field.json for the technologies with results (others are
    kept) and write the local report."""
    names = {t["id"]: t for t in db["technologies"]}
    field = {"techs": {}}
    if field_path.exists():
        field = json.loads(field_path.read_text())
    techs: dict[str, dict] = dict(field.get("techs") or {})
    latest = results.latest(strict)
    count_as = {"confirmed": "confirmed", "missed": "missed", "false_positive": "false_positive",
                "unconfirmed": "unconfirmed", "not_detected": "not_detected"}
    for tech, hosts in latest.items():
        if tech not in names:
            continue
        rec: dict[str, Any] = {k: 0 for k in FIELD_KEYS[:5]}
        versions, sources, oracles, last = set(), set(), set(), ""
        for r in hosts.values():
            key = count_as.get(r["outcome"])
            if not key:
                continue
            rec[key] += 1
            last = max(last, r.get("time", "")[:10])
            if r["outcome"] in ("confirmed", "unconfirmed") and r.get("version"):
                versions.add(r["version"])
            if r["outcome"] == "confirmed":
                sources.add(r.get("source") or "")
                oracles.add("human" if r.get("human") == "yes" else r.get("oracle") or "")
        if not any(rec.values()):
            continue
        rec.update(versions=sorted(versions)[:12], sources=sorted(sources - {""}),
                   oracles=sorted(oracles - {""}), last=last)
        techs[tech] = {k: rec[k] for k in FIELD_KEYS if rec.get(k) not in (None, [], "")}
        for k in FIELD_KEYS[:5]:
            techs[tech].setdefault(k, 0)
    out = {"_note": "Written by scripts/fingerprint-field.py summary: for each technology, how many distinct "
                    "hosts its fingerprint was tested on and with what result (confirmed: detected on a host "
                    "identified as the product independently; missed: such a host, not detected; "
                    "false_positive: detected, but a person said it is not the product; unconfirmed and "
                    "not_detected: hosts found through our own rule strings only). No host names or "
                    "addresses are stored. fpcheck lint requires basis field to have at least "
                    f"{FIELD_MIN} confirmed hosts and no false positives.",
           "techs": dict(sorted(techs.items()))}
    field_path.write_text(json.dumps(out, indent=1, sort_keys=False) + "\n")
    write_report(latest, names, report_path)
    return out


def write_report(latest: dict, names: dict, path: Path) -> None:
    lines = [f"# Fingerprint field test ({now()[:10]})", "",
             "Local report: it names third-party hosts. Don't commit or share it.", ""]
    order = ["confirmed", "missed", "false_positive", "unconfirmed", "not_detected", "not_product",
             "blocked", "unreachable", "skipped"]
    totals: dict[str, int] = {}
    for hosts in latest.values():
        for r in hosts.values():
            totals[r["outcome"]] = totals.get(r["outcome"], 0) + 1
    lines.append("| " + " | ".join(order) + " |")
    lines.append("|" + "---|" * len(order))
    lines.append("| " + " | ".join(str(totals.get(o, 0)) for o in order) + " |")
    misses = [(t, r) for t, hosts in latest.items() for r in hosts.values() if r["outcome"] in ("missed", "false_positive")]
    if misses:
        lines += ["", "## To fix", ""]
        for t, r in sorted(misses, key=lambda x: x[0]):
            ev = r.get("evidence") or {}
            lines.append(f"- **{t}** {r['outcome']} at `{r.get('url')}` ({r.get('source')}/{r.get('oracle')}): "
                         f"status {ev.get('status')}, title {ev.get('title')!r}, server {ev.get('server')!r}, "
                         f"powered-by {ev.get('powered_by')!r}, generator {ev.get('generator')!r}, "
                         f"cookies {', '.join(ev.get('cookies') or []) or '-'}")
    for t in sorted(latest):
        tech = names.get(t, {"name": t})
        lines += ["", f"## {tech['name']} (`{t}`)", "", "| outcome | host | source | oracle | version | status | title | server |",
                  "|---|---|---|---|---|---|---|---|"]
        for r in sorted(latest[t].values(), key=lambda r: order.index(r["outcome"]) if r["outcome"] in order else 99):
            ev = r.get("evidence") or {}
            cell = lambda s: str(s or "").replace("|", "\\|")[:80]
            lines.append(f"| {r['outcome']} | `{r.get('url')}` | {r.get('source')} | {r.get('oracle')} | "
                         f"{cell(r.get('version'))} | {cell(ev.get('status') or r.get('error'))} | "
                         f"{cell(ev.get('title'))} | {cell(ev.get('server'))} |")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def apply_field(db_path: Path, field_path: Path, min_confirmed: int) -> list[str]:
    """Set basis field where field.json shows enough confirmed hosts and no
    false positives, and back to docs where it no longer does."""
    if min_confirmed < FIELD_MIN:
        die(f"--min must be at least {FIELD_MIN} (fpcheck lint requires it)")
    raw = db_path.read_text(encoding="utf-8")
    db = json.loads(raw)
    if dump_db(db) != raw:
        die(f"{db_path} isn't in the layout this script writes (json indent 1); not touching it")
    techs = json.loads(field_path.read_text()).get("techs", {}) if field_path.exists() else {}
    changes = []
    for t in db["technologies"]:
        r = techs.get(t["id"])
        ok = bool(r) and r.get("confirmed", 0) >= min_confirmed and r.get("false_positive", 0) == 0
        if t.get("basis") == "docs" and ok:
            t["basis"] = "field"
            changes.append(f"{t['id']}: docs -> field ({r['confirmed']} confirmed)")
        elif t.get("basis") == "field" and not ok:
            t["basis"] = "docs"
            changes.append(f"{t['id']}: field -> docs ({r or 'no record'})")
    if changes:
        db_path.write_text(dump_db(db), encoding="utf-8")
    return changes


def dump_db(db: dict) -> str:
    return json.dumps(db, indent=1, ensure_ascii=False) + "\n"


# ------------------------------------------------------------------- CLI -----

def load_curated(path: Path) -> dict:
    if not path.exists():
        return {}
    return json.loads(path.read_text()).get("techs") or {}


def read_targets(path: Path) -> list[tuple[str, str]]:
    out = []
    for n, line in enumerate(path.read_text().splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or not parts[1].startswith(("http://", "https://")):
            die(f"{path}:{n}: expected '<technology-id> <http(s) URL>'")
        out.append((parts[0], parts[1]))
    return out


def select(techs: list[dict], args: argparse.Namespace, results: Results) -> list[dict]:
    ids = {x.strip() for x in (args.tech or "").split(",") if x.strip()}
    cats = {x.strip().lower() for x in (args.category or "").split(",") if x.strip()}
    known = {t["id"] for t in techs}
    for i in sorted(ids - known):
        log(f"warning: {i} isn't among the technologies with basis {args.basis} (try --basis all)")
    out = [t for t in techs if (not ids or t["id"] in ids) and (not cats or t["category"].lower() in cats)
           and any(not r.get("version_only") for r in t["rules"])]
    if not args.redo:
        out = [t for t in out if results.confirmed(t["id"]) < args.want]
    out.sort(key=lambda t: (not t.get("cpe"), t["id"]))
    return out[: args.limit] if args.limit else out


def cmd_plan(args, techs, providers, curated) -> None:
    shown = providers or [cls({k: "x" for k in cls.env}) for cls in PROVIDERS.values()]
    if not providers:
        log("No search engine keys set: showing every engine's queries.")
    counts: dict[str, int] = {}
    for t in techs:
        qs = plan_queries(t, shown, curated.get(t["id"], {}))
        print(f"{t['id']}  {t['name']}  [{t['category']}]" + (f"  {' '.join(t['cpe'])}" if t.get("cpe") else ""))
        if not qs:
            print("    (no usable query: add one to fingerprints/field-queries.json, or list hosts in --targets)")
        for q in qs:
            counts[q.source] = counts.get(q.source, 0) + 1
            print(f"    {q.source:8} {q.oracle:13} {q.q}")
        paths = rule_paths(t, curated.get(t["id"], {}))
        if paths:
            print(f"    paths: {' '.join(paths)}")
    print(f"\n{len(techs)} technologies; queries per engine (the most a run spends, before the cache and "
          f"--budget): {', '.join(f'{k} {v}' for k, v in counts.items()) or 'none'}")


def run_field(args, techs, providers, curated, fp: FPCheck, mode: str) -> None:
    work = Path(args.work)
    results = Results(work)
    excl = Exclusions(Path(args.exclude) if args.exclude else work / "exclude.txt", args.include_gov,
                      "" if args.include_gov else args.exclude_org)
    searcher = Searcher({p.name: p for p in providers}, work / "cache", args.cache_days, args.budget,
                        offline=(mode == "visit"), per_query=args.per_query)
    browser = None
    if mode != "search":
        check_proxy(args.proxy)
        browser = Browser(args.proxy, args.browser, args.headless, args.timeout, args.settle,
                          args.allow_posts, args.browser_path)
    visits, stats, stop = 0, {}, False
    targets = read_targets(Path(args.targets)) if getattr(args, "targets", None) else None
    try:
        for i, tech in enumerate(techs, 1):
            if stop:
                break
            if browser and visits >= args.max_hosts:
                log(f"Stopping: --max-hosts {args.max_hosts} visits made.")
                break
            done = results.visited(tech["id"]) if not args.revisit else set()
            cur = curated.get(tech["id"], {})
            if targets is not None:
                cands = []
                for tid, url in targets:
                    hit = hit_from_url("listed", url)
                    if tid == tech["id"] and hit and hit.key not in done:
                        cands.append(Candidate(hit, Query("listed", url, "listed", "listed in --targets"), "listed"))
            else:
                cands = gather(tech, plan_queries(tech, providers, cur), searcher, excl, done,
                               args.per_tech * 3, stats)
            have = results.confirmed(tech["id"])
            by_src = {}
            for c in cands:
                by_src[c.hit.source] = by_src.get(c.hit.source, 0) + 1
            log(f"[{i}/{len(techs)}] {tech['id']} ({tech['name']}): {len(cands)} candidate host(s)"
                + (f" ({', '.join(f'{k} {v}' for k, v in by_src.items())})" if by_src else "")
                + (f"; {have} confirmed before" if have else ""))
            if not browser:
                continue
            made = 0
            for c in cands:
                if made >= args.per_tech or have >= args.want or visits >= args.max_hosts:
                    break
                row = visit_one(tech, c, cur, browser, fp, work, args)
                quit_now = row.pop("quit", False)
                results.add(row)
                made += 1
                visits += 1
                if row["outcome"] == "confirmed":
                    have += 1
                if quit_now:
                    log("Quitting at your request.")
                    stop = True
                    break
                time.sleep(args.delay)
    except KeyboardInterrupt:
        log("\nInterrupted; results so far are saved.")
    finally:
        if browser:
            browser.close()
        if stats.get("excluded"):
            log(f"{stats['excluded']} host(s) left out by the exclusions.")
        spent = {k: v for k, v in searcher.spent.items() if v}
        if spent:
            log("Uncached queries this run: " + ", ".join(f"{k} {v}" for k, v in spent.items()))
    if mode != "search":
        db = json.loads(DB_PATH.read_text(encoding="utf-8"))
        summarize(results, Path(args.field), work / "report.md", db, args.strict)
        log(f"Wrote {args.field} and {work / 'report.md'}.")


def visit_one(tech: dict, c: Candidate, cur: dict, browser: Browser, fp: FPCheck, work: Path,
              args: argparse.Namespace) -> dict:
    hit = c.hit
    row: dict[str, Any] = {"time": now(), "tech": tech["id"], "host": hit.key, "url": hit.url(),
                           "source": hit.source, "oracle": c.oracle, "query": c.query.q, "why": c.query.why}
    listed = c.oracle == "listed"
    if not listed and not public_host(hit.host):
        row.update(skipped=True, error="resolves to an address that isn't public")
        row["outcome"] = classify(row)
        log(f"    skipped     {hit.url()}  ({row['error']})")
        return row
    paths = [hit.path or "/"] + [p for p in rule_paths(tech, cur) if p != (hit.path or "/")]
    urls = [hit.url(p) for p in paths[:3]]
    stamp = now()[:10]
    har = work / "hars" / stamp / tech["id"] / (re.sub(r"[^A-Za-z0-9._-]", "_", hit.key) + f"-{int(time.time())}.har")

    def ask(page: Any) -> str | None:
        if args.confirm == "off" or (args.confirm == "self" and c.oracle in INDEPENDENT):
            return None
        site = f" ({tech['website']})" if tech.get("website") else ""
        while True:
            a = input(f"    Is this {tech['name']}{site}? [y]es / [n]o / [s]kip / [q]uit: ").strip().lower()
            if a in ("y", "yes"):
                return "yes"
            if a in ("n", "no"):
                return "no"
            if a in ("s", "skip", ""):
                return None
            if a in ("q", "quit"):
                return "quit"

    nav = browser.visit(urls, har, {hit.host.lower()} if listed else set(), ask)
    answer = nav.get("answer")
    if answer == "quit":
        row["quit"] = True
        answer = None
    try:
        rep = fp.har(har)
    except (RuntimeError, ValueError) as e:
        rep = {"detections": [], "error": str(e)}
    found = {d["id"]: d for d in rep.get("detections") or []}
    d = found.get(tech["id"])
    row.update(paths=paths[:3], human=answer, error=nav.get("error") or rep.get("error"),
               detected=bool(d) and not d.get("implied"), implied=bool(d) and bool(d.get("implied")),
               version=(d or {}).get("version") or "", via=(d or {}).get("via") or "",
               also=sorted(f"{x['id']} {x.get('version') or ''}".strip() for x in found.values() if x["id"] != tech["id"])[:20],
               blocked=nav.get("blocked")[:20], evidence=har_evidence(har),
               har=str(har.relative_to(work)) if har.exists() else "")
    row["outcome"] = classify(row)
    ev = row["evidence"]
    detail = (f"{tech['id']} {row['version']} via {row['via']}".strip() if row["detected"]
              else f"status {ev.get('status')} title {ev.get('title')!r} server {ev.get('server')!r}"
              + (" (implied only)" if row["implied"] else "") + (f" [{row['error']}]" if row.get("error") else "")
              + (f" [{ev['guard']}]" if ev.get("guard") else ""))
    log(f"    {row['outcome']:12} {hit.url()}  {hit.source}/{c.oracle}  {detail}")
    return row


def check_proxy(proxy: str) -> None:
    u = urllib.parse.urlsplit(proxy)
    try:
        socket.create_connection((u.hostname or "127.0.0.1", u.port or 8090), timeout=5).close()
    except OSError as e:
        die(f"nothing is listening on the proxy {proxy} ({e}). Start the field-test ZAP first (README.md, "
            f"\"Field-testing fingerprints\").")


def main(argv: list[str] | None = None) -> None:
    sel = argparse.ArgumentParser(add_help=False)
    sel.add_argument("--tech", help="comma-separated technology IDs")
    sel.add_argument("--category", help="comma-separated categories")
    sel.add_argument("--basis", default="docs", help="bases to test (comma-separated, or all; default docs)")
    sel.add_argument("--limit", type=int, default=0, help="test at most this many technologies")
    sel.add_argument("--sources", default=",".join(SOURCES), help="search engines, in the order to use them")
    sel.add_argument("--want", type=int, default=FIELD_MIN, help="confirmed hosts per technology before it's "
                     "left alone (default %(default)s)")
    sel.add_argument("--redo", action="store_true", help="test technologies that already have --want confirmed hosts")
    sel.add_argument("--work", default=str(DEFAULT_WORK), help="local output directory (default fieldtest/)")
    sel.add_argument("--fpcheck", help="a built fpcheck binary (default: go build it from this checkout)")

    srch = argparse.ArgumentParser(add_help=False)
    srch.add_argument("--budget", type=int, default=20, help="uncached queries per engine per run (default 20)")
    srch.add_argument("--per-query", type=int, default=20, help="results to ask each engine for (default 20)")
    srch.add_argument("--cache-days", type=float, default=30, help="reuse cached results this long (default 30)")
    srch.add_argument("--exclude", help="file of domains, addresses and CIDRs never to visit "
                      "(default fieldtest/exclude.txt)")
    srch.add_argument("--include-gov", action="store_true", help="don't leave out government and military "
                      "names, organizations and DoD networks")
    srch.add_argument("--exclude-org", default=ORG_DEFAULT, help="regex on the engine's organization name")
    srch.add_argument("--per-tech", type=int, default=4, help="hosts to visit per technology per run (default 4)")

    vis = argparse.ArgumentParser(add_help=False)
    vis.add_argument("--proxy", default="http://127.0.0.1:8090", help="the field-test ZAP (default %(default)s)")
    vis.add_argument("--browser", default="chromium", choices=("chromium", "firefox"))
    vis.add_argument("--browser-path", help="browser executable to use instead of Playwright's own")
    vis.add_argument("--headless", action="store_true", help="don't show the browser")
    vis.add_argument("--confirm", default="off", choices=("off", "self", "all"),
                     help="ask you whether each page is the product: off, self (hosts found through our own "
                     "rule strings) or all")
    vis.add_argument("--timeout", type=int, default=30, help="seconds per page load (default 30)")
    vis.add_argument("--settle", type=float, default=3, help="seconds to wait after load (default 3)")
    vis.add_argument("--delay", type=float, default=3, help="seconds between hosts (default 3)")
    vis.add_argument("--max-hosts", type=int, default=40, help="visits per run (default 40)")
    vis.add_argument("--revisit", action="store_true", help="visit hosts already visited for a technology")
    vis.add_argument("--allow-posts", action="store_true", help="let pages send requests other than GET and HEAD")
    vis.add_argument("--targets", help="visit the hosts in this file instead of searching: "
                     "'<technology-id> <url>' per line")
    vis.add_argument("--field", default=str(FIELD_PATH), help="field.json to write (default the repository's)")
    vis.add_argument("--strict", action="store_true", help="don't count vendor-domain hosts as confirmed")

    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plan", parents=[sel], help="show the queries; no API calls")
    sub.add_parser("search", parents=[sel, srch], help="run the searches and cache the hits")
    sub.add_parser("visit", parents=[sel, srch, vis], help="visit cached hits (or --targets); no API calls")
    sub.add_parser("run", parents=[sel, srch, vis], help="search, then visit")
    sm = sub.add_parser("summary", help="rewrite field.json and report.md from the results")
    sm.add_argument("--work", default=str(DEFAULT_WORK))
    sm.add_argument("--field", default=str(FIELD_PATH))
    sm.add_argument("--strict", action="store_true", help="don't count vendor-domain hosts as confirmed")
    apl = sub.add_parser("apply", help="set basis field where field.json shows it, and back to docs")
    apl.add_argument("--min", type=int, default=FIELD_MIN, help="confirmed hosts needed (default %(default)s)")
    apl.add_argument("--field", default=str(FIELD_PATH))
    args = ap.parse_args(argv)

    if args.cmd == "summary":
        work = Path(args.work)
        out = summarize(Results(work), Path(args.field), work / "report.md",
                        json.loads(DB_PATH.read_text(encoding="utf-8")), args.strict)
        ready = [t for t, r in out["techs"].items() if r["confirmed"] >= FIELD_MIN and not r["false_positive"]]
        log(f"Wrote {args.field} ({len(out['techs'])} technologies; {len(ready)} ready for basis field) "
            f"and {work / 'report.md'}.")
        return
    if args.cmd == "apply":
        changes = apply_field(DB_PATH, Path(args.field), args.min)
        for c in changes:
            print(c)
        log(f"{len(changes)} change(s) to {DB_PATH.relative_to(ROOT)}." + (
            " Run fpcheck lint and go test ./... in sidecar/ before committing." if changes else ""))
        return

    work = Path(args.work)
    fp = FPCheck(args.fpcheck, work)
    curated = load_curated(QUERIES_PATH)
    names = [s.strip() for s in args.sources.split(",") if s.strip()]
    for n in names:
        if n not in PROVIDERS:
            die(f"unknown source {n} (choose from {', '.join(SOURCES)})")
    providers = [p for p in (PROVIDERS[n]() for n in names) if p.enabled]
    if getattr(args, "targets", None):
        # You picked the technologies: test them whatever their basis.
        listed = {tid for tid, _ in read_targets(Path(args.targets))}
        args.tech = ",".join(sorted(listed | {x for x in (args.tech or "").split(",") if x}))
        args.basis = "all"
    if getattr(args, "confirm", "off") != "off" and args.headless:
        die("--confirm needs the browser on screen: drop --headless")
    techs = select(fp.plan(args.basis), args, Results(work))
    if args.cmd == "plan":
        cmd_plan(args, techs, providers, curated)
        return
    if not providers and not getattr(args, "targets", None) and args.cmd != "visit":
        die("no search engine keys are set (" + ", ".join(" and ".join(c.env) for c in PROVIDERS.values())
            + "); or list hosts with --targets")
    if providers:
        log("Search engines: " + ", ".join(p.name for p in providers))
    elif args.cmd == "visit":
        providers = [PROVIDERS[n]() for n in names]  # only to name the cached queries: nothing is sent
    run_field(args, techs, providers, curated, fp, args.cmd)


if __name__ == "__main__":
    main()

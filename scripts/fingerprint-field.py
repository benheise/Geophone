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
import contextlib
import dataclasses
import datetime as dt
import email.utils
import hashlib
import http.client
import ipaddress
import json
import os
import re
import select
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterator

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


class SameOrigin(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to the same origin: urllib would send the
    headers, and with them an API key, along to another one."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if (old.scheme, old.netloc) != (new.scheme, new.netloc):
            raise ProviderError(f"HTTP {code}: redirects to {new.scheme}://{new.hostname}; not followed, "
                                "because the API key would go there")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def retry_after(value: str | None, default: int) -> int:
    """The seconds a Retry-After header asks for (it holds a number or a date), at most five minutes."""
    wait = 0.0
    try:
        wait = float(value or 0)
    except ValueError:
        try:
            wait = email.utils.parsedate_to_datetime(value).timestamp() - time.time()
        except (TypeError, ValueError):
            pass
    return min(int(wait) if wait >= 1 else default, 300)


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
    opener = urllib.request.build_opener(SameOrigin)
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        try:
            with opener.open(req, timeout=timeout) as r:
                raw = r.read(64 << 20)
        except urllib.error.HTTPError as e:
            text = e.read(2048).decode("utf-8", "replace")
            if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                wait = retry_after(e.headers.get("Retry-After"), 20 * (attempt + 1))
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


LOCAL = re.compile(r"(?:^|\.)(?:localhost|local|internal|lan|home\.arpa)$")
NAT64 = ipaddress.ip_network("64:ff9b::/96")

_addresses: dict[str, frozenset] = {}


def addresses(host: str) -> frozenset:
    """The addresses of a host, by this machine's resolver at this moment; an
    IPv4 address inside an IPv6 one as that IPv4 address. Empty if there are
    none."""
    if host not in _addresses:
        found = set()
        try:
            for a in [host] if is_ip(host) else {ai[4][0] for ai in socket.getaddrinfo(host, None)}:
                ip = ipaddress.ip_address(a.split("%")[0])
                if ip.version == 6:
                    ip = (ip.ipv4_mapped or ip.sixtofour
                          or (ipaddress.ip_address(int(ip) & 0xFFFFFFFF) if ip in NAT64 else ip))
                found.add(ip)
        except (OSError, ValueError):  # UnicodeError is a ValueError
            pass
        _addresses[host] = frozenset(found)
    return _addresses[host]


class Exclusions:
    """Hosts never visited, and never contacted for a page either: government
    and military names and networks (unless --include-gov), the domains,
    addresses and networks in the exclude file, and addresses that aren't
    public (unless you listed the host). Honeypots and organizations are known
    from the engine's data only."""

    def __init__(self, path: Path | None = None, include_gov: bool = False, org: str = ORG_DEFAULT):
        self.include_gov = include_gov
        self.org = re.compile(org) if org else None
        self.domains: list[str] = []
        self.nets = [] if include_gov else list(DOD_NETS)
        self.known: dict[str, str | None] = {}
        if path and path.exists():
            for line in path.read_text().splitlines():
                item = line.split("#", 1)[0].strip().lower()
                if not item:
                    continue
                try:
                    self.nets.append(ipaddress.ip_network(item, strict=False))
                except ValueError:
                    self.domains.append(item.lstrip("*."))

    def _name(self, name: str) -> str | None:
        if not self.include_gov and GOV.search(name):
            return f"government or military name {name}"
        for d in self.domains:
            if name == d or name.endswith("." + d):
                return f"excluded domain {d}"
        return None

    def _address(self, ip: Any, public: bool = True) -> str | None:
        if public and (not ip.is_global or ip.is_multicast):
            return f"{ip} is not a public address"
        for net in self.nets:
            if ip.version == net.version and ip in net:
                return f"{ip} is in excluded network {net}"
        return None

    def why(self, hit: Hit) -> str | None:
        """Why a hit must not be visited, from what the engine says about it."""
        for n in [hit.host] + hit.names:
            n = n.lower().rstrip(".")
            if n and not is_ip(n) and (reason := self._name(n)):
                return reason
        for a in sorted({hit.ip, hit.host if is_ip(hit.host) else ""} - {""}):
            for ip in addresses(a.strip("[]")):
                if reason := self._address(ip):
                    return reason
        if hit.honeypot:
            return "tagged as a honeypot"
        if self.org and hit.org and self.org.search(hit.org) and not self.include_gov:
            return f"organization {hit.org!r}"
        return None

    def why_host(self, host: str) -> str | None:
        """Why nothing may be sent to a host, from its name and every address
        it has. Asked before a visit and for whatever a page loads or leads
        to. ZAP resolves the name again when it connects, and a hostile name
        can answer differently then: the field-test ZAP must refuse private
        addresses itself (check_proxy)."""
        host = host.strip("[]").lower().rstrip(".")
        if host not in self.known:
            if not host or LOCAL.search(host):
                reason: str | None = "not a public name"
            else:
                reason = None if is_ip(host) else self._name(host)
                ips = () if reason else addresses(host)
                if not reason and not ips:
                    reason = "has no address"
                for ip in ips:
                    reason = reason or self._address(ip)
            self.known[host] = reason
        return self.known[host]

    def why_listed(self, host: str) -> str | None:
        """The same for a host in --targets, which may be on your network."""
        host = host.strip("[]").lower().rstrip(".")
        reasons = [None if is_ip(host) else self._name(host),
                   *(self._address(ip, public=False) for ip in addresses(host))]
        return next(filter(None, reasons), None)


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
        return domain(c.hit.host)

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

class FilterProxy(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """A proxy on this machine between the browser and ZAP. Playwright's
    request filter doesn't see the next hops of a redirect, nor WebSockets
    and WebRTC in every case; all of them have to come through here. It
    refuses by destination and, for plain HTTP, by method (inside a tunnel
    the method can't be seen)."""

    daemon_threads = True
    request_queue_size = 128

    def __init__(self, upstream: tuple[str, int], refuse: Callable[[str, str], bool]):
        self.upstream, self.refuse = upstream, refuse
        super().__init__(("127.0.0.1", 0), FilterConnection)
        self.url = f"http://127.0.0.1:{self.server_address[1]}"
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.shutdown()
        self.server_close()


class FilterConnection(socketserver.BaseRequestHandler):
    """One connection of the browser: a tunnel, or one plain HTTP request.
    The answer to that says that the connection closes, and whatever else the
    browser sends on it goes nowhere, so no request passes unseen."""

    def handle(self) -> None:
        try:
            self.request.settimeout(60)
            head, rest = self.head(self.request)
            method, target = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ")[:2]
            tunnel = method == "CONNECT"
            host = urllib.parse.urlsplit(f"//{target}" if tunnel else target).hostname or ""
            if self.server.refuse(host, "GET" if tunnel else method):
                if tunnel:
                    self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return  # without an answer that the HAR would show as the site's
            with socket.create_connection(self.server.upstream, timeout=60) as zap:
                if tunnel:
                    zap.sendall(head + rest)
                    self.relay(zap, tunnel=True)
                    return
                length = re.search(rb"\r\ncontent-length:\s*(\d+)", head, re.I)
                left = int(length.group(1)) if length else 0
                zap.sendall(self.closing(head) + rest[:left])
                left -= len(rest)
                while left > 0 and (data := self.request.recv(min(left, 65536))):
                    zap.sendall(data)
                    left -= len(data)
                head = b"HTTP/1.1 100"
                rest = b""
                while head.split(b" ", 2)[1][:1] == b"1":  # interim answers, then the answer
                    head, rest = self.head(zap, rest)
                    self.request.sendall(self.closing(head))
                self.request.sendall(rest)
                self.relay(zap, tunnel=False)
        except (OSError, ValueError, IndexError):
            pass  # either end has gone, or this isn't HTTP

    @staticmethod
    def head(sock: socket.socket, buf: bytes = b"") -> tuple[bytes, bytes]:
        """The head of a request or an answer, and what has come after it."""
        while (end := buf.find(b"\r\n\r\n")) < 0:
            data = sock.recv(65536)
            if not data or len(buf) > 1 << 20:
                raise ValueError("no HTTP head")
            buf += data
        return buf[:end + 4], buf[end + 4:]

    @staticmethod
    def closing(head: bytes) -> bytes:
        first, *headers = head[:-4].split(b"\r\n")
        ends = (b"connection:", b"proxy-connection:", b"keep-alive:")
        return b"\r\n".join([first, *(h for h in headers if not h.lower().startswith(ends)),
                              b"Connection: close", b"", b""])

    def relay(self, zap: socket.socket, tunnel: bool) -> None:
        while ready := select.select([self.request, zap], [], [], 600)[0]:
            for sock in ready:
                data = sock.recv(65536)
                if not data:
                    return
                if sock is zap:
                    self.request.sendall(data)
                elif tunnel:
                    zap.sendall(data)


# Gathers WebRTC candidates with a STUN server on this machine that answers
# nothing; a browser that keeps to its proxy sends it nothing.
WEBRTC_TEST = """async (port) => {
  if (!self.RTCPeerConnection) return;
  const pc = new RTCPeerConnection({iceServers: [{urls: `stun:127.0.0.1:${port}`}]});
  pc.createDataChannel("x");
  await pc.setLocalDescription(await pc.createOffer());
  await new Promise((done) => {
    const check = () => { if (pc.iceGatheringState === "complete") done(); };
    pc.onicegatheringstatechange = check; check(); setTimeout(done, 3000);
  });
  pc.close();
}"""


class Browser:
    """A Playwright browser whose traffic goes through ZAP. Each host gets a
    fresh context (no cookies carried over) that records a HAR. Nothing goes
    to a host that the exclusions leave out, and only GET and HEAD unless
    allow_posts. That is checked in the browser, for what pages, frames and
    their workers ask for, and again outside: FilterProxy sees the destination
    of every connection, and ZAP's guard (check_proxy) the method of every
    request, those that the browser sends for a page it has left included."""

    # What sends requests that Playwright's filter doesn't see: off.
    ARGS = ["--disable-blink-features=SharedWorker,FetchLaterAPI",
            # WebRTC's own packets go around any proxy. Two names of a flag.
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            # It would also ask your network, by multicast, for any name in
            # .local that a page gives it. INIT takes WebRTC away, but doesn't
            # reach a sandboxed frame with srcdoc; this leaves that nothing to
            # ask for but "~NOTFOUND". (Names of sites are looked up by ZAP.)
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"]
    PREFS = {"media.peerconnection.enabled": False}  # Firefox
    INIT = ('for (const n of ["SharedWorker", "fetchLater", "RTCPeerConnection", "webkitRTCPeerConnection"])'
            ' delete self[n];')
    LEAVE = 60  # seconds that closing a visit's pages may take

    def __init__(self, zap: tuple[str, int], kind: str, headless: bool, timeout: int, settle: float,
                 allow_posts: bool, executable: str | None, excl: Exclusions):
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            die("visiting needs Playwright: pip install playwright && python -m playwright install chromium")
        self.timeout, self.settle, self.allow_posts, self.excl = timeout, settle, allow_posts, excl
        self.allowed: set[str] = set()
        self.blocked: list[str] = []
        self.shut = False  # no request at all
        self.filter = FilterProxy(zap, self.refuse)
        self.pw = sync_playwright().start()
        self.kind = kind
        self.options: dict[str, Any] = {"headless": headless, "proxy": {"server": self.filter.url}}
        if kind == "firefox":
            self.options["firefox_user_prefs"] = self.PREFS
        else:
            self.options["args"] = self.ARGS
        if executable:
            self.options["executable_path"] = executable
        try:
            self.launch()
        except Exception:  # Playwright has no browser, for example
            self.pw.stop()
            self.filter.close()
            raise
        if self.webrtc_leaks():
            self.close()
            die("this browser sends WebRTC packets around its proxy, so a page could reach your network. "
                "Use Playwright's own browser, or another version with --browser-path.")

    def launch(self) -> None:
        self.browser = getattr(self.pw, self.kind).launch(**self.options)
        self.pid = None
        if self.kind == "chromium":
            cdp = self.browser.new_browser_cdp_session()
            self.pid = next((p["id"] for p in cdp.send("SystemInfo.getProcessInfo")["processInfo"]
                             if p["type"] == "browser"), None)
            cdp.detach()

    def close(self) -> None:
        try:
            with self.limit(30):
                self.browser.close()
        finally:
            self.pw.stop()
            self.filter.close()

    @contextlib.contextmanager
    def limit(self, seconds: float) -> Iterator[None]:
        """Kills Chromium if what is done in here takes longer. Playwright
        waits without a limit for a page whose script never lets go; once the
        browser is gone, whatever waits fails, and the HAR is still written."""
        timer = threading.Timer(seconds, os.kill, (self.pid, getattr(signal, "SIGKILL", signal.SIGTERM)))
        timer.daemon = True
        if self.pid:
            timer.start()
        try:
            yield
        finally:
            timer.cancel()

    def webrtc_leaks(self) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stun:
            stun.bind(("127.0.0.1", 0))
            page = self.browser.new_page()
            page.evaluate(WEBRTC_TEST, stun.getsockname()[1])
            page.close()
            return bool(select.select([stun], [], [], 0)[0])

    def refuse(self, host: str, method: str, what: str = "") -> bool:
        """Whether a request must not be made. The visit's list says why."""
        if self.shut:
            return True
        host = host.strip("[]").lower().rstrip(".")
        why = None if host in self.allowed else self.excl.why_host(host)
        if not why and method not in ("GET", "HEAD") and not self.allow_posts:
            why = method
        note = f"{host}{what}: {why}"
        if why and note not in self.blocked:
            self.blocked.append(note)
        return bool(why)

    def visit(self, urls: list[str], har: Path, allow_private: set[str],
              while_open: Callable[[Any], str | None] | None = None) -> dict:
        """Open the URLs in turn. Returns the first page's error; what was
        blocked; while_open's answer; pages, every address the window was at
        or was redirected through; and first, every address asked for before
        the second URL was opened."""
        har.parent.mkdir(parents=True, exist_ok=True)
        if not self.browser.is_connected():  # crashed, or killed (limit)
            self.launch()
        self.allowed, self.blocked, self.shut = {h.strip("[]").lower() for h in allow_private}, [], False
        ctx = self.browser.new_context(ignore_https_errors=True, record_har_path=str(har),
                                       record_har_content="embed", service_workers="block",
                                       accept_downloads=False, viewport={"width": 1280, "height": 900},
                                       locale="en-US")
        ctx.set_default_navigation_timeout(self.timeout * 1000)
        result: dict[str, Any] = {"error": None, "blocked": self.blocked, "answer": None,
                                  "pages": [], "first": []}
        ctx.add_init_script(self.INIT)

        def guard(route: Any, request: Any) -> None:
            url = request.url
            if not url.startswith(("data:", "blob:")) and self.refuse(
                    urllib.parse.urlsplit(url).hostname or "", request.method):
                route.abort("blockedbyclient")
            else:
                route.continue_()

        # WebSockets don't pass through route().
        def ws_guard(ws: Any) -> None:
            if self.refuse(urllib.parse.urlsplit(ws.url).hostname or "", "GET", " (websocket)"):
                ws.close()
            else:
                ws.connect_to_server()

        def requested(request: Any) -> None:  # each hop of a redirect, too
            if opened == 0:
                result["first"].append(request.url)
            try:
                if request.is_navigation_request() and request.frame == page.main_frame:
                    result["pages"].append(request.url)
            except Exception:  # a window that is gone, or not there yet
                pass

        ctx.route("**/*", guard)
        if hasattr(ctx, "route_web_socket"):  # Playwright 1.48; FilterProxy sees them anyway
            ctx.route_web_socket("**/*", ws_guard)
        page, opened = ctx.new_page(), 0
        ctx.on("page", lambda p: p.close() if p != page else None)  # no pop-ups
        ctx.on("request", requested)
        try:
            with contextlib.suppress(Exception):  # a page can crash
                for opened, url in enumerate(urls):
                    try:
                        page.goto(url, wait_until="load")
                    except Exception as e:  # timeouts, DNS, refused: the HAR still has what loaded
                        if opened == 0:
                            result["error"] = str(e).splitlines()[0][:200]
                    page.wait_for_timeout(int(self.settle * 1000))
            if while_open:
                result["answer"] = while_open(page)
        finally:
            with self.limit(self.LEAVE), contextlib.suppress(Exception):
                self.leave(ctx, page)
        return result

    def leave(self, ctx: Any, page: Any) -> None:
        """Close a context, which writes the HAR. Nothing may be loading then:
        Chrome answers some questions only after a navigation, and Playwright
        lets no request go on while it closes, so it could wait for ever. A
        page that keeps loading itself again can get in between, but not for
        long: its requests fail."""
        self.shut = True
        for _ in range(3):
            try:
                page.goto("about:blank", timeout=self.LEAVE * 1000 / 6)
                break
            except Exception:
                pass
        ctx.close()


def hostname(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


# A stranger wrote what these read, and nothing limits the time that takes. So
# none of them may look at any part of a page more than a few times.
TAG = re.compile(r"<(title|meta|script)(?=[\s/>])", re.I)
ATTRIBUTE = re.compile(r"""[\s/]*([^\s"'<>/=]+)(?:\s*=\s*("[^"]*"|'[^']*'|[^\s"'<>]+))?""")
ANY_TAG = re.compile(r"<[^<>]+>")
TITLE_END = re.compile(r"</title", re.I)


def shown(body: str) -> tuple[str, str, list[str]]:
    """The title, the generator and the scripts that a page names."""
    title: str | None = None
    generator, scripts, at = "", [], 0
    while tag := TAG.search(body, at):
        attrs: dict[str, str] = {}
        at = tag.end()
        while a := ATTRIBUTE.match(body, at):
            at = a.end()
            value = a[2] or ""
            attrs.setdefault(a[1].lower(), value[1:-1] if value[:1] in ("'", '"') else value)
        name = tag[1].lower()
        if name == "title" and title is None:
            start, end = body.find(">", at), TITLE_END.search(body, at)
            title = body[start + 1:end.start()] if start >= 0 and end else ""
        elif name == "meta" and attrs.get("name", "").lower() == "generator":
            generator = generator or attrs.get("content", "")
        elif name == "script":  # data-src and the like: a script of the page's own loads it later
            scripts += [v for k, v in attrs.items() if v and (k == "src" or k.endswith("-src"))]
    return " ".join((title or "").split()), generator, scripts


def har_evidence(har: Path, pages: list[str] | None = None) -> dict:
    """What the first page that answered showed, for the report (local
    only). pages are the addresses the window was at; other documents are
    frames."""
    try:
        entries = json.loads(har.read_text(encoding="utf-8"))["log"]["entries"]
    except (OSError, ValueError, KeyError):
        return {}

    def document(e: dict) -> bool:
        if pages and e.get("request", {}).get("url") not in pages:
            return False
        mime = (e.get("response", {}).get("content", {}).get("mimeType") or "").lower()
        return e.get("_resourceType") == "document" or (e.get("_resourceType") is None and "html" in mime)

    def rank(e: dict) -> int:
        status = e.get("response", {}).get("status") or 0
        if status <= 0:
            return 3  # no answer
        if 300 <= status < 400:
            return 2  # a redirect to nowhere
        return int(status in GATEWAY)  # ZAP or its guard says why it got none

    docs = [e for e in entries if document(e)]
    if not docs:
        return {"entries": len(entries)}
    doc = min(docs, key=rank)  # the first of the best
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
    host = hostname(doc["request"]["url"])
    cookies = set()
    for e in entries:
        if hostname(e.get("request", {}).get("url", "")) != host:
            continue
        for h in e.get("response", {}).get("headers") or []:
            if h["name"].lower() == "set-cookie":
                cookies.add(h["value"].split("=", 1)[0].strip())
    title, generator, scripts = shown(body)
    ev = {"status": resp.get("status"), "url": doc["request"]["url"], "entries": len(entries),
          "title": title[:200],
          "server": hdrs.get("server", "")[:120], "powered_by": hdrs.get("x-powered-by", "")[:120],
          "generator": generator[:120], "cookies": sorted(cookies)[:12],
          "scripts": [s[:160] for s in scripts[:8]]}
    if resp.get("status") == 502 and "egress" in body.lower():
        ev["guard"] = " ".join(ANY_TAG.sub(" ", body).split())[:300]
    return ev


# What ZAP and its guard answer with when a site can't be reached.
GATEWAY = (502, 504)
# Rules for code that a page loads, from wherever it loads it.
CLIENT_SIDE = {"js", "css", "script", "cdn"}


def vendor_domains(tech: dict) -> set[str]:
    """The domains that a technology's rules for scripts and addresses name:
    what a page loads from there is the product."""
    return {d for r in tech.get("rules") or [] if r["in"] in ("script", "url")
            for lit in r.get("literals") or [] for d in domains_in(lit)}


def domain(host: str) -> str:
    """The domain a host name belongs to, near enough: www.a.example.com and
    b.example.com share example.com, a.co.uk and b.co.uk nothing."""
    labels = host.lower().split(".")
    second_level = len(labels) > 2 and len(labels[-1]) == 2 and len(labels[-2]) <= 3
    return ".".join(labels[-3 if second_level else -2:])


def same_place(a: str, b: str) -> bool:
    """Whether a host that the browser was led to can be the one visited: the
    same domain or the same address."""
    if a == b or (not is_ip(a) and not is_ip(b) and domain(a) == domain(b)):
        return True
    return bool(addresses(a) & addresses(b))


def counted(tech: dict, detection: dict, hosts: set[str], opened: list[str], first: set[str]) -> list[dict]:
    """The responses that show the product on the visited hosts, of all those
    it was detected in (fpcheck har). Left out are answers about a site rather
    than from it; the server of a third party; and an address that only
    matches because this script asked for it (opened: the paths it opened, in
    turn; first: what was asked for before the second one, so that the site
    itself led there)."""
    domains = vendor_domains(tech)
    alone = [p.lower() if any(r["in"] == "url" and re.search(r["match"], "https://host.example" + p)
                              for r in tech.get("rules") or []) else None for p in opened]
    out = []
    for h in detection.get("at") or []:
        if h["status"] <= 0 or h["status"] in GATEWAY:
            continue
        kinds, host = set(h["in"]), hostname(h["url"])
        if any(p and p in h["url"].lower() and (i == 0 or h["url"] not in first) for i, p in enumerate(alone)):
            kinds.discard("url")
        if host not in hosts and not any(host == d or host.endswith("." + d) for d in domains):
            kinds &= CLIENT_SIDE
        if kinds:
            out.append(h)
    return out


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
    reached = isinstance(status, int) and status > 0 and not 300 <= status < 400 and status not in GATEWAY
    # A redirect that led nowhere may show the product all the same ("at").
    if not reached and not (detected and row.get("at")):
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
        self.by_tech: dict[str, list[dict]] = {}
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    try:
                        row = json.loads(line)
                        self.by_tech.setdefault(row["tech"], []).append(row)
                    except (ValueError, KeyError, TypeError):
                        pass

    def add(self, row: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row, sort_keys=True) + "\n")
        self.by_tech.setdefault(row["tech"], []).append(row)

    def hosts(self, tech: str, strict: bool = False) -> dict[str, dict]:
        """host -> the latest visit that reached the host (or the latest
        visit, when none did). What a person said about a host holds for
        later visits, until one says something else."""
        out: dict[str, dict] = {}
        said: dict[str, str] = {}
        for r in sorted(self.by_tech.get(tech, []), key=lambda r: r.get("time", "")):
            host = r["host"]
            if r.get("human"):
                said[host] = r["human"]
            r = dict(r, human=said.get(host))
            r["outcome"] = classify(r, strict)
            prev = out.get(host)
            if prev is None or r["outcome"] not in NOT_REACHED or prev["outcome"] in NOT_REACHED:
                out[host] = r
        return out

    def latest(self, strict: bool = False) -> dict[str, dict[str, dict]]:
        """tech -> host -> the visit that counts (hosts)."""
        return {tech: self.hosts(tech, strict) for tech in self.by_tech}

    def visited(self, tech: str) -> set[str]:
        return {r["host"] for r in self.by_tech.get(tech, [])}

    def confirmed(self, tech: str, strict: bool = False) -> int:
        return sum(1 for r in self.hosts(tech, strict).values() if r["outcome"] == "confirmed")


def summarize(results: Results, field_path: Path, report_path: Path, db: dict, strict: bool) -> dict:
    """Recompute field.json for the technologies with results and write the
    local report. A technology whose hosts were never reached keeps its
    record, unless the record comes from visits that no longer count."""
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
            if tech in techs and any(o in count_as for r in results.by_tech[tech]
                                     for o in (r.get("outcome"), classify(r, strict))):
                del techs[tech]
                log(f"{tech}: none of its visits counts any more; its record is gone from {field_path.name}")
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
                         f"cookies {', '.join(ev.get('cookies') or []) or '-'}"
                         + (f"; detected only at {', '.join(r['elsewhere'])}" if r.get("elsewhere") else ""))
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
    return json.dumps(db, indent=1) + "\n"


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


def pick(techs: list[dict], args: argparse.Namespace, results: Results) -> list[dict]:
    ids = {x.strip() for x in (args.tech or "").split(",") if x.strip()}
    cats = {x.strip().lower() for x in (args.category or "").split(",") if x.strip()}
    known = {t["id"] for t in techs}
    for i in sorted(ids - known):
        log(f"warning: {i} isn't among the technologies with basis {args.basis} (try --basis all)")
    out = [t for t in techs if (not ids or t["id"] in ids) and (not cats or t["category"].lower() in cats)
           and any(not r.get("version_only") for r in t["rules"])]
    if not args.redo:
        out = [t for t in out if results.confirmed(t["id"], getattr(args, "strict", False)) < args.want]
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
    targets = read_targets(Path(args.targets)) if getattr(args, "targets", None) else None
    strict = getattr(args, "strict", False)
    browser = None
    if mode != "search":
        zap = check_proxy(args.proxy, public_only=targets is None and not args.unguarded_proxy,
                          read_only=not args.allow_posts and not args.unguarded_proxy)
        browser = Browser(zap, args.browser, args.headless, args.timeout, args.settle,
                          args.allow_posts, args.browser_path, excl)
    visits, stats, stop = 0, {}, False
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
            have = results.confirmed(tech["id"], strict)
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
                if row["outcome"] == "skipped":
                    continue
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
    reason = browser.excl.why_listed(hit.host) if listed else browser.excl.why_host(hit.host)
    if reason:
        row.update(skipped=True, error=reason)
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
    d = found.get(tech["id"]) or {}
    # The host itself, and what it led the window to if that can be the same
    # place, or if you looked at the page and said it is the product.
    hosts = {hit.host.lower()} | {h for h in map(hostname, nav.get("pages") or [])
                                  if h and (answer == "yes" or same_place(h, hit.host.lower()))}
    at = counted(tech, d, hosts, paths[:3], set(nav.get("first") or []))
    best = max(at, key=lambda h: len(h.get("version") or ""), default={})
    row.update(paths=paths[:3], human=answer, error=nav.get("error") or rep.get("error"),
               detected=bool(at), implied=bool(d.get("implied")),
               version=best.get("version") or "", via=best.get("via") or "", at=[h["url"] for h in at][:5],
               elsewhere=[f"{h['url'][:120]} (status {h['status']}, {h['via'][:80]})"
                          for h in d.get("at") or [] if h not in at][:5],
               also=sorted(f"{x['id']} {x.get('version') or ''}".strip() for x in found.values() if x["id"] != tech["id"])[:20],
               blocked=nav.get("blocked")[:20], evidence=har_evidence(har, nav.get("pages")),
               har=str(har.relative_to(work)) if har.exists() else "")
    row["outcome"] = classify(row, getattr(args, "strict", False))
    ev = row["evidence"]
    detail = (f"{tech['id']} {row['version']} via {row['via']}".strip() if row["detected"]
              else f"status {ev.get('status')} title {ev.get('title')!r} server {ev.get('server')!r}"
              + (" (implied only)" if row["implied"] else "") + (f" [{row['error']}]" if row.get("error") else "")
              + (f" [{ev['guard']}]" if ev.get("guard") else "")
              + (f" [detected only at {row['elsewhere'][0]}]" if row["elsewhere"] else ""))
    log(f"    {row['outcome']:12} {hit.url()}  {hit.source}/{c.oracle}  {detail}")
    return row


def check_proxy(proxy: str, public_only: bool, read_only: bool) -> tuple[str, int]:
    """The host and port of the field-test ZAP. Stop unless it refuses by
    itself what can get past the browser's filters: private addresses
    (public_only; only its guard sees the address that a name has at the
    moment of the connection) and methods other than GET and HEAD (read_only;
    only its guard sees what the browser sends over HTTPS for a page that is
    being left, and its reports to a site)."""
    u = urllib.parse.urlsplit(proxy)
    if u.scheme != "http" or not u.hostname:
        die(f"--proxy {proxy}: expected http://HOST:PORT")
    zap = (u.hostname, u.port or 8090)
    start = "Start the field-test ZAP as in README.md, \"Field-testing fingerprints\""

    def ask(method: str) -> bytes:
        # Nothing listens there, so a proxy without the setting only fails.
        conn = http.client.HTTPConnection(*zap, timeout=30)
        with contextlib.closing(conn):
            conn.request(method, "http://127.0.0.1:9/", headers={"Host": "127.0.0.1:9"})
            return conn.getresponse().read(1 << 20)

    try:
        socket.create_connection(zap, timeout=5).close()
        for wanted, method, setting, gap in (
            (public_only, "GET", "ZAP_EGRESS_PUBLIC_ONLY", "private addresses, so a page could reach your network"),
            (read_only, "POST", "ZAP_EGRESS_READ_ONLY", "requests other than GET and HEAD, so a page could send some"),
        ):
            if wanted and f"{setting} is set".encode() not in ask(method):
                die(f"the proxy {proxy} does not refuse {gap} through it. "
                    f"{start} ({setting}=true), or go on with --unguarded-proxy.")
    except (OSError, http.client.HTTPException) as e:
        die(f"no proxy answers at {proxy} ({e}). {start}.")
    return zap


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
    vis.add_argument("--unguarded-proxy", action="store_true", help="use a proxy that doesn't itself refuse "
                     "private addresses (without this, only --targets may) and requests other than GET and HEAD")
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
    vis.add_argument("--allow-posts", action="store_true", help="let pages send requests other than GET and HEAD "
                     "(needs a ZAP without ZAP_EGRESS_READ_ONLY)")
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
    techs = pick(fp.plan(args.basis), args, Results(work))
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

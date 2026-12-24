"""Tests for fingerprint-field.py: python3 -m unittest discover -s scripts -p 'test_*.py'

The search engines are mocked with responses shaped like their documented
output; nothing here touches the network.
"""

import argparse
import contextlib
import http.client
import http.server
import importlib.util
import json
import os
import re
import select
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ff", HERE / "fingerprint-field.py")
ff = importlib.util.module_from_spec(spec)
sys.modules["ff"] = ff  # dataclasses look the module up while it loads
spec.loader.exec_module(ff)


class Quiet(http.server.BaseHTTPRequestHandler):
    """A handler for servers on this machine, which log nothing."""

    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def answer(self, status, body, mime="text/html", **headers):
        self.send_response(status)
        for k, v in {"Content-Type": mime, "Content-Length": str(len(body)), **headers}.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        self.wfile.write(body)


@contextlib.contextmanager
def serve(handler, host="127.0.0.1"):
    s = http.server.ThreadingHTTPServer((host, 0), handler)
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        yield s.server_address[1]
    finally:
        s.shutdown()
        s.server_close()


def no_proxy():
    return mock.patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*"})


def dns(**names):
    """Names that resolve as given; every other name to nothing."""
    names = {k.replace("_", ".").replace("..", "-"): v for k, v in names.items()}

    def getaddrinfo(host, *a, **kw):
        if host not in names:
            raise socket.gaierror(host)
        return [(socket.AF_INET, 0, 0, "", (names[host], 0))]

    return (mock.patch.object(ff.socket, "getaddrinfo", getaddrinfo),
            mock.patch.dict(ff._addresses, clear=True))


class FakeHTTP:
    """Stands in for http_json: returns queued responses, records requests."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, method, url, headers=None, body=None, secrets=None, **kw):
        self.calls.append({"method": method, "url": url, "headers": dict(headers or {}),
                           "body": dict(body) if isinstance(body, dict) else body})
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def query(source, q="q", oracle="cpe", needle="", fallback=""):
    return ff.Query(source, q, oracle, "test", needle=needle, fallback=fallback)


class Providers(unittest.TestCase):
    def setUp(self):
        self.real = ff.http_json

    def tearDown(self):
        ff.http_json = self.real

    def provider(self, cls):
        return cls({k: f"secret-{k}" for k in cls.env})

    def test_query_syntax(self):
        s, c, n = self.provider(ff.Shodan), self.provider(ff.Censys), self.provider(ff.Netlas)
        u, z, f = self.provider(ff.URLScan), self.provider(ff.ZoomEye), self.provider(ff.Fofa)
        self.assertEqual(s.q_cpe("cpe:2.3:a:foo:bar")[0], 'cpe:"cpe:2.3:a:foo:bar" -tag:honeypot')
        self.assertEqual(s.q_header("x-foo", ""), '"X-Foo:" -tag:honeypot')
        self.assertEqual(s.q_header("www-authenticate", "nagios access"),
                         '"Www-Authenticate" "nagios access" -tag:honeypot')
        self.assertIsNone(s.q_title('say "hi"'))
        q, fb = c.q_cpe("cpe:2.3:a:foo:bar")
        self.assertIn('host.services: (software.cpe: "cpe:2.3:a:foo:bar" and protocol = "HTTP")', q)
        self.assertEqual(fb, 'host.services.software.cpe: "cpe:2.3:a:foo:bar"')
        self.assertEqual(c.q_cpe("cpe:2.3:o:foo:os"), ('host.services: (operating_systems.cpe: "cpe:2.3:o:foo:os" '
                         'and protocol = "HTTP")', 'host.operating_system.cpe: "cpe:2.3:o:foo:os"'))
        self.assertIn("hardware.cpe", c.q_cpe("cpe:2.3:h:foo:box")[0])
        self.assertEqual(c.q_header("server", "foo"),
                         'host.services.endpoints.http.headers: (key: "Server" and value: "foo")')
        self.assertEqual(c.q_title('a "b"'), 'host.services.endpoints.http.html_title: "a \\"b\\""')
        self.assertEqual(n.q_header("x-jenkins", ""), "http.headers.x_jenkins:*")
        self.assertEqual(u.q_domain("js.example.net"),
                         "domain:js.example.net AND NOT page.domain:js.example.net AND NOT verdicts.malicious:true")
        self.assertIsNone(u.q_header("x-foo", "bar"))
        self.assertEqual(z.q_body("foo"), 'http.body="foo"')
        self.assertEqual(f.q_header("server", "foo"), 'header="foo"')

    def test_shodan(self):
        ff.http_json = fake = FakeHTTP({"matches": [
            {"ip_str": "9.9.9.5", "port": 8443, "ssl": {}, "http": {"host": "9.9.9.5", "title": "Foo",
             "server": "nginx"}, "hostnames": ["foo.example.org"], "product": "Foo", "cpe23": ["cpe:2.3:a:foo:foo"],
             "org": "Example", "timestamp": "2026-12-01T00:00:00"},
            {"ip_str": "9.9.9.6", "port": 22},  # SSH: no http, skipped
            {"ip_str": "9.9.9.7", "port": 80, "http": {"host": "www.example.com"}, "tags": ["honeypot"]},
        ]})
        hits = self.provider(ff.Shodan).search(query("shodan"), 20)
        self.assertEqual(len(hits), 2)
        h = hits[0]
        self.assertEqual((h.scheme, h.host, h.port, h.title, h.server), ("https", "9.9.9.5", 8443, "Foo", "nginx"))
        self.assertIn("cpe:2.3:a:foo:foo", h.labels)
        self.assertEqual(h.url(), "https://9.9.9.5:8443/")
        self.assertTrue(hits[1].honeypot)
        self.assertEqual(hits[1].host, "www.example.com")
        self.assertIn("key=secret-SHODAN_API_KEY", fake.calls[0]["url"])

    def test_censys(self):
        host = {"host_v1": {"resource": {"ip": "149.112.112.9", "autonomous_system": {"name": "AS Example"},
                "services": [
                    {"port": 22, "protocol": "SSH"},
                    {"port": 8080, "protocol": "HTTP", "endpoints": [{"http": {"html_title": "Other"}}]},
                    {"port": 9443, "protocol": "HTTP", "tls": {}, "software": [{"product": "foo",
                     "cpe": "cpe:2.3:a:foo:foo:1.2:*:*:*:*:*:*:*"}], "endpoints": [{"http": {"html_title": "Foo"}}]}]}}}
        web = {"webproperty_v1": {"resource": {"hostname": "app.example.com", "port": 443,
               "software": [{"product": "foo"}]}}}
        ff.http_json = fake = FakeHTTP({"result": {"hits": [host, web]}})
        hits = self.provider(ff.Censys).search(query("censys", needle="foo:foo"), 20)
        self.assertEqual([(h.scheme, h.host, h.port) for h in hits],
                         [("https", "149.112.112.9", 9443), ("https", "app.example.com", 443)])
        self.assertEqual(hits[0].title, "Foo")
        call = fake.calls[0]
        self.assertTrue(call["url"].endswith("organization_id=secret-CENSYS_ORG_ID"))
        self.assertEqual(call["headers"]["Authorization"], "Bearer secret-CENSYS_API_TOKEN")
        self.assertEqual(call["body"]["query"], "q")

    def test_netlas_urlscan(self):
        ff.http_json = FakeHTTP({"items": [{"data": {"uri": "https://foo.example.com:8443/", "ip": "1.0.0.1",
                                 "host": "foo.example.com", "http": {"title": "Foo"}}},
                                {"data": {"ip": "1.0.0.2", "port": 80, "protocol": "http"}}]})
        hits = self.provider(ff.Netlas).search(query("netlas"), 20)
        self.assertEqual([h.url() for h in hits], ["https://foo.example.com:8443/", "http://1.0.0.2/"])
        ff.http_json = FakeHTTP({"results": [{"page": {"url": "https://shop.example.com/pricing?x=1",
                                 "ip": "1.0.0.3", "title": "Pricing"}, "task": {"time": "2026-12-01"}}]})
        hits = self.provider(ff.URLScan).search(query("urlscan"), 20)
        self.assertEqual(hits[0].url(), "https://shop.example.com/pricing")  # the page, without its query

    def test_zoomeye_retries_without_fields(self):
        ff.http_json = fake = FakeHTTP({"code": 40001, "message": "field not allowed"},
                                       {"code": 60000, "data": [
                                           {"ip": "1.0.0.4", "port": 443, "service": "https", "title": ["Foo"]},
                                           {"url": "http://foo.example.net:8080/", "ip": "1.0.0.5"},
                                           {"ip": "1.0.0.6", "port": 22, "service": "ssh"}]})
        hits = self.provider(ff.ZoomEye).search(query("zoomeye", q='title="Foo"'), 20)
        self.assertEqual([h.url() for h in hits], ["https://1.0.0.4/", "http://foo.example.net:8080/"])
        self.assertEqual(hits[0].title, "Foo")
        self.assertIn("fields", fake.calls[0]["body"])
        self.assertNotIn("fields", fake.calls[1]["body"])
        self.assertEqual(fake.calls[0]["body"]["qbase64"], ff.b64('title="Foo"'))

    def test_fofa(self):
        ff.http_json = FakeHTTP({"error": False, "results": [
            ["https://foo.example.org:8443", "1.0.0.7", "8443", "https", "foo.example.org", "Foo", "nginx"],
            ["1.0.0.8:8080", "1.0.0.8", "8080", "http", "", "Bar", ""],
            ["1.0.0.9:22", "1.0.0.9", "22", "ssh", "", "", ""]]})
        hits = self.provider(ff.Fofa).search(query("fofa"), 20)
        self.assertEqual([h.url() for h in hits], ["https://foo.example.org:8443/", "http://1.0.0.8:8080/"])
        ff.http_json = FakeHTTP({"error": True, "errmsg": "account invalid"})
        with self.assertRaises(ff.ProviderError):
            self.provider(ff.Fofa).search(query("fofa"), 20)

    def test_redact(self):
        self.assertEqual(ff.redact("bad key abc123 in url", ["abc123"]), "bad key *** in url")

    def test_retry_after(self):
        self.assertEqual(ff.retry_after("7", 20), 7)
        self.assertEqual(ff.retry_after(None, 20), 20)
        self.assertEqual(ff.retry_after("soon", 20), 20)
        self.assertEqual(ff.retry_after("86400", 20), 300)
        self.assertEqual(ff.retry_after("Fri, 01 Jan 2016 00:00:00 GMT", 20), 20)  # past
        self.assertEqual(ff.retry_after("Fri, 01 Jan 2100 00:00:00 GMT", 20), 300)

    def test_key_stays_with_the_engine(self):
        got = []

        class Engine(Quiet):
            def do_GET(self):
                got.append((self.path, self.headers.get("API-Key")))
                if self.path == "/ok":
                    self.answer(200, b"{}", "application/json")
                else:
                    self.answer(302, b"", "text/plain", Location="/ok" if self.path == "/same" else
                                f"http://127.0.0.2:{port}/other")

        with serve(Engine, "") as port, no_proxy():
            url = f"http://127.0.0.1:{port}"
            self.assertEqual(ff.http_json("GET", url + "/same", headers={"API-Key": "k"}), {})
            with self.assertRaisesRegex(ff.ProviderError, "redirects to http://127.0.0.2; not followed"):
                ff.http_json("GET", url + "/away", headers={"API-Key": "k"})
        self.assertEqual(got, [("/same", "k"), ("/ok", "k"), ("/away", "k")])


TECH = {"id": "foo-cms", "name": "Foo CMS", "category": "CMS", "basis": "docs", "cpe": ["cpe:2.3:a:foo:foo_cms"],
        "website": "https://foo.example", "rules": [
            {"in": "title", "match": "^Foo CMS", "literals": ["Foo CMS"]},
            {"in": "header", "key": "server", "literals": ["Foo/"]},
            {"in": "header", "key": "x-foo-id"},
            {"in": "cookie", "key": "^foosess$", "key_literals": ["foosess"]},
            {"in": "script", "literals": ["//cdn.foo-vendor.net/embed/"]},
            {"in": "html", "literals": ['<h1><a href="http://www.foo.example/" style="x">Foo CMS version ']},
            {"in": "html", "literals": ["<title>Foo Admin "]},
            {"in": "html", "literals": ["login"]},
            {"in": "url", "literals": ["/foo/admin/"]},
            {"in": "meta", "key": "generator", "literals": ["Foo CMS "], "version_only": True}]}


class Planning(unittest.TestCase):
    def test_markers(self):
        ms = {(m.kind, m.key, m.text): m for m in ff.markers(TECH)}
        self.assertIn(("title", "", "Foo CMS"), ms)
        self.assertIn(("title", "", "Foo Admin "), ms)  # <title> in an html rule
        self.assertIn(("header", "x-foo-id", ""), ms)  # an unusual header is enough by name
        self.assertIn(("header", "set-cookie", "foosess"), ms)
        self.assertEqual(ms[("domain", "", "cdn.foo-vendor.net")].oracle, "vendor-domain")
        self.assertIn(("body", "", "Foo CMS version"), ms)  # the readable part of a long literal
        self.assertNotIn(("body", "", "login"), ms)  # generic
        self.assertFalse(any(m.rule == "meta" for m in ms.values()))  # version_only rules aren't markers
        self.assertEqual(ff.markers(TECH)[0].oracle, "vendor-domain")  # the strongest marker leads

    def test_plan_order_and_paths(self):
        providers = [ff.Censys({"CENSYS_API_TOKEN": "x", "CENSYS_ORG_ID": "y"}), ff.Shodan({"SHODAN_API_KEY": "x"})]
        curated = {"queries": [{"source": "shodan", "q": 'product:"Foo CMS"', "oracle": "engine"}],
                   "paths": ["/foo/login"]}
        qs = ff.plan_queries(TECH, providers, curated)
        self.assertEqual([(q.source, q.oracle) for q in qs[:3]], [("shodan", "engine"), ("censys", "cpe"), ("shodan", "cpe")])
        self.assertEqual(qs[1].needle, "foo:foo_cms")
        self.assertTrue(all(q.oracle in ("self", "vendor-domain") for q in qs[3:]))
        self.assertEqual(ff.rule_paths(TECH, curated), ["/foo/login", "/foo/admin/"])

    def test_labels_name(self):
        hit = lambda labels: ff.Hit("shodan", "http", "1.0.0.1", 80, labels=labels)
        self.assertTrue(ff.labels_name(TECH, hit(["cpe:2.3:a:foo:foo_cms:2.1"])))
        self.assertTrue(ff.labels_name(TECH, hit(["cpe:/a:foo:foo_cms:2.1"])))
        self.assertTrue(ff.labels_name(TECH, hit(["Foo CMS"])))
        self.assertFalse(ff.labels_name(TECH, hit(["Bar CMS", "cpe:2.3:a:foo:other"])))


class Safety(unittest.TestCase):
    def test_exclusions(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "exclude.txt"
            p.write_text("# mine\nexample.net\n149.112.112.0/24\n")
            ex = ff.Exclusions(p)
            hit = lambda **kw: ff.Hit("shodan", "https", kw.pop("host", "1.0.0.10"), 443, **kw)
            self.assertIsNone(ex.why(hit(ip="1.0.0.10", org="Example Hosting")))
            self.assertIn("government", ex.why(hit(host="portal.agency.gov")))
            self.assertIn("government", ex.why(hit(names=["x.mil.uk"])))
            self.assertIn("government", ex.why(hit(names=["service.gouv.fr"])))
            self.assertIn("excluded network 214.0.0.0/8", ex.why(hit(host="214.1.2.3")))
            self.assertIn("not a public address", ex.why(hit(host="10.1.2.3")))
            self.assertIn("honeypot", ex.why(hit(honeypot=True)))
            self.assertIn("organization", ex.why(hit(org="Ministry of Examples")))
            self.assertIn("excluded domain", ex.why(hit(host="a.b.example.net")))
            self.assertIn("149.112.112.0/24", ex.why(hit(host="149.112.112.7")))
            loose = ff.Exclusions(None, include_gov=True, org="")
            self.assertIsNone(loose.why(hit(host="portal.agency.gov")))
            self.assertIsNone(loose.why(hit(host="214.1.2.3")))

    def test_hosts_that_must_not_be_contacted(self):
        ex = ff.Exclusions(None)
        for host in ("127.0.0.1", "192.168.1.1", "[::1]", "[::ffff:10.0.0.1]", "[64:ff9b::a00:1]", "[2002:a00:1::1]",
                     "224.0.0.251", "169.254.169.254", "", "localhost", "a.localhost", "printer.local", "nas.home.arpa",
                     "214.1.2.3", "[::ffff:214.1.2.3]", "www.agency.gov"):
            self.assertIsNotNone(ex.why_host(host), host)
        for host in ("8.8.8.8", "[2606:4700:4700::1111]", "[64:ff9b::808:808]"):
            self.assertIsNone(ex.why_host(host), host)

    def test_exclusions_go_by_the_address_a_name_has(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "exclude.txt"
            p.write_text("149.112.112.0/24\nblocked.example\n")
            ex = ff.Exclusions(p)
            answers, cache = dns(portal_example_org="6.1.2.3", intranet_example_com="149.112.112.5",
                                 lan_example_com="192.168.1.5", www_example_com="8.8.8.8", a_blocked_example="8.8.8.8")
            with answers, cache:
                self.assertIn("excluded network 6.0.0.0/8", ex.why_host("portal.example.org"))
                self.assertIn("149.112.112.0/24", ex.why_host("intranet.example.com"))
                self.assertIn("not a public address", ex.why_host("lan.example.com"))
                self.assertIn("excluded domain", ex.why_host("a.blocked.example"))
                self.assertIn("no address", ex.why_host("gone.example.com"))
                self.assertIsNone(ex.why_host("WWW.example.com."))
                loose = ff.Exclusions(None, include_gov=True, org="")
                self.assertIsNone(loose.why_host("portal.example.org"))

    def test_listed_hosts(self):
        """A host in --targets may be on your network, and that is all."""
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "exclude.txt"
            p.write_text("blocked.example\n192.168.7.0/24\n")
            ex = ff.Exclusions(p)
            answers, cache = dns(www_agency_gov="8.8.8.8", portal_example_org="6.1.2.3", nas_lan="192.168.7.9")
            with answers, cache:
                for host in ("192.168.1.1", "[::1]", "localhost", "printer.local", "gone.example.com"):
                    self.assertIsNone(ex.why_listed(host), host)
                for host, why in [("www.agency.gov", "government"), ("portal.example.org", "6.0.0.0/8"),
                                  ("A.blocked.example.", "excluded domain"), ("192.168.7.1", "192.168.7.0/24"),
                                  ("nas.lan", "192.168.7.0/24")]:
                    self.assertIn(why, ex.why_listed(host) or "", host)
                self.assertIsNone(ff.Exclusions(None, include_gov=True).why_listed("www.agency.gov"))

    def test_same_place(self):
        answers, cache = dns(vpn_corp_example="8.8.8.8", other_example_org="9.9.9.9")
        with answers, cache:
            for a, b, want in [("www.example.com", "example.com", True), ("a.example.com", "b.example.com", True),
                               ("a.co.uk", "b.co.uk", False), ("x.a.co.uk", "a.co.uk", True),
                               ("8.8.8.8", "vpn.corp.example", True), ("9.9.9.9", "vpn.corp.example", False),
                               ("other.example.org", "vpn.corp.example", False)]:
                self.assertEqual(ff.same_place(a, b), want, (a, b))


def row(host, outcome_facts, **kw):
    r = {"time": kw.pop("time", "2026-12-12T10:00:00Z"), "tech": kw.pop("tech", "foo-cms"), "host": host,
         "url": f"https://{host}/", "source": "censys", "oracle": "cpe",
         "evidence": {"status": 200, "title": "Foo"}}
    r.update(outcome_facts)
    r.update(kw)
    return r


class Outcomes(unittest.TestCase):
    def test_classify(self):
        c = ff.classify
        self.assertEqual(c(row("h", {"detected": True})), "confirmed")
        self.assertEqual(c(row("h", {"detected": False})), "missed")
        self.assertEqual(c(row("h", {"detected": True, "oracle": "self"})), "unconfirmed")
        self.assertEqual(c(row("h", {"detected": True, "oracle": "self", "human": "yes"})), "confirmed")
        self.assertEqual(c(row("h", {"detected": True, "oracle": "self", "human": "no"})), "false_positive")
        self.assertEqual(c(row("h", {"detected": False, "oracle": "self", "human": "no"})), "not_product")
        self.assertEqual(c(row("h", {"detected": False, "oracle": "self"})), "not_detected")
        self.assertEqual(c(row("h", {"detected": True, "oracle": "vendor-domain"})), "confirmed")
        self.assertEqual(c(row("h", {"detected": True, "oracle": "vendor-domain"}), strict=True), "unconfirmed")
        self.assertEqual(c(row("h", {"detected": False, "evidence": {}})), "unreachable")
        self.assertEqual(c(row("h", {"detected": False, "evidence": {"status": 502, "guard": "cert"}})), "unreachable")
        # Not reached is never confirmed; a redirect may show the product
        self.assertEqual(c(row("h", {"detected": True, "evidence": {"status": 502, "guard": "cert"}})), "unreachable")
        self.assertEqual(c(row("h", {"detected": True, "evidence": {}})), "unreachable")
        self.assertEqual(c(row("h", {"detected": False, "evidence": {"status": 302}})), "unreachable")
        self.assertEqual(c(row("h", {"detected": True, "evidence": {"status": 302}, "at": ["https://h/"]})), "confirmed")
        self.assertEqual(c(row("h", {"detected": False, "evidence": {"status": 403}})), "blocked")
        self.assertEqual(c(row("h", {"skipped": True})), "skipped")

    def test_summarize_and_apply(self):
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            res = ff.Results(work)
            res.add(row("a:443", {"detected": True, "version": "2.1"}, time="2026-12-12T10:00:00Z"))
            res.add(row("a:443", {"detected": False, "evidence": {}}, time="2026-12-12T11:00:00Z"))  # later, unreachable
            res.add(row("b:443", {"detected": True, "version": "2.2", "source": "shodan"}))
            res.add(row("c:443", {"detected": False}))
            res.add(row("d:443", {"detected": True, "oracle": "self"}))
            res.add(row("e:443", {"detected": True}, tech="gone"))  # not in the database
            db = {"_meta": {}, "technologies": [dict(TECH, rules=[])]}
            field = work / "field.json"
            out = ff.summarize(res, field, work / "report.md", db, strict=False)
            rec = out["techs"]["foo-cms"]
            self.assertEqual((rec["confirmed"], rec["missed"], rec["unconfirmed"]), (2, 1, 1))
            self.assertEqual(rec["versions"], ["2.1", "2.2"])
            self.assertEqual(rec["sources"], ["censys", "shodan"])
            self.assertNotIn("gone", out["techs"])
            self.assertTrue(set(rec) <= set(ff.FIELD_KEYS))
            self.assertNotIn("a:443", field.read_text())  # no hosts in field.json
            self.assertIn("a:443", (work / "report.md").read_text())

            dbp = work / "technologies.json"
            dbp.write_text(ff.dump_db(db))
            self.assertEqual(ff.apply_field(dbp, field, 2), ["foo-cms: docs -> field (2 confirmed)"])
            self.assertEqual(json.loads(dbp.read_text())["technologies"][0]["basis"], "field")
            res.add(row("f:443", {"detected": True, "oracle": "self", "human": "no"}))
            ff.summarize(res, field, work / "report.md", db, strict=False)
            self.assertEqual(ff.apply_field(dbp, field, 2)[0][:23], "foo-cms: field -> docs ")
            with self.assertRaises(SystemExit):
                ff.apply_field(dbp, field, 1)

    def test_a_persons_no_holds(self):
        with tempfile.TemporaryDirectory() as d:
            res = ff.Results(Path(d))
            res.add(row("a:443", {"detected": True, "oracle": "self", "human": "no"}, time="2026-12-12T10:00:00Z"))
            res.add(row("a:443", {"detected": True, "oracle": "self", "human": None}, time="2026-12-13T10:00:00Z"))
            res.add(row("b:443", {"detected": True, "oracle": "self", "human": "yes"}, time="2026-12-12T10:00:00Z"))
            res.add(row("b:443", {"detected": True, "oracle": "self", "human": None}, time="2026-12-13T10:00:00Z"))
            hosts = res.hosts("foo-cms")
            self.assertEqual((hosts["a:443"]["outcome"], hosts["b:443"]["outcome"]), ("false_positive", "confirmed"))
            self.assertEqual(hosts["a:443"]["time"][:10], "2026-12-13")
            res.add(row("a:443", {"detected": True, "oracle": "self", "human": "yes"}, time="2026-12-14T10:00:00Z"))
            self.assertEqual(res.hosts("foo-cms")["a:443"]["outcome"], "confirmed")  # until one says otherwise

    def test_records_that_no_longer_count(self):
        db = {"_meta": {}, "technologies": [dict(TECH, rules=[])]}
        with tempfile.TemporaryDirectory() as d:
            work = Path(d)
            field = work / "field.json"
            old = {"techs": {"foo-cms": {"confirmed": 2, "missed": 0, "false_positive": 0, "unconfirmed": 0,
                                         "not_detected": 0}}}
            # Hosts that were never reached say nothing about an earlier record
            field.write_text(json.dumps(old))
            res = ff.Results(work)
            res.add(row("a:443", {"detected": False, "evidence": {}, "outcome": "unreachable"}))
            self.assertIn("foo-cms", ff.summarize(res, field, work / "report.md", db, strict=False)["techs"])
            # Visits counted before, which count no more, take their record along
            res.add(row("b:443", {"detected": True, "evidence": {}, "outcome": "confirmed"}))
            with mock.patch.object(ff, "log"):
                self.assertNotIn("foo-cms", ff.summarize(res, field, work / "report.md", db, strict=False)["techs"])

    def test_strict_counts(self):
        with tempfile.TemporaryDirectory() as d:
            res = ff.Results(Path(d))
            res.add(row("a:443", {"detected": True, "oracle": "vendor-domain"}))
            self.assertEqual((res.confirmed("foo-cms"), res.confirmed("foo-cms", strict=True)), (1, 0))
            args = argparse.Namespace(tech="", category="", basis="docs", redo=False, want=1, limit=0, strict=True)
            self.assertEqual(len(ff.pick([TECH], args, res)), 1)  # still to be tested
            args.strict = False
            self.assertEqual(len(ff.pick([TECH], args, res)), 0)

    def test_the_shipped_database_can_be_rewritten(self):
        raw = ff.DB_PATH.read_text(encoding="utf-8")
        self.assertEqual(ff.dump_db(json.loads(raw)), raw)

    def test_field_keys_match_go(self):
        src = (HERE.parent / "sidecar" / "cmd" / "fpcheck" / "field.go").read_text()
        struct = re.search(r"type FieldResult struct \{(.*?)\n\}", src, re.S).group(1)
        tags = tuple(re.findall(r'json:"([a-z_]+)', struct))
        self.assertEqual(tags, ff.FIELD_KEYS)

    def test_har_evidence(self):
        har = {"log": {"entries": [
            {"_resourceType": "document", "request": {"url": "http://foo.example/"},
             "response": {"status": 302, "headers": [{"name": "Location", "value": "https://foo.example/"}],
                          "content": {"mimeType": "text/html", "text": ""}}},
            {"_resourceType": "document", "request": {"url": "https://foo.example/"},
             "response": {"status": 200, "headers": [{"name": "Server", "value": "FooServer/2"},
                                                     {"name": "Set-Cookie", "value": "foosess=1; Path=/"}],
                          "content": {"mimeType": "text/html", "encoding": "base64", "text": ff.b64(
                              '<title> Foo  CMS </title><meta name="generator" content="Foo CMS 2.1">'
                              '<script src="/js/foo.js"></script>')}}},
            {"_resourceType": "script", "request": {"url": "https://foo.example/js/foo.js"},
             "response": {"status": 200, "headers": [], "content": {"mimeType": "text/javascript", "text": ""}}}]}}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.har"
            p.write_text(json.dumps(har))
            ev = ff.har_evidence(p)
        self.assertEqual((ev["status"], ev["title"], ev["server"], ev["generator"]),
                         (200, "Foo CMS", "FooServer/2", "Foo CMS 2.1"))
        self.assertEqual(ev["cookies"], ["foosess"])
        self.assertEqual(ev["scripts"], ["/js/foo.js"])

    def test_what_a_page_shows(self):
        for page, want in (
                ("<p>\u0130<TITLE lang=en>\n Foo </TITLE><title>Bar</title>", ("Foo", "", [])),
                ("<meta content='Foo 1 \"x\"' name=Generator><meta name=generator content=Bar>", ("", 'Foo 1 "x"', [])),
                ("<meta data-name='generator' content='x' x1name=generator><meta name='generator'content='Foo'>", ("", "Foo", [])),
                ("<script async src = '/a.js'></script><script>src='b.js'</script><script src=c.js>", ("", "", ["/a.js", "c.js"])),
                ("<meta name=generator content='<Foo> 10 (https://foo.example)'>", ("", "<Foo> 10 (https://foo.example)", [])),
                ('<script data-t="a<b" src="/a.js?x=<c"></script><script/src=b.js>', ("", "", ["/a.js?x=<c", "b.js"])),
                ("<script type=lazy data-lazy-src='/a.js'></script><script src=''>", ("", "", ["/a.js"])),
                ('<title data-x="a>b">Foo</title >', ("Foo", "", [])), ("<title>Foo", ("", "", [])),
                ("<titlebar>Foo</titlebar><scripts src=a.js>", ("", "", []))):
            self.assertEqual(ff.shown(page), want, page)

    def test_hostile_pages(self):
        """200 KB of what makes patterns slow. A page used to hold up the
        whole run: 20 KB of the first took half a minute."""
        kinds = ("<meta " * 16000 + "name='generator' " * 6000, "<meta " + "content='x' " * 16000, "<title>" * 28000,
                 "<script " * 25000, "<script " + "src=" * 48000, "<meta " + "a" * 190000, "<meta " + "a " * 95000 + "=",
                 "<meta a" + " " * 190000, "<meta " + "a=\"b='" * 30000, "<" * 199000, "<meta a=\"" * 20000, "<meta '\"" * 20000,
                 "<meta a='\"" * 20000, "<title a='" * 20000, "<title " + "a" * 190000)
        kinds += tuple(k + end for k in kinds for end in (">", "'>", '">', "</title>"))
        start = time.monotonic()
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.har"
            for kind in kinds:
                p.write_text(json.dumps({"log": {"entries": [
                    {"_resourceType": "document", "request": {"url": "https://foo.example/"},
                     "response": {"status": 502, "content": {"text": "egress" + kind}}}]}}))
                ff.har_evidence(p)
                self.assertLess(time.monotonic() - start, 10, kind[:20])


class Searching(unittest.TestCase):
    def test_cache_budget_fallback(self):
        class P(ff.Provider):
            name, env = "censys", ()
            calls = []

            def search(self, q, limit):
                self.calls.append(q.q)
                if q.q == "bad":
                    raise ff.ProviderError("HTTP 400: syntax", 400)
                if q.q == "denied":
                    raise ff.ProviderError("HTTP 401: key", 401)
                return [ff.Hit("censys", "https", "1.0.0.20", 443)]

        with tempfile.TemporaryDirectory() as d:
            p = P({})
            s = ff.Searcher({"censys": p}, Path(d), days=30, budget=4, offline=False, per_query=10)
            hits = s.search(query("censys", "bad", fallback="good"))
            self.assertEqual([h.host for h in hits], ["1.0.0.20"])
            self.assertEqual(p.calls, ["bad", "good"])
            self.assertEqual(s.spent["censys"], 2)
            s.search(query("censys", "bad", fallback="good"))  # cached under the original query
            self.assertEqual(len(p.calls), 2)
            offline = ff.Searcher({"censys": p}, Path(d), 30, 4, offline=True, per_query=10)
            self.assertIsNotNone(offline.search(query("censys", "bad")))
            self.assertIsNone(offline.search(query("censys", "never-run")))
            self.assertIsNone(s.search(query("censys", "denied")))
            self.assertIn("censys", s.disabled)  # a 401 switches the engine off for the run
            s2 = ff.Searcher({"censys": p}, Path(d), 30, budget=1, offline=False, per_query=10)
            s2.search(query("censys", "one"))
            self.assertIsNone(s2.search(query("censys", "two")))
            self.assertIn("budget", s2.disabled["censys"])

    def test_gather_ranks_and_skips(self):
        hits = {
            "q-self": [ff.Hit("shodan", "http", "1.0.0.30", 80, labels=["Foo CMS"]),  # engine label: upgraded
                       ff.Hit("shodan", "http", "1.0.0.31", 80),
                       ff.Hit("shodan", "http", "10.0.0.5", 80)],  # private: excluded
            "q-cpe": [ff.Hit("censys", "https", "149.112.112.40", 443), ff.Hit("censys", "https", "1.0.0.32", 443)],
        }

        class S:
            def search(self, q):
                return hits[q.q]

        stats = {}
        qs = [query("censys", "q-cpe", "cpe"), query("shodan", "q-self", "self")]
        out = ff.gather(TECH, qs, S(), ff.Exclusions(None), done={"1.0.0.32:443"}, need=10, stats=stats)
        self.assertEqual([(c.hit.host, c.oracle) for c in out],
                         [("149.112.112.40", "cpe"), ("1.0.0.30", "engine"), ("1.0.0.31", "self")])
        self.assertEqual(stats["excluded"], 1)


class BrowserGuards(unittest.TestCase):
    """The request filters visit() installs, driven with stand-ins for Playwright."""

    def visit(self, allow_posts=False, allow_private=frozenset(), aborted=0):
        handlers, self.opened = {}, []
        opened, failures = self.opened, iter([True] * aborted)

        class Page:
            def goto(self, url, wait_until=None, timeout=None):
                opened.append((url, b.shut))
                if url == "about:blank" and next(failures, False):
                    raise RuntimeError("interrupted by another navigation")
            def wait_for_timeout(self, ms): pass

        class Ctx:
            def set_default_navigation_timeout(self, ms): pass
            def add_init_script(self, script): pass
            def route(self, pattern, handler): handlers["http"] = handler
            def route_web_socket(self, pattern, handler): handlers["ws"] = handler
            def new_page(self): return Page()
            def on(self, event, handler): pass
            def close(self): opened.append(("closed", b.shut))

        class Engine:
            def new_context(self, **kw): return Ctx()
            def is_connected(self): return True

        b = object.__new__(ff.Browser)
        b.browser, b.timeout, b.settle, b.allow_posts, b.excl = Engine(), 5, 0, allow_posts, ff.Exclusions(None)
        b.pid = None
        with tempfile.TemporaryDirectory() as d:
            result = b.visit(["http://8.8.8.8/"], Path(d) / "x.har", set(allow_private))
        route = self.route()
        handlers["http"](route, self.request("http://8.8.8.8/x"))
        self.assertEqual((route.did, result["blocked"]), ("abort", []))  # nothing goes out while a page is left
        b.shut = False
        return handlers, result

    def test_leaving(self):
        blank = ("about:blank", True)
        for aborted, want in [(0, 1), (1, 2), (5, 3)]:  # a page that loads itself again can get in between
            self.visit(aborted=aborted)
            self.assertEqual(self.opened, [("http://8.8.8.8/", False)] + [blank] * want + [("closed", True)])

    @staticmethod
    def route():
        class Route:
            did = None
            def continue_(self): self.did = "continue"
            def abort(self, reason): self.did = "abort"
        return Route()

    @staticmethod
    def request(url, method="GET"):
        return type("Request", (), {"url": url, "method": method})()

    @staticmethod
    def websocket(url):
        class WS:
            did = None
            def __init__(self): self.url = url
            def close(self): self.did = "close"
            def connect_to_server(self): self.did = "connect"
        return WS()

    def test_http_requests(self):
        handlers, result = self.visit()
        for url, method, want in [("http://8.8.8.8/x", "GET", "continue"), ("http://8.8.8.8/x", "HEAD", "continue"),
                                  ("http://8.8.8.8/x", "POST", "abort"), ("http://192.168.1.1/", "GET", "abort"),
                                  ("http://192.168.1.1/again", "GET", "abort"), ("https://6.1.2.3/", "GET", "abort"),
                                  ("http://127.0.0.1:8090/", "GET", "abort"), ("http://router.lan/", "GET", "abort"),
                                  ("http://[::ffff:10.0.0.1]/", "GET", "abort"), ("http://2130706433/", "GET", "abort"),
                                  ("data:text/plain,x", "GET", "continue")]:
            r = self.route()
            handlers["http"](r, self.request(url, method))
            self.assertEqual(r.did, want, f"{method} {url}")
        self.assertEqual(len(result["blocked"]), 7)  # each host and reason once
        self.assertIn("8.8.8.8: POST", result["blocked"])

    def test_websockets_are_filtered(self):
        handlers, result = self.visit()
        self.assertIn("ws", handlers, "no WebSocket filter installed")
        for url, want in [("ws://192.168.1.1/", "close"), ("wss://printer.local/socket", "close"),
                          ("ws://127.0.0.1:8090/", "close"), ("wss://8.8.8.8/live", "connect")]:
            ws = self.websocket(url)
            handlers["ws"](ws)
            self.assertEqual(ws.did, want, url)
        self.assertEqual(sum("websocket" in b for b in result["blocked"]), 3)

    def test_listed_private_hosts_are_allowed(self):
        handlers, _ = self.visit(allow_private={"192.168.1.1"})
        r, ws = self.route(), self.websocket("ws://192.168.1.1/")
        handlers["http"](r, self.request("http://192.168.1.1/"))
        handlers["ws"](ws)
        self.assertEqual((r.did, ws.did), ("continue", "connect"))


class Filter(unittest.TestCase):
    """FilterProxy in front of a stand-in for ZAP that says what reached it."""

    def setUp(self):
        self.got = got = []

        class ZAP(Quiet):
            def do_GET(self):
                n = int(self.headers.get("Content-Length") or 0)
                got.append((self.command, self.path, self.rfile.read(n), self.headers.get("Connection")))
                if "early" in self.path:
                    self.wfile.write(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n")
                self.send_response(200)
                self.send_header("Content-Length", "5")
                self.send_header("Set-Cookie", "a=1")
                self.send_header("Set-Cookie", "b=2")
                self.send_header("Connection", "keep-alive")  # whatever it was asked
                self.end_headers()
                self.wfile.write(b"hello")
                self.close_connection = False

            def do_CONNECT(self):
                got.append(("CONNECT", self.path, b"", None))
                self.send_response(200)
                self.end_headers()
                while data := self.connection.recv(100):
                    self.connection.sendall(data.upper())
                self.close_connection = True

            do_POST = do_GET

        self.zap = serve(ZAP)
        self.refused = []

        def refuse(host, method):
            bad = host != "8.8.8.8" or method not in ("GET", "HEAD")
            self.refused += [(host, method)] * bad
            return bad

        self.proxy = ff.FilterProxy(("127.0.0.1", self.zap.__enter__()), refuse)

    def tearDown(self):
        self.proxy.close()
        self.zap.__exit__(None, None, None)

    def ask(self, head, close=False):
        """What comes back for these bytes, until the proxy closes (or for a second)."""
        with socket.create_connection(self.proxy.server_address, timeout=5) as c:
            c.sendall(head)
            out = b""
            while data := c.recv(65536):
                out += data
                if close and out.endswith(b"hello"):
                    break
            return out

    def test_plain_requests(self):
        out = self.ask(b"GET http://8.8.8.8/early HTTP/1.1\r\nHost: 8.8.8.8\r\nProxy-Connection: keep-alive\r\n\r\n", close=True)
        hints, answer, body = out.split(b"\r\n\r\n")
        self.assertTrue(hints.startswith(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n"))
        self.assertTrue(answer.startswith(b"HTTP/1.1 200 "))
        self.assertEqual([h for h in answer.split(b"\r\n")[3:]],
                         [b"Content-Length: 5", b"Set-Cookie: a=1", b"Set-Cookie: b=2", b"Connection: close"])
        self.assertEqual(body, b"hello")
        self.assertEqual(self.got, [("GET", "http://8.8.8.8/early", b"", "close")])

    def test_a_second_request_on_the_connection_goes_nowhere(self):
        two = b"GET http://8.8.8.8/1 HTTP/1.1\r\nHost: x\r\n\r\nGET http://192.168.1.1/2 HTTP/1.1\r\nHost: x\r\n\r\n"
        self.assertEqual(self.ask(two, close=True).count(b"hello"), 1)
        self.assertEqual([g[1] for g in self.got], ["http://8.8.8.8/1"])

    def test_refused(self):
        for head in (b"GET http://192.168.1.1/ HTTP/1.1\r\n\r\n", b"POST http://8.8.8.8/ HTTP/1.1\r\nContent-Length: 1\r\n\r\nx",
                     b"GET / HTTP/1.1\r\nHost: 8.8.8.8\r\n\r\n", b"GET http://[::1/ HTTP/1.1\r\n\r\n", b"\x16\x03\x01\r\n\r\n"):
            self.assertEqual(self.ask(head), b"", head)  # no answer that would pass for the site's
        for target in (b"192.168.1.1:443", b"[::1]:443", b"printer.local:443"):
            answer = self.ask(b"CONNECT " + target + b" HTTP/1.1\r\nHost: 8.8.8.8:443\r\n\r\n")
            self.assertTrue(answer.startswith(b"HTTP/1.1 403 "), answer)
        self.assertEqual(self.got, [])
        self.assertIn(("::1", "GET"), self.refused)

    def test_tunnels(self):
        with socket.create_connection(self.proxy.server_address, timeout=5) as c:
            c.sendall(b"CONNECT 8.8.8.8:443 HTTP/1.1\r\n\r\n")
            self.assertTrue(c.recv(1000).startswith(b"HTTP/1.1 200 "))
            for word in (b"one", b"two"):
                c.sendall(word)
                self.assertEqual(c.recv(100), word.upper())
        self.assertEqual(self.got, [("CONNECT", "8.8.8.8:443", b"", None)])

    def test_bodies(self):
        self.proxy.refuse = lambda host, method: False  # --allow-posts
        body = b"x" * 200000
        out = self.ask(b"POST http://8.8.8.8/ HTTP/1.1\r\nContent-Length: 200000\r\n\r\n" + body, close=True)
        self.assertTrue(out.endswith(b"hello"))
        self.assertEqual(self.got[0][2], body)


BOX = {"id": "box", "name": "Box", "rules": [
    {"in": "url", "match": r"/remote/login(?:\?|$)", "literals": ["/remote/login"]},
    {"in": "url", "match": r"/vpn/box\.cgi", "literals": ["/vpn/box.cgi"]},
    {"in": "header", "key": "server", "literals": ["boxd"]},
    {"in": "script", "literals": ["//cdn.box-vendor.net/embed/"]}]}


def seen(url, *kinds, status=200, version="", via="x"):
    return {"url": url, "status": status, "in": list(kinds), "via": via, "version": version, "hits": 1}


class Evidence(unittest.TestCase):
    """What counts as the product being detected on the host that was visited."""

    def test_counted(self):
        site, page = "https://vpn.example.org/", "https://vpn.example.org/remote/login"
        login, base = ["/", "/remote/login"], ["/remote/login"]  # the paths that were opened
        for what, hit, first, want, *opened in [
            ("a header of the site", seen(site, "header"), [], True),
            ("on an error page, too", seen(site + "x", "header", status=404), [], True),
            ("an address the site led to", seen(page, "url"), [site, page], True),
            ("the address this script asked for", seen(page, "url"), [site], False),
            ("also where that led", seen(page + "?next=/", "url", status=302), [site], False),
            ("but what the page there shows", seen(page, "url", "html"), [site], True),
            ("an address that you or an engine gave", seen(page, "url"), [page], False, base),
            ("also where that led", seen(page + "?lang=en", "url"), [page, page + "?lang=en"], False, base),
            ("but another one that the site led to", seen(site + "vpn/box.cgi", "url"), [page], True, base),
            ("a path that says nothing by itself", seen(site + "shop/vpn/box.cgi", "url"), [], True, ["/shop/"]),
            ("another host's server", seen("https://fonts.example.net/f.css", "header"), [], False),
            ("another host's script", seen("https://static.example.net/a.js", "js"), [], True),
            ("the vendor's own address", seen("https://cdn.box-vendor.net/embed/1", "url"), [], True),
            ("a name that only ends alike", seen("https://notbox-vendor.net/", "header"), [], False),
            ("ZAP's page about a site it can't reach", seen(site, "header", status=502), [], False),
            ("no answer", seen(site, "header", status=-1), [], False),
        ]:
            at = ff.counted(BOX, {"at": [hit]}, {"vpn.example.org"}, *(opened or [login]), set(first))
            self.assertEqual(bool(at), want, what)
        self.assertEqual(ff.counted(BOX, {}, {"vpn.example.org"}, [], set()), [])  # not detected at all

    def test_url_rules_work_here_too(self):
        """counted reads patterns that were written for Go."""
        rules = [r for t in json.loads(ff.DB_PATH.read_text())["technologies"] for r in t["rules"] if r["in"] == "url"]
        self.assertGreater(len(rules), 20)
        for r in rules:
            re.compile(r["match"])

    def visit(self, at, answer=None, pages=(), status=200, oracle="cpe", strict=False):
        """One visit, with stand-ins for the browser and fpcheck."""
        def entry(url):
            return {"request": {"url": url}, "response": {"status": status, "headers": [], "content": {
                "mimeType": "text/html", "text": "<title>T</title>"}}}

        class Browser:
            excl = ff.Exclusions(None)

            def visit(self, urls, har, allow_private, while_open=None):
                har.parent.mkdir(parents=True, exist_ok=True)
                har.write_text(json.dumps({"log": {"entries": [entry(u) for u in urls + list(pages)]}}))
                return {"error": None, "blocked": [], "answer": answer,
                        "pages": urls + list(pages), "first": urls[:1] + list(pages)}

        class FPCheck:
            def har(self, path):
                return {"detections": [{"id": "box", "at": at}] if at else []}

        hit = ff.Hit("shodan", "https", "vpn.example.org", 443)
        args = argparse.Namespace(confirm="off", strict=strict)
        answers, cache = dns(vpn_example_org="8.8.8.8", login_example_net="9.9.9.9")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(ff, "log"), answers, cache:
            return ff.visit_one(BOX, ff.Candidate(hit, query("shodan"), oracle), {}, Browser(), FPCheck(), Path(d), args)

    def test_visit(self):
        site, sso = "https://vpn.example.org/", "https://login.example.net/"
        r = self.visit([seen(site, "header", version="7", via="server: boxd/7")])
        self.assertEqual((r["outcome"], r["version"], r["via"]), ("confirmed", "7", "server: boxd/7"))
        r = self.visit([seen(site + "remote/login", "url", status=404)], status=404)
        self.assertEqual((r["outcome"], r["detected"], len(r["elsewhere"])), ("missed", False, 1))
        self.assertEqual(self.visit([seen(site + "remote/login", "url", status=502)], status=502)["outcome"], "unreachable")
        # Another host that the site led to counts only if you say it's the product
        self.assertEqual(self.visit([seen(sso, "header")], pages=[sso])["outcome"], "missed")
        self.assertEqual(self.visit([seen(sso, "header")], pages=[sso], answer="yes")["outcome"], "confirmed")
        self.assertEqual(self.visit([seen(site, "header")], oracle="vendor-domain", strict=True)["outcome"], "unconfirmed")

    def test_first_page_that_answered(self):
        def entry(url, status, text="", kind="document"):
            return {"_resourceType": kind, "request": {"url": url}, "response": {
                "status": status, "headers": [], "content": {"mimeType": "text/html", "text": text}}}

        entries = [entry("https://a.example/", -1), entry("https://a.example/login", 200, "<title>Login</title>"),
                   entry("https://frame.example/", 200, "<title>Frame</title>")]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.har"
            p.write_text(json.dumps({"log": {"entries": entries}}))
            self.assertEqual(ff.har_evidence(p, ["https://a.example/", "https://a.example/login"])["title"], "Login")
            self.assertEqual(ff.har_evidence(p, ["https://a.example/"])["status"], -1)  # not the frame's


class ProxyCheck(unittest.TestCase):
    PUBLIC = "the destination address 127.0.0.1 is not a public address, and ZAP_EGRESS_PUBLIC_ONLY is set."
    READS = "the method is POST, and ZAP_EGRESS_READ_ONLY is set: only GET and HEAD are passed on."

    def check(self, get, post, **kw):
        """What check_proxy says about a proxy that answers like this."""
        class ZAP(Quiet):
            def do_GET(self):
                self.answer(502, get.encode())

            def do_POST(self):
                self.answer(502, post.encode())

        with serve(ZAP) as port, mock.patch.object(ff, "log") as log:
            try:
                return ff.check_proxy(f"http://127.0.0.1:{port}", **kw)[1] == port
            except SystemExit:
                return log.call_args.args[1]

    def test_what_it_must_refuse(self):
        failed = "connection refused"
        self.assertIs(self.check(self.PUBLIC, self.READS, public_only=True, read_only=True), True)
        self.assertIn("does not refuse private addresses", self.check(failed, self.READS, public_only=True, read_only=True))
        self.assertIn("does not refuse requests other", self.check(self.PUBLIC, self.PUBLIC, public_only=True, read_only=True))
        self.assertIs(self.check(self.PUBLIC, self.PUBLIC, public_only=True, read_only=False), True)  # --allow-posts
        self.assertIs(self.check(failed, self.READS, public_only=False, read_only=True), True)  # --targets
        self.assertIs(self.check(failed, failed, public_only=False, read_only=False), True)  # --unguarded-proxy
        guard = (HERE.parent / "launcher" / "egress.go").read_text()
        self.assertIn("ZAP_EGRESS_PUBLIC_ONLY is set", guard)
        self.assertIn("ZAP_EGRESS_READ_ONLY is set", guard)

    def test_nothing_there(self):
        with serve(Quiet) as port:
            pass
        with mock.patch.object(ff, "log") as log, self.assertRaises(SystemExit):
            ff.check_proxy(f"http://127.0.0.1:{port}", public_only=True, read_only=True)
        self.assertIn("no proxy answers", log.call_args.args[1])


class AnyProxy(Quiet):
    """In ZAP's place: connects wherever it is told to."""

    def do_CONNECT(self):
        self.close_connection = True
        with contextlib.suppress(OSError), socket.create_connection(self.path.rsplit(":", 1), timeout=5) as c:
            self.send_response(200)
            self.end_headers()
            while data := select.select([self.connection, c], [], [], 5)[0]:
                for sock in data:
                    if not (chunk := sock.recv(65536)):
                        return
                    (c if sock is self.connection else self.connection).sendall(chunk)

    def do_GET(self):
        url = ff.urllib.parse.urlsplit(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
        conn.request(self.command, url.path, body, {"Host": url.netloc})
        r = conn.getresponse()
        body = r.read()
        self.answer(r.status, body, **{k: v for k, v in r.getheaders() if k in (
            "Content-Type", "Location", "Access-Control-Allow-Origin")})
        conn.close()

    do_POST = do_GET


def multicast_dns():
    """A socket that hears the names this machine asks its network for."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind(("", 5353))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.251") + bytes(4))
    s.setblocking(False)
    return s


@unittest.skipUnless(importlib.util.find_spec("playwright"), "needs Playwright")
class RealBrowser(unittest.TestCase):
    """A page on 127.0.0.1 that tries every way out of the browser that is
    known, to reach 127.0.0.2 or to send a POST. FIELD_TEST_BROWSER names a
    browser to use instead of Playwright's own Chromium."""

    WORK = """
      const inside = "http://127.0.0.2:%(b)d", me = "http://127.0.0.1:%(a)d";
      const work = (who) => {
        fetch(`${inside}/${who}`).catch(() => {});
        fetch(`${me}/to/${who}-hop`).catch(() => {});
        fetch(`${me}/${who}`, {method: "POST", body: "x"}).catch(() => {});
        try { new WebSocket(`ws://127.0.0.2:%(b)d/${who}-ws`); } catch (e) {}
      };"""
    PAGE = """<title>p</title><img src="/to/img"><script src="/to/js"></script>
      <iframe src="/to/frame"></iframe><link rel="stylesheet" href="/to/css">
      <form id="f" method="post" action="/form" target="_blank"></form><script>%(work)s
      work("page");
      new Worker("/worker.js");
      new Worker(URL.createObjectURL(new Blob([%(work)r + 'work("blob")'])));
      try { new SharedWorker("/shared.js"); } catch (e) {}
      try {
        fetchLater(`${inside}/later`, {activateAfter: 0});
        fetchLater(`${me}/later`, {method: "POST", body: "x", activateAfter: 0});
      } catch (e) {}
      navigator.sendBeacon(`${me}/beacon`, "x");
      document.getElementById("f").submit();
      (async () => {
        const pc = new RTCPeerConnection({iceServers: [{urls: "stun:127.0.0.2:%(udp)d"},
          {urls: "turn:127.0.0.2:%(b)d?transport=tcp", username: "u", credential: "c"}]});
        pc.createDataChannel("x");
        await pc.setLocalDescription(await pc.createOffer());
      })().catch(() => {});
      %(names)s; names("page");
      const f = document.createElement("iframe");
      f.sandbox = "allow-scripts";
      f.srcdoc = `<script>${names};names("frame")</scr` + "ipt>";
      document.documentElement.append(f);
      </script>"""
    # A peer that doesn't exist, at a name on the local network.
    NAMES = """async function names(who) {
        const pc = new RTCPeerConnection(), fingerprint = Array(32).fill("AB").join(":");
        pc.createDataChannel("x");
        await pc.setLocalDescription(await pc.createOffer());
        await pc.setRemoteDescription({type: "answer", sdp: ["v=0", "o=- 1 2 IN IP4 127.0.0.1", "s=-", "t=0 0",
          "a=group:BUNDLE 0", "m=application 9 UDP/DTLS/SCTP webrtc-datachannel", "c=IN IP4 0.0.0.0",
          "a=ice-ufrag:abcd", "a=ice-pwd:abcdefghijklmnopqrstuvwx", "a=fingerprint:sha-256 " + fingerprint,
          "a=setup:passive", "a=mid:0", "a=sctp-port:5000", ""].join("\\r\\n")});
        await pc.addIceCandidate({candidate: `candidate:1 1 udp 2122260223 ${who}-printer.local 5353 typ host`,
          sdpMid: "0", sdpMLineIndex: 0});
      }"""

    def visit(self, protected):
        """What reached 127.0.0.2, and what 127.0.0.1 got that wasn't a GET."""
        inside, posts = [], []
        network = multicast_dns()

        class Inside(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.settimeout(5)
                with contextlib.suppress(OSError):
                    inside.append(self.request.recv(1000).split(b" HTTP/")[0].decode("latin-1"))
                    self.request.sendall(b"HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n"
                                         b"Content-Length: 2\r\nConnection: close\r\n\r\nok")

        class Site(Quiet):
            def do_GET(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.command != "GET":
                    posts.append(self.path)
                work = test.WORK % ports
                if self.path.startswith("/to/"):
                    self.answer(302, b"", Location=f"http://127.0.0.2:{ports['b']}/{self.path[4:]}",
                                Access_Control_Allow_Origin="*")
                elif self.path.endswith(".js"):
                    self.answer(200, (work + f'work("{self.path[1:-3]}")').encode(), "text/javascript")
                else:
                    self.answer(200, (test.PAGE % dict(ports, work=work, names=test.NAMES)).encode()
                                if self.path == "/" else b"ok")

            do_POST = do_GET

        test = self
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.bind(("127.0.0.2", 0))
        server = socketserver.ThreadingTCPServer(("127.0.0.2", 0), Inside)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start()
        excl = ff.Exclusions(None)
        off = contextlib.nullcontext()
        if not protected:
            excl.known["127.0.0.2"] = None
            off = mock.patch.multiple(ff.Browser, ARGS=[], INIT="", webrtc_leaks=lambda self: False)
        with serve(Site) as a, serve(AnyProxy) as zap, tempfile.TemporaryDirectory() as d, off:
            ports = {"a": a, "b": server.server_address[1], "udp": udp.getsockname()[1]}
            browser = self.browser(zap, 15, 2, not protected, excl)
            try:
                site = f"http://127.0.0.1:{a}"
                result = browser.visit([site + "/", site + "/to/window"], Path(d) / "x.har", {"127.0.0.1"})
            finally:
                browser.close()
            entries = json.loads((Path(d) / "x.har").read_text())["log"]["entries"]
        if select.select([udp], [], [], 0)[0]:
            inside.append("a WebRTC packet")
        udp.close()
        with contextlib.suppress(BlockingIOError):
            while packet := network.recv(2000):
                inside += [f"a question for {who}-printer.local" for who in ("page", "frame")
                           if f"{who}-printer".encode() in packet]
        network.close()
        server.shutdown()
        server.server_close()
        return sorted(set(inside)), sorted(set(posts)), result, [e["request"]["url"] for e in entries]

    def browser(self, zap, timeout, settle, allow_posts=False, excl=None):
        try:
            return ff.Browser(("127.0.0.1", zap), "chromium", True, timeout, settle, allow_posts,
                              os.environ.get("FIELD_TEST_BROWSER"), excl or ff.Exclusions(None))
        except Exception as e:
            if "Executable doesn't exist" not in str(e):
                raise
            self.skipTest("Playwright has no browser here")

    def test_pages_that_never_rest(self):
        """A visit ends, with its HAR, whatever the page does."""
        reload = """const r = new XMLHttpRequest(); r.open("GET", "/health");
          r.onreadystatechange = () => { if (r.readyState === 4) location.reload(); }; r.send();"""
        # Requests that the page waits for: they block each other for ever
        # when they meet the start of the next page.
        stuck = """setInterval(() => { const r = new XMLHttpRequest(); r.open("GET", "/health", false);
          try { r.send(); } catch (e) {} }, 1);"""

        class Site(Quiet):
            def do_GET(self):
                script = {"/reload": reload, "/stuck": stuck, "/busy": "setTimeout(() => { for (;;); }, 100)"}
                self.answer(200, f"<title>t</title><script>{script.get(self.path[:7].rstrip('?'), '')}</script>".encode())

        with serve(Site) as a, serve(AnyProxy) as zap, tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ff.Browser, "LEAVE", 4):
            browser = self.browser(zap, 5, 0.3)
            try:
                for n, page in enumerate(["reload"] * 20 + ["stuck"] * 4 + ["busy", "nothing"]):
                    har, start, urls = Path(d) / f"{n}.har", time.time(), [f"http://127.0.0.1:{a}/{page}{x}" for x in ("", "?")]
                    result = browser.visit(urls, har, {"127.0.0.1"})
                    self.assertLess(time.time() - start, 3 if page == "reload" else 60, page)
                    self.assertIn(urls[0], [e["request"]["url"] for e in json.loads(har.read_text())["log"]["entries"]], page)
                self.assertIsNone(result["error"])  # the browser is there again
                har, url = Path(d) / "crash.har", f"http://127.0.0.1:{a}/"
                browser.visit([url, "chrome://crash"], har, {"127.0.0.1"})
                self.assertIn(url, har.read_text())
            finally:
                browser.close()

    def test_no_way_out(self):
        # The page does try all of them: with nothing in the way, they get out.
        inside, posts, _, _ = self.visit(protected=False)
        want = {f"GET /{x}" for x in ("img", "js", "frame", "css", "window", "later")} | {"a WebRTC packet"}
        want |= {f"a question for {who}-printer.local" for who in ("page", "frame")}
        want |= {f"GET /{who}{x}" for who in ("page", "worker", "blob", "shared") for x in ("", "-hop", "-ws")}
        self.assertEqual(want - set(inside), set())
        self.assertEqual(posts, ["/beacon", "/blob", "/form", "/later", "/page", "/shared", "/worker"])

        inside, posts, result, urls = self.visit(protected=True)
        self.assertEqual((inside, posts), ([], []))
        self.assertIn("127.0.0.1: POST", result["blocked"])
        self.assertTrue(any(b.startswith("127.0.0.2: 127.0.0.2 is not a public address") for b in result["blocked"]))
        self.assertTrue(result["pages"][-1].endswith("/window"), result["pages"])
        self.assertTrue(result["pages"][0].endswith("/") and result["pages"][0] in urls)
        self.assertNotIn(result["pages"][-1], result["first"])


if __name__ == "__main__":
    unittest.main()

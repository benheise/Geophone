"""Tests for fingerprint-field.py: python3 -m unittest discover -s scripts -p 'test_*.py'

The search engines are mocked with responses shaped like their documented
output; nothing here touches the network.
"""

import importlib.util
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ff", HERE / "fingerprint-field.py")
ff = importlib.util.module_from_spec(spec)
sys.modules["ff"] = ff  # dataclasses look the module up while it loads
spec.loader.exec_module(ff)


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
            self.assertIsNone(ex.why(hit(host="10.1.2.3"), listed=True))
            self.assertIn("honeypot", ex.why(hit(honeypot=True)))
            self.assertIn("organization", ex.why(hit(org="Ministry of Examples")))
            self.assertIn("excluded domain", ex.why(hit(host="a.b.example.net")))
            self.assertIn("149.112.112.0/24", ex.why(hit(host="149.112.112.7")))
            loose = ff.Exclusions(None, include_gov=True, org="")
            self.assertIsNone(loose.why(hit(host="portal.agency.gov")))
            self.assertIsNone(loose.why(hit(host="214.1.2.3")))

    def test_public_host(self):
        self.assertFalse(ff.public_host("127.0.0.1"))
        self.assertFalse(ff.public_host("192.168.1.1"))
        self.assertFalse(ff.public_host("localhost"))
        self.assertFalse(ff.public_host("printer.local"))
        self.assertTrue(ff.public_host("8.8.8.8"))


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

    def visit(self, allow_posts=False, allow_private=frozenset()):
        handlers = {}

        class Page:
            def goto(self, url, wait_until=None): pass
            def wait_for_timeout(self, ms): pass
            def title(self): return "t"

        class Ctx:
            def set_default_navigation_timeout(self, ms): pass
            def route(self, pattern, handler): handlers["http"] = handler
            def route_web_socket(self, pattern, handler): handlers["ws"] = handler
            def new_page(self): return Page()
            def on(self, event, handler): pass
            def close(self): pass

        class Engine:
            def new_context(self, **kw): return Ctx()

        b = object.__new__(ff.Browser)
        b.browser, b.timeout, b.settle, b.allow_posts = Engine(), 5, 0, allow_posts
        with tempfile.TemporaryDirectory() as d:
            result = b.visit(["http://8.8.8.8/"], Path(d) / "x.har", set(allow_private))
        return handlers, result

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
                                  ("http://127.0.0.1:8090/", "GET", "abort"), ("http://router.lan/", "GET", "abort"),
                                  ("http://[::ffff:10.0.0.1]/", "GET", "abort"), ("http://2130706433/", "GET", "abort"),
                                  ("data:text/plain,x", "GET", "continue")]:
            r = self.route()
            handlers["http"](r, self.request(url, method))
            self.assertEqual(r.did, want, f"{method} {url}")
        self.assertEqual(len(result["blocked"]), 6)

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


if __name__ == "__main__":
    unittest.main()

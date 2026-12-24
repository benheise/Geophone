package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestCIDRRegexMatchesExactlyTheRange(t *testing.T) {
	cases := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "192.168.1.0/24",
		"192.168.1.128/25", "100.64.0.0/10", "203.0.113.7/32", "192.168.1.77/24"}
	r := newRand()
	for _, c := range cases {
		re, err := CIDRRegex(c)
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		rx := regexp.MustCompile(re)
		_, n, _ := net.ParseCIDR(c)
		// Boundaries plus random addresses inside and around the range.
		base := binary.BigEndian.Uint32(n.IP.To4())
		ones, _ := n.Mask.Size()
		size := uint32(1) << (32 - ones)
		probes := []uint32{base, base + size - 1, base - 1, base + size}
		for i := 0; i < 2000; i++ {
			probes = append(probes, r.Uint32(), base+r.Uint32()%size)
		}
		for _, p := range probes {
			ip := make(net.IP, 4)
			binary.BigEndian.PutUint32(ip, p)
			if got, want := rx.MatchString(ip.String()), n.Contains(ip); got != want {
				t.Fatalf("%s: %s matched=%v, in range=%v (regex %s)", c, ip, got, want, re)
			}
		}
		for _, bad := range []string{"192.168.1.1.5", "x192.168.1.1", "192.168.01.1", "192.168.1.256"} {
			if rx.MatchString(bad) && !strings.HasPrefix(c, "10.") {
				t.Errorf("%s: matched malformed %q", c, bad)
			}
		}
	}
	for _, bad := range []string{"0.0.0.0/0", "fd00::/8", "10.0.0.0", "10.0.0.0/33"} {
		if _, err := CIDRRegex(bad); err == nil {
			t.Errorf("CIDRRegex(%q) should fail", bad)
		}
	}
}

func TestParseAllowKeepsBuiltinsAndRejectsCatchAll(t *testing.T) {
	got, err := ParseAllow("192.168.1.0/24, pi5.lan 10.1.2.3 re:^100\\.64\\..*$ 10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range got {
		names = append(names, e.Name)
	}
	if strings.Join(names[:3], ",") != "127.0.0.1,localhost,zap" {
		t.Fatalf("builtins missing or reordered: %v", names)
	}
	if len(got) != 7 {
		t.Fatalf("want 7 entries (duplicates removed), got %d: %v", len(got), names)
	}
	// ZAP compares the text of the client's address, which Java writes in full.
	for in, want := range map[string]string{"FD00:5::1": "fd00:5:0:0:0:0:0:1", "2001:db8::1:0:0:7": "2001:db8:0:0:1:0:0:7", "::ffff:10.1.2.3": "10.1.2.3"} {
		if got, err := ParseAllow(in); err != nil || got[3].Name != want {
			t.Errorf("%s: %v %v, want %s", in, got, err, want)
		}
	}
	if empty, _ := ParseAllow(""); len(empty) != 3 {
		t.Fatalf("empty allowlist should keep only the builtins, got %v", empty)
	}
	for _, bad := range []string{"re:.*", "0.0.0.0/0", "bad_host!", "re:(", "fe80::/10",
		"re:^.+$", "re:.*.*", "re:(.*)", `re:\S+`, "re:^.*", "re:[0-9.]+", `re:\d+\.\d+\.\d+\.\d+`, "re:[0-9a-f:]+", "re:[a-z0-9.-]+"} {
		if _, err := ParseAllow(bad); err == nil {
			t.Errorf("ParseAllow(%q) should fail", bad)
		}
	}
	for _, good := range []string{`re:192\.168\.[0-9]+\.[0-9]+`, "re:fe80:.*", `re:[a-z0-9-]+\.lan`, `re:pi[0-9]`} {
		if _, err := ParseAllow(good); err != nil {
			t.Errorf("ParseAllow(%q): %v", good, err)
		}
	}
}

func TestPassThroughRegex(t *testing.T) {
	re, err := PassThroughRegex("mybank.com")
	if err != nil {
		t.Fatal(err)
	}
	rx := regexp.MustCompile(re)
	for in, want := range map[string]bool{
		"mybank.com:443": true, "www.mybank.com:443": true, "mybank.com": true,
		"notmybank.com:443": false, "mybank.com.evil.net:443": false, "mybankxcom:443": false,
	} {
		if rx.MatchString(in) != want {
			t.Errorf("%s: match=%v, want %v (%s)", in, !want, want, re)
		}
	}
	if re2, _ := PassThroughRegex("*.example.org"); !regexp.MustCompile(re2).MatchString("a.example.org:8443") {
		t.Errorf("*.example.org should match a.example.org:8443")
	}
	if _, err := PassThroughRegex("re:^login\\.example\\.com:443$"); err != nil {
		t.Error(err)
	}
	for _, item := range []string{"2001:DB8:0::5", "[2001:db8::5]"} {
		re, err := PassThroughRegex(item)
		if err != nil || !regexp.MustCompile(re).MatchString("[2001:db8::5]:443") || regexp.MustCompile(re).MatchString("[2001:db8::55]:443") {
			t.Errorf("%s: %s %v", item, re, err)
		}
		if re := PassThroughURLRegex(item); !regexp.MustCompile(re).MatchString("http://[2001:db8::5]/x") {
			t.Errorf("%s: %s", item, re)
		}
	}
	if _, err := PassThroughRegex("bad domain"); err == nil {
		t.Error("expected an error for an invalid domain")
	}
}

func TestEscapeProp(t *testing.T) {
	cases := map[string]string{
		`^172\.18\.0\.1$`: `^172\\.18\\.0\\.1$`,
		`a=b:c#d!e`:       `a\=b\:c\#d\!e`,
		" lead":           `\ lead`,
		"tab\there":       `tab\there`,
		"é":               `\u00e9`,
	}
	for in, want := range cases {
		if got := escapeProp(in); got != want {
			t.Errorf("escapeProp(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateKey(t *testing.T) {
	if ValidateKey("short") == nil {
		t.Error("short key accepted")
	}
	if ValidateKey("has space and is long enough") == nil {
		t.Error("key with spaces accepted")
	}
	if ValidateKey("abcdefABCDEF0123-_.~") != nil {
		t.Error("valid key rejected")
	}
}

func TestCheckExtraArgs(t *testing.T) {
	if err := checkExtraArgs([]string{"-config", "pscans.maxAlertsPerRule=10"}); err != nil {
		t.Error(err)
	}
	for _, bad := range [][]string{{"-config", "api.disablekey=true"}, {"-config", "api.addrs.addr.name=.*"}, {"-port", "9000"}, {"-dir", "/tmp"}} {
		if checkExtraArgs(bad) == nil {
			t.Errorf("%v should be rejected", bad)
		}
	}
}

func TestPropertiesContainAllSettings(t *testing.T) {
	c := &Config{APIKey: "k0123456789abcdef", PassThrough: []string{`^(?:.*\.)?bank\.com(?::[0-9]+)?$`}}
	c.Allow, _ = ParseAllow("192.168.0.0/16")
	p := c.Properties()
	for _, want := range []string{
		"api.key=k0123456789abcdef\n",
		"api.disablekey=false\n",
		"api.addrs.addr(2).name=zap\n",
		"api.addrs.addr(3).regex=true\n",
		`network.localServers.passThroughs.passThrough(0).authority=^(?\:.*\\.)?bank\\.com(?\:\:[0-9]+)?$` + "\n",
		"start.checkForUpdates=false\n",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("properties missing %q:\n%s", want, p)
		}
	}
}

func selfSigned(t *testing.T, key any, pub any, isCA bool, notAfter time.Time) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, IsCA: isCA, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func pkcs8(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestParseCA(t *testing.T) {
	k1, _ := rsa.GenerateKey(rand.Reader, 2048)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	later := time.Now().Add(48 * time.Hour)
	good := append(selfSigned(t, k1, &k1.PublicKey, true, later), pkcs8(t, k1)...)
	info, err := ParseCA(good)
	if err != nil {
		t.Fatalf("valid CA rejected: %v", err)
	}
	if d := info.DaysLeft(time.Now()); d < 1 || d > 2 {
		t.Errorf("DaysLeft = %d, want 1", d)
	}
	if !bytes.HasPrefix(info.CertPEM, []byte("-----BEGIN CERTIFICATE-----")) || bytes.Contains(info.CertPEM, []byte("PRIVATE")) {
		t.Error("public PEM must hold the certificate only")
	}
	bad := map[string][]byte{
		"mismatched key": append(selfSigned(t, k1, &k1.PublicKey, true, later), pkcs8(t, k2)...),
		"no key":         selfSigned(t, k1, &k1.PublicKey, true, later),
		"not a CA":       append(selfSigned(t, k1, &k1.PublicKey, false, later), pkcs8(t, k1)...),
		"EC key":         append(selfSigned(t, ek, &ek.PublicKey, true, later), pkcs8(t, ek)...),
		"PKCS#1 key": append(selfSigned(t, k1, &k1.PublicKey, true, later),
			pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k1)})...),
		"empty": nil,
	}
	for name, data := range bad {
		if _, err := ParseCA(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestResolveKeyPrecedence(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "key")
	if err := os.WriteFile(f, []byte("from-file-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZAP_API_KEY", "from-env-0123456789")
	t.Setenv("ZAP_API_KEY_FILE", f)
	if k, src, err := ResolveKey(false); err != nil || k != "from-env-0123456789" || src != "ZAP_API_KEY" {
		t.Fatalf("env should win: %q %q %v", k, src, err)
	}
	t.Setenv("ZAP_API_KEY", "")
	if k, _, err := ResolveKey(false); err != nil || k != "from-file-0123456789" {
		t.Fatalf("file should be used: %q %v", k, err)
	}
	t.Setenv("ZAP_API_KEY", "short")
	if _, _, err := ResolveKey(false); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestSessionArgs(t *testing.T) {
	if sessionArgs("") != nil {
		t.Error("no session name should give no arguments")
	}
	if a := sessionArgs("does-not-exist-xyz"); a[0] != "-newsession" {
		t.Errorf("missing session should be created, got %v", a)
	}
}

func TestParseRuleIDs(t *testing.T) {
	ids, err := ParseRuleIDs("10094, 90005 10094")
	if err != nil || len(ids) != 2 || ids[0] != 10094 || ids[1] != 90005 {
		t.Fatalf("got %v %v", ids, err)
	}
	if ids, err := ParseRuleIDs(""); err != nil || len(ids) != 0 {
		t.Fatalf("empty list: %v %v", ids, err)
	}
	for _, bad := range []string{"abc", "0", "-5", "10094;90005"} {
		if _, err := ParseRuleIDs(bad); err == nil {
			t.Errorf("ParseRuleIDs(%q) should fail", bad)
		}
	}
}

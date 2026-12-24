package detect

import (
	"math/rand"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
	"time"
	"unicode"
)

// matching writes a random string that a regexp matches, apart from its
// assertions.
func matching(r *rand.Rand, re *syntax.Regexp, b *strings.Builder) {
	times := func(lo, hi int) {
		for n := lo + r.Intn(hi-lo+1); n > 0; n-- {
			matching(r, re.Sub[0], b)
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, c := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 {
				for n := r.Intn(4); n > 0; n-- {
					c = unicode.SimpleFold(c) // k, K, the Kelvin sign
				}
			}
			b.WriteRune(c)
		}
	case syntax.OpCharClass:
		for {
			i := r.Intn(len(re.Rune)/2) * 2
			c := re.Rune[i] + rune(r.Intn(int(min(re.Rune[i+1]-re.Rune[i], 200))+1))
			if c < 0x80 || len(re.Rune) <= 4 || r.Intn(100) == 0 {
				b.WriteRune(c)
				return
			}
		}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteString([]string{"a", "Z", "0", " ", "=", `"`, "é", "😀", "-", "_"}[r.Intn(10)])
	case syntax.OpConcat, syntax.OpCapture:
		for _, sub := range re.Sub {
			matching(r, sub, b)
		}
	case syntax.OpAlternate:
		matching(r, re.Sub[r.Intn(len(re.Sub))], b)
	case syntax.OpQuest:
		times(0, 1)
	case syntax.OpStar:
		times(0, 4)
	case syntax.OpPlus:
		times(1, 5)
	case syntax.OpRepeat:
		hi := re.Max
		if hi < 0 || r.Intn(3) > 0 {
			hi = max(re.Min, min(anyCount(hi), re.Min+3))
		}
		times(re.Min, hi)
	}
}

// anyCount turns "no limit" (-1) into a large number.
func anyCount(n int) int {
	if n < 0 {
		return 1 << 30
	}
	return n
}

// secretText writes a text with matches of a regexp, damaged and cut ones,
// and characters that matter between them.
func secretText(r *rand.Rand, re *syntax.Regexp) string {
	between := []string{" ", "\n", `"`, "'", "=", ":", "é", "😀", "\x80", "\xf0\x9f", "_", "-", ".", "a", "Z9", "key", ";", ",", `\n`, "token=", "ab12cd34ef56"}
	var b strings.Builder
	for n := 1 + r.Intn(5); n > 0; n-- {
		for k := r.Intn(4); k > 0; k-- {
			b.WriteString(between[r.Intn(len(between))])
		}
		var one strings.Builder
		matching(r, re, &one)
		s := []byte(one.String())
		if len(s) > 0 && r.Intn(4) == 0 {
			s[r.Intn(len(s))] = "x =\n0"[r.Intn(5)]
		}
		if r.Intn(6) == 0 {
			s = s[:r.Intn(len(s)+1)]
		}
		b.Write(s)
	}
	return b.String()
}

// The scan by plan has to find what each rule's regexp finds on its own: the
// same matches, with the same groups, in the same order. SIDECAR_TESTDATA
// adds gitleaks' own rules.
func TestSecretsScanFindsTheSame(t *testing.T) {
	patterns := map[string]string{
		"prefix":            `\b(tok_[a-zA-Z0-9]{8})\b`,
		"no start":          `tok_[a-z0-9]{4,}`,
		"assignment":        `(?i)[\w.-]{0,50}?(?:okta)(?:[ \t\w.-]{0,20})[\s'"]{0,3}(?:=|:)[\s'"=]{0,5}([a-z0-9]{12})(?:['"\s;]|$)`,
		"words of 3":        `(?i)[\w.-]{0,50}?(?:key|token|secret)[\s'"]{0,3}=[\s'"]{0,3}([\w.=-]{10,150})(?:['"\s;]|$)`,
		"either":            `(?i)[\w.-]{0,20}?(?:jira)[\s=]{1,3}([a-z0-9]{10})|\b(atatt3[a-z0-9]{12})`,
		"short then class":  `\b(ey[a-zA-Z0-9]{6,}\.ey[a-zA-Z0-9]{6,})`,
		"wide characters":   `[^\s]{0,5}(?:marker)[é-ü]{0,3}=(.{4})`,
		"line start":        `(?m)^secret:[ \t]*(\S{4,20})$`,
		"end":               `apikey=([a-f0-9]{8})$`,
		"greedy":            `-----BEGIN[ A-Z]{0,40}KEY-----[\s\S]{8,}KEY-----`,
		"lazy":              `-----BEGIN[ A-Z]{0,40}KEY-----[\s\S]{8,}?KEY-----`,
		"inside a word":     `\Bpart_([0-9]{4})`,
		"case":              `(?-i:Ab)(?i:cdef)[0-9]{3}`,
		"overlapping words": `(?:aaa|aaab)[a-c]{2,6}=`,
		"nothing to go by":  `\b[0-9]{6}[|%][a-z]{4}\b`,
		"digits":            `\b([0-9]{12,14}(\||%)[0-9a-z_-]{4,9})(?:['"\s;]|$)`,
		"letters":           `(?i)[^a-z]{0,2}([a-z]{10,12}=)`,
		"optional start":    `(?:x-)?(?:api_)?secret[0-9]{2}`,
		"only the odd one":  "(?:[\u017fj]ey|king)=([0-9]{4})",
	}
	without := map[string]bool{"nothing to go by": true, "letters": true, "only the odd one": true}
	rounds := 400
	if dir := os.Getenv("SIDECAR_TESTDATA"); dir != "" {
		sr, err := LoadSecretRules(realData(t, "gitleaks.toml"))
		if err != nil {
			t.Fatal(err)
		}
		planned := 0
		for i := range sr.rules {
			if r := &sr.rules[i]; r.re != nil {
				patterns["gitleaks "+r.ID] = r.Regex
				if r.plan != nil {
					planned++
				}
			}
		}
		if planned < len(sr.rules)*9/10 {
			t.Errorf("only %d of %d gitleaks rules have a plan", planned, len(sr.rules))
		}
		rounds = 40
	}
	usual := maxCheck
	defer func() { maxCheck = usual }()
	matches := 0
	for name, pattern := range patterns {
		re := regexp.MustCompile(pattern)
		p := planFor(pattern)
		if p == nil {
			if !without[name] && !strings.HasPrefix(name, "gitleaks ") {
				t.Errorf("%s: no plan", name)
			}
			continue
		}
		tree, err := syntax.Parse(pattern, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		sr := &SecretRules{rules: []glRule{{plan: p}}}
		sr.words = newWordIndex(secretWords(sr.rules))
		r := rand.New(rand.NewSource(int64(len(pattern))))
		for i := 0; i < rounds; i++ {
			text := secretText(r, tree)
			want := re.FindAllStringSubmatchIndex(text, -1)
			_, at := sr.lookup(asciiLower(text))
			if p.run != nil {
				at[0] = p.run.places(text)
			}
			maxCheck = usual
			if i%2 == 1 {
				maxCheck = r.Intn(40) // the checks can't tell much
			}
			var got [][]int
			p.each(re, text, at[0], func() bool { return true }, func(loc []int) bool {
				got = append(got, loc)
				return true
			})
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s: %q\nin %q\nby plan %v\nwithout %v\nwords %q, at most %d before, checks of %d bytes", name, pattern, text, got, want, p.words, p.before, maxCheck)
			}
			matches += len(want)
		}
	}
	if matches < rounds*len(patterns)/2 {
		t.Errorf("only %d matches in %d texts for each of %d patterns: the test says little", matches, rounds, len(patterns))
	}
}

// ſ and K match s and k in a regexp that ignores case, in texts the plans
// can't be used on.
func TestSecretsScanOddLetters(t *testing.T) {
	sr, err := ParseSecretRules(`
[[rules]]
id = "any-case"
regex = '''(?i)\b(token_[a-z0-9]{12})\b'''
keywords = ["token_"]
`)
	if err != nil {
		t.Fatal(err)
	}
	sr2, err := ParseSecretRules(`
[[rules]]
id = "near-a-word"
regex = '''\b([a-z]{3}[0-9]{9})\b'''
keywords = ["task"]
`)
	if err != nil {
		t.Fatal(err)
	}
	// gitleaks compares keywords in lower case, where ſ is not an s.
	for text, want := range map[string]int{"tas\u212a abc123456789": 1, "ta\u017fk abc123456789": 0, "TASK abc123456789": 1, "abc123456789": 0} {
		if hits := sr2.Scan("/a.js", text); len(hits) != want {
			t.Errorf("%q: %d hits, want %d", text, len(hits), want)
		}
	}
	for _, text := range []string{"token_abcdefghi123", "to\u212aen_abcdefghi123", "token_abcde\u017fghi123", "TOKEN_ABCDEFGHI123 \u212a"} {
		if hits := sr.Scan("/a.js", "x = '"+text+"'"); len(hits) != 1 {
			t.Errorf("%q: %d hits", text, len(hits))
		}
	}
}

// Where a check ends does not matter, not even inside a character.
func TestSecretsScanChecksEndAnywhere(t *testing.T) {
	old := maxCheck
	defer func() { maxCheck = old }()
	p := planFor(`(?:marker)[é-ü]{2,3}=([ß-ÿ😀]{4})`)
	if p == nil {
		t.Fatal("no plan")
	}
	const text = "a markeréx markerüéü=ßé😀ü b"
	at := []int32{int32(strings.Index(text, "marker")), int32(strings.LastIndex(text, "marker"))}
	for maxCheck = range len(text) {
		n := 0
		p.each(regexp.MustCompile(`(?:marker)[é-ü]{2,3}=([ß-ÿ😀]{4})`), text, at, func() bool { return true }, func(loc []int) bool {
			n++
			return text[loc[2]:loc[3]] == "ßé😀ü"
		})
		if n != 1 {
			t.Errorf("%d matches when a check reads %d bytes", n, maxCheck)
		}
	}
}

// What a rule finds first can be of no use: placeholders, allowed values,
// one secret many times. That must not hide the rest.
func TestSecretsScanLooksPastTheFirst(t *testing.T) {
	sr := fixtureRules(t)
	placeholders := strings.Repeat(`a = "tok_aaaaaaaaaaaaaaaaaaaaaaaa"; `, 100)
	same := strings.Repeat(`b = "tok_`+randAlnum(t, 24)+`"; `, 100)
	last := "tok_" + randAlnum(t, 24)
	hits := sr.Scan("/app.js", placeholders+same+`c = "`+last+`";`)
	if len(hits) != 2 || hits[1].Secret != last {
		t.Errorf("%d hits: %+v", len(hits), hits)
	}

	// A rule is reported for the first ones, and hides the rest too.
	var many strings.Builder
	var secrets []string
	for i := 0; i < hitsPerRule+10; i++ {
		secrets = append(secrets, "tok_"+randAlnum(t, 24))
		many.WriteString(` "` + secrets[i] + `"`)
	}
	m := msg(t, "https://a.test/app.js?next=/"+secrets[len(secrets)-1], "text/javascript", nil, many.String())
	n := 0
	(&SecretsDetector{Rules: sr, HMACKey: []byte("k")}).Inspect(t.Context(), m, func(f Finding) {
		if strings.HasSuffix(f.Data["where"].(string), "body") {
			n++
		}
	})
	if n != hitsPerRule {
		t.Errorf("%d findings for %d secrets, want %d", n, len(secrets), hitsPerRule)
	}
	for i, s := range secrets {
		if got := m.Mask().clean("x "+s, 100, false); got != "x [redacted]" {
			t.Errorf("secret %d is left in %q", i, got)
		}
	}
}

// A text can have the word of a rule everywhere, each time followed by much
// that could belong to a match. That must not use up the time that the other
// rules need: reading the rest again for each word took more than the budget
// for 32 KiB, and no rule after this one ran.
func TestSecretsScanHostileTexts(t *testing.T) {
	sr, err := ParseSecretRules(`
[[rules]]
id = "a-command"
regex = '''\bcurl\b(?:.*?|.*?(?:[\r\n]{1,2}.*?){1,5})[ \t\n\r](?:-H|--header) ?"Token: ([\w=~@.+/-]{8,})"'''
keywords = ["curl"]
[[rules]]
id = "a-greedy-command"
regex = '''\bcurl\b(?:.*|.*(?:[\r\n]{1,2}.*){1,5})[ \t\n\r](?:-u|--user) ?"([^:"]{3,}:[^"]{3,})"'''
keywords = ["curl"]
[[rules]]
id = "a-token"
regex = '''\b(ey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9\/\\_-]{17,}\.(?:[a-zA-Z0-9\/\\_-]{10,}={0,2})?)(?:[\x60'"\s;]|\\[nr]|$)'''
keywords = ["ey"]
[[rules]]
id = "a-setting"
regex = '''(?i)<add key=\"(?:(?:ClearText)?Password)\"\s*value=\"(.{8,})\"\s*/>'''
keywords = ["<add key="]
[[rules]]
id = "a-long-one"
regex = '''(?i)\b(eyJrIjoi[A-Za-z0-9]{70,400}={0,3})(?:[\x60'"\s;]|\\[nr]|$)'''
keywords = ["eyjrijoi"]
[[rules]]
id = "the-last"
regex = '''\b(tok_[A-Za-z0-9]{24})\b'''
keywords = ["tok_"]
`)
	if err != nil {
		t.Fatal(err)
	}
	last := "tok_" + randAlnum(t, 24)
	for _, unit := range []string{"curl ", "curl -X GET ", "eya", "eyJrIjoi", `<add key="password" value="`, strings.Repeat("eya", 1300) + " "} {
		text := strings.Repeat(unit, 160<<10/len(unit)) + "\n<pre>" + last + "</pre>"
		start := time.Now()
		hits, skipped := sr.ScanWithin(ScanBudget, "/", text)
		if len(hits) != 1 || hits[0].Secret != last || skipped != 0 {
			t.Errorf("%.40q: %d hits, %d rules skipped after %s", unit, len(hits), skipped, time.Since(start).Round(time.Millisecond))
		}
	}
}

func TestSecretRuleSettings(t *testing.T) {
	const rule = `
[[rules]]
id = "tf-password"
description = "Terraform password"
regex = '''password\s*=\s*"([a-z0-9=_-]{8,20})"'''
path = '''(?i)\.(?:tf|hcl)$'''
keywords = ["password"]
[[rules]]
id = "p12-file"
description = "a rule for the path alone"
path = '''\.p12$'''
`
	sr, err := ParseSecretRules(rule)
	if err != nil {
		t.Fatal(err)
	}
	text := `password = "placeholder1"`
	if len(sr.Scan("/infra/main.tf", text)) != 1 || len(sr.Scan("/app.js", text)) != 0 || len(sr.Scan("", text)) != 0 {
		t.Error("a rule's path does not decide where it applies")
	}

	// A global allowlist for some rules only.
	for _, c := range []struct {
		target string
		want   int
	}{{"tf-password", 0}, {"another-rule", 1}} {
		sr, err := ParseSecretRules("[[allowlists]]\ntargetRules = [\"" + c.target + "\"]\nregexes = ['''^placeholder''']\n" + rule)
		if err != nil {
			t.Fatal(err)
		}
		if hits := sr.Scan("/main.tf", text); len(hits) != c.want {
			t.Errorf("allowlist for %s: %d hits, want %d", c.target, len(hits), c.want)
		}
	}

	// A setting that is not known could turn a rule's meaning around.
	for _, bad := range []string{"[[rules]]\nid = \"x\"\nregex = '''abc'''\nskipReport = true\n", "[extend]\nuseDefault = true\n" + rule} {
		if _, err := ParseSecretRules(bad); err == nil || !strings.Contains(err.Error(), "unknown setting") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// The line that a match is on, as strings.Split finds it, unless it is too
// long. On a page of one line, looking for its ends must not take long.
func TestLineOfAMatch(t *testing.T) {
	text := strings.Join([]string{"", "a", strings.Repeat("b", maxLine-1), strings.Repeat("c", maxLine), strings.Repeat("d", maxLine+1), strings.Repeat("e", 3*maxLine), "f"}, "\n")
	for _, last := range []string{"", "\n"} {
		text := text + last
		from := 0
		for _, line := range strings.Split(text, "\n") {
			for at := range len(line) {
				for _, n := range []int{1, 7} {
					if at+n > len(line) {
						continue
					}
					want := line
					if len(line) > maxLine {
						want = line[at : at+n]
					}
					if got := lineAt(text, from+at, from+at+n); got != want {
						t.Fatalf("%d bytes at %d of a line of %d: got %d bytes", n, at, len(line), len(got))
					}
				}
			}
			from += len(line) + 1
		}
	}
	long := strings.Repeat("x", 64<<20)
	start := time.Now()
	for i := range 100 {
		lineAt(long, len(long)/2+i, len(long)/2+i+1)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("a hundred matches took %s", d)
	}
}

// An allowlist's answer about a line or a path is asked for once, and doesn't
// carry over to another.
func TestAllowlistVerdicts(t *testing.T) {
	sr, err := ParseSecretRules(`
[[rules]]
id = "token"
regex = '''tok_[a-z0-9]{10}'''
keywords = ["tok_"]
[[rules.allowlists]]
regexTarget = "line"
regexes = ['''sample''']
[[rules.allowlists]]
condition = "AND"
regexTarget = "line"
paths = ['''\.md$''']
regexes = ['''maybe''']
[[rules.allowlists]]
condition = "AND"
stopwords = ["zzz"]
regexTarget = "match"
regexes = ['''tok_z''']
`)
	if err != nil {
		t.Fatal(err)
	}
	const page = "tok_a000000001 tok_a000000002\nsample: tok_b000000001 tok_b000000002\ntok_c000000001 maybe tok_c000000002\ntok_zzz0000001 tok_yzzz000001\ntok_d000000001"
	for path, want := range map[string]string{
		"/x.txt": "tok_a000000001 tok_a000000002 tok_c000000001 tok_c000000002 tok_yzzz000001 tok_d000000001",
		"/x.md":  "tok_a000000001 tok_a000000002 tok_yzzz000001 tok_d000000001",
	} {
		var got []string
		for _, h := range sr.Scan(path, page) {
			got = append(got, h.Secret)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// A browser encodes most of what is not a letter or digit in a URL. The
// secret is found all the same, once, and is gone from every finding.
func TestSecretsInURLs(t *testing.T) {
	sr, err := ParseSecretRules(`
[[rules]]
id = "webhook"
description = "Webhook URL"
regex = '''hooks\.example\.test/services/[A-Za-z0-9/+]{30,}'''
keywords = ["hooks.example.test"]
[[rules]]
id = "token"
description = "Token"
regex = '''\b(tok_[A-Za-z0-9]{24})(?:['"\s;]|$)'''
keywords = ["tok_"]
`)
	if err != nil {
		t.Fatal(err)
	}
	hook := "hooks.example.test/services/T0/B0/" + randAlnum(t, 14) + "+" + randAlnum(t, 14)
	tok := "tok_" + randAlnum(t, 24)
	encode := strings.NewReplacer(":", "%3A", "/", "%2F", "+", "%2B").Replace
	for name, c := range map[string]struct {
		url    string
		secret string
		where  string
	}{
		"encoded":                {"https://app.test/n?webhook=" + encode("https://"+hook) + "&x=1", hook, "query"},
		"in lower case":          {"https://app.test/n?webhook=" + strings.ReplaceAll(encode("https://"+hook), "%2F", "%2f"), hook, "query"},
		"plain":                  {"https://app.test/n?webhook=https://" + hook, hook, "query"},
		"with a parameter after": {"https://app.test/n?t=" + tok + "&x=1", tok, "query"},
		"in the path":            {"https://app.test/d/" + tok, tok, "path"},
		"in host and path":       {"https://" + hook, hook, "path"},
		"path, encoded":          {"https://app.test/go/" + encode("https://"+hook), hook, "path"},
		"path, encoded twice":    {"https://app.test/go/" + url.QueryEscape(encode("https://"+hook)), hook, "path"},
	} {
		m := msg(t, c.url, "text/html", nil, "<p>ok</p>")
		var found []Finding
		for _, d := range []Detector{&SecretsDetector{Rules: sr, HMACKey: []byte("k")}, ParamsDetector{}} {
			d.Inspect(t.Context(), m, func(f Finding) { found = append(found, f) })
		}
		n := 0
		for _, f := range found {
			f.Scrub(m.Mask())
			if f.Detector == "secrets" {
				n++
				if !strings.Contains(f.Description, c.where) || f.Data["fingerprint"] != Fingerprint([]byte("k"), c.secret) {
					t.Errorf("%s: %q, fingerprint %v", name, f.Description, f.Data["fingerprint"])
				}
			}
			if s := stored(f); leaks(s, c.secret[len(c.secret)-20:]) {
				t.Errorf("%s: the %s finding has the secret: %s", name, f.Detector, s)
			}
		}
		if n != 1 {
			t.Errorf("%s: %d findings about one secret", name, n)
		}
	}
}

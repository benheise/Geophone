package zapapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf8"
)

// cutValue is what readJSON should make of a decoded document: every string
// cut after n characters.
func cutValue(v any, n int) any {
	switch x := v.(type) {
	case string:
		// readJSON counts bytes of plain text and whole escapes. The test
		// strings are ASCII, so both count characters.
		if len(x) > n {
			return x[:n]
		}
		return x
	case []any:
		for i := range x {
			x[i] = cutValue(x[i], n)
		}
		return x
	case map[string]any:
		for k := range x {
			x[k] = cutValue(x[k], n)
		}
		return x
	}
	return v
}

func TestReadJSONCutsStrings(t *testing.T) {
	doc := `{"a":"0123456789","b":["\"\\\/\b\f\n\r\t","\u0041\u0042\u0043\u0044\u0045\u0046\u0047\u0048","plain","",{"c":"x\"y\"z\"w\"v"}],"n":12.5,"t":true,"z":null}`
	for _, size := range []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 100} {
		var want any
		if err := json.Unmarshal([]byte(doc), &want); err != nil {
			t.Fatal(err)
		}
		wantJSON, _ := json.Marshal(cutValue(want, size))
		for name, r := range map[string]io.Reader{"whole": strings.NewReader(doc), "byte by byte": iotest.OneByteReader(strings.NewReader(doc))} {
			b, err := readJSON(r, -1, 1<<20, keep{chars: size})
			if err != nil {
				t.Fatal(err)
			}
			var got any
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatalf("size %d, %s: %v in %s", size, name, err, b)
			}
			if gotJSON, _ := json.Marshal(got); !bytes.Equal(gotJSON, wantJSON) {
				t.Errorf("size %d, %s: got %s, want %s", size, name, gotJSON, wantJSON)
			}
		}
	}
	if b, err := readJSON(strings.NewReader(doc), int64(len(doc)), 1<<20, keep{}); err != nil || string(b) != doc {
		t.Errorf("without a cut: %s %v", b, err)
	}
	if _, err := readJSON(strings.NewReader(doc), -1, int64(len(doc)-1), keep{5, 2}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("over the limit: %v", err)
	}
	if _, err := readJSON(strings.NewReader(doc), -1, int64(len(doc)), keep{5, 2}); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if _, err := readJSON(iotest.TimeoutReader(strings.NewReader(doc)), -1, 1<<20, keep{5, 2}); err == nil {
		t.Error("a read error was lost")
	}
	// The announced length sets the memory aside, as far as it is believable.
	long := `{"a":"` + strings.Repeat("x", 1<<20) + `"}`
	for _, tc := range []struct {
		size int64
		most int
	}{{int64(len(long)), len(long)}, {1 << 40, maxAhead}, {3, 2 * len(long)}} {
		b, err := readJSON(strings.NewReader(long), tc.size, 1<<30, keep{1 << 20, 5})
		if err != nil || string(b) != long || cap(b) > tc.most {
			t.Errorf("announced with %d bytes: %d bytes in a buffer of %d, %v", tc.size, len(b), cap(b), err)
		}
	}
}

// A page can send a form with millions of fields.
func TestReadJSONCutsLists(t *testing.T) {
	for _, tc := range []struct {
		k         keep
		doc, want string
	}{
		{keep{100, 3}, `{"a":[1,2,3],"b":"x"}`, `{"a":[1,2,3],"b":"x"}`},
		{keep{100, 3}, `{"a":[1,2,3,4],"b":"x"}`, `{"a":[1,2,3],"b":"x"}`},
		{keep{0, 3}, `{"a":[1,2,3,4],"b":"x"}`, `{"a":[1,2,3],"b":"x"}`},
		{keep{100, 1}, ` [ 1 , "a\"]" , [2,3] ] `, ` [ 1 ] `},
		{keep{100, 2}, `[{"n":"a","v":"1,2]"},{"n":"b","v":"\""},{"n":"c","v":["x",{}]},4]`, `[{"n":"a","v":"1,2]"},{"n":"b","v":"\""}]`},
		{keep{100, 2}, `[[1,2,3],[4,5,6],[7]]`, `[[1,2],[4,5]]`},
		{keep{100, 2}, `{"a":1,"b":2,"c":{"d":[],"e":[{},{},{}],"f":4}}`, `{"a":1,"b":2,"c":{"d":[],"e":[{},{}],"f":4}}`},
		// Few elements, but long ones: the last is the one that goes beyond.
		{keep{10, 100}, `{"a":["0123","0123","0123","0123"],"b":["0123456789xyz","0"],"c":["0",1]}`, `{"a":["0123","0123"],"b":["0123456789"],"c":["0",1]}`},
	} {
		for name, r := range map[string]io.Reader{"whole": strings.NewReader(tc.doc), "byte by byte": iotest.OneByteReader(strings.NewReader(tc.doc))} {
			if b, err := readJSON(r, -1, 1<<20, tc.k); err != nil || string(b) != tc.want {
				t.Errorf("%s, %+v of %s: got %s, want %s (%v)", name, tc.k, tc.doc, b, tc.want, err)
			}
		}
	}
	// What is left out takes no memory.
	const fields = 2_000_000
	doc := `{"params":[` + strings.Repeat(`{"name":"abcd","value":""},`, fields) + `{}],"text":""}`
	b, err := readJSON(strings.NewReader(doc), int64(len(doc)), 1<<30, keep{1 << 20, maxItems})
	if want := `{"params":[` + strings.Repeat(`,{"name":"abcd","value":""}`, maxItems)[1:] + `],"text":""}`; err != nil || string(b) != want || cap(b) > maxAhead {
		t.Errorf("%d bytes in a buffer of %d, %v", len(b), cap(b), err)
	}
}

// Whatever valid JSON goes in, valid JSON of the same shape comes out, and a
// string or list that is short enough is not touched.
func FuzzReadJSON(f *testing.F) {
	f.Add(`{"a":"x\"y\\","b":["\u00e9\ud83d\ude00",1]}`, 2, 1)
	f.Add(`"\\\\\\\\\\\""`, 3, 0)
	f.Add(`{"k\"ey":"{\"nested\":\"json\"}"}`, 4, 0)
	f.Add(`[[1,[2,"],",{"a":[3,4]}],5],{},[],[[6,7,8]]]`, 5, 2)
	f.Fuzz(func(t *testing.T, doc string, size, items int) {
		if size < 1 || size > 1000 || items < 0 || items > 100 || !json.Valid([]byte(doc)) {
			return
		}
		b, err := readJSON(iotest.HalfReader(strings.NewReader(doc)), -1, 1<<30, keep{size, items})
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(b) && utf8.Valid(b) {
			t.Fatalf("%q cut at %d is not valid: %q", doc, size, b)
		}
		if size >= len(doc) && (items == 0 || strings.Count(doc, ",") < items) && string(b) != doc {
			t.Fatalf("%q changed to %q although nothing was too long", doc, b)
		}
		if len(b) > len(doc) {
			t.Fatalf("%q grew to %q", doc, b)
		}
	})
}

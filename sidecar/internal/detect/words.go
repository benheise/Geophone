package detect

import "strings"

// wordIndex finds many words in a text, in one pass over it. strings.Contains
// for one word is fast, but the detectors look for hundreds in each response.
type wordIndex struct {
	// first gives, for a hash of three bytes, the words that begin with such
	// ones, as an index into words. 0: none.
	first [1 << 15]uint16
	words [][]indexedWord
	short []indexedWord // words of one or two bytes
}

type indexedWord struct {
	word string
	ids  []int
}

func hash3(s string, i int) uint {
	return uint(s[i])&31 | uint(s[i+1])&31<<5 | uint(s[i+2])&31<<10
}

// newWordIndex makes an index of words with the numbers they are known by.
func newWordIndex(ids map[string][]int) *wordIndex {
	x := &wordIndex{words: make([][]indexedWord, 1)}
	for w, n := range ids {
		switch {
		case w == "":
		case len(w) < 3:
			x.short = append(x.short, indexedWord{w, n})
		default:
			h := hash3(w, 0)
			if x.first[h] == 0 {
				x.first[h] = uint16(len(x.words)) // #nosec G115 -- at most 1<<15
				x.words = append(x.words, nil)
			}
			x.words[x.first[h]] = append(x.words[x.first[h]], indexedWord{w, n})
		}
	}
	return x
}

// each calls found with the numbers of the words that the text has, and
// where: from the beginning of the text to its end, for every place. Of a
// word of one or two bytes, only the first place is given, before all others.
func (x *wordIndex) each(text string, found func(id, at int)) {
	for _, w := range x.short {
		if at := strings.Index(text, w.word); at >= 0 {
			for _, id := range w.ids {
				found(id, at)
			}
		}
	}
	for i := 0; i+3 <= len(text); i++ {
		b := x.first[hash3(text, i)]
		if b == 0 {
			continue
		}
		for _, w := range x.words[b] {
			if strings.HasPrefix(text[i:], w.word) {
				for _, id := range w.ids {
					found(id, i)
				}
			}
		}
	}
}

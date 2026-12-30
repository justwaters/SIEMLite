package ai

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Names finds a set of user names in text, wherever they stand as whole words, in any case and any
// alphabet. It looks each word up rather than searching once per name, so thousands of names cost
// about as much as one.
//
// Some names are left out, because replacing them says nothing and spoils the text: the system
// accounts every install has (commonUsers), words any log is full of (plainWords, which password
// guessing leaves behind as "users"), and single letters. A name of two characters counts only as it
// was written, so jd is found and the "JD" of something else isn't.
type Names struct {
	folded map[string]bool
	lens   map[rune][]int // the lengths of the folded names that start with a character
	short  map[string]bool
}

// plainWords are words of logs and of short English that also turn up as user names.
var plainWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`the and for from with not was has had are but all any new old out off its via per
		to by in of on is at as or an be do go if it no so up us we me my he id ip
		user users username account accounts login logon logout password passwd session sessions connection connections
		connect connected disconnect disconnected failed failure fail success accepted rejected denied refused invalid
		error errors warning info debug notice critical fatal high medium low informational
		event events message messages severity program programs host hosts source sources address addresses
		server client service process port opened closed open close started stopped start stop allowed blocked
		query rule rules name none`) {
		m[w] = true
	}
	return m
}()

// NewNames prepares a set of user names.
func NewNames(names []string) *Names {
	n := &Names{folded: map[string]bool{}, lens: map[rune][]int{}, short: map[string]bool{}}
	for _, u := range names {
		u = strings.TrimSpace(norm.NFC.String(u))
		l := strings.ToLower(u)
		count := utf8.RuneCountInString(u)
		if count == 0 || commonUsers[l] || plainWords[l] || count <= 2 && !strings.ContainsFunc(u, unicode.IsLetter) {
			continue
		}
		if count <= 2 && isASCII(u) {
			if count == 2 {
				n.short[u] = true
			}
			continue
		}
		f, _ := foldText(u)
		if n.folded[f] {
			continue
		}
		n.folded[f] = true
		first, _ := utf8.DecodeRuneInString(f)
		if at := sort.SearchInts(n.lens[first], len(f)); at == len(n.lens[first]) || n.lens[first][at] != len(f) {
			n.lens[first] = append(n.lens[first], len(f))
			sort.Ints(n.lens[first])
		}
	}
	return n
}

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r >= utf8.RuneSelf })
}

// foldRune is one character for all the cases of r, the way (?i) in a pattern compares them.
func foldRune(r rune) rune {
	if r < utf8.RuneSelf {
		if 'a' <= r && r <= 'z' {
			r -= 'a' - 'A'
		}
		return r
	}
	low := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		low = min(low, f)
	}
	return low
}

// foldText folds s, and says where in s each byte of the result came from.
func foldText(s string) (string, []int) {
	var b strings.Builder
	at := make([]int, 0, len(s)+1)
	for i, r := range s {
		w, _ := b.WriteRune(foldRune(r))
		for ; w > 0; w-- {
			at = append(at, i)
		}
	}
	return b.String(), append(at, len(s))
}

// Find returns where the names stand in s, as [start, end) pairs in order. A name inside a longer
// one is reported too, so pairs can overlap.
func (n *Names) Find(s string) [][2]int {
	if n == nil || len(n.folded) == 0 && len(n.short) == 0 {
		return nil
	}
	isWord := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '@' || r == '-' || r == '.'
	}
	f, at := foldText(s)
	var out [][2]int
	before := ' '
	for i, r := range f {
		prev := before
		before = r
		if isWord(prev) {
			continue // inside a longer name
		}
		add := func(j int) {
			// A dot after the name ends a sentence.
			if after, _ := utf8.DecodeRuneInString(f[j:]); j == len(f) || !isWord(after) || after == '.' {
				out = append(out, [2]int{at[i], at[j]})
			}
		}
		if len(n.short) > 0 && i+2 <= len(f) && f[i] < utf8.RuneSelf && f[i+1] < utf8.RuneSelf && n.short[s[at[i]:at[i+2]]] {
			add(i + 2)
		}
		for _, l := range n.lens[r] {
			if i+l > len(f) {
				break
			}
			if n.folded[f[i:i+l]] {
				add(i + l)
			}
		}
	}
	return out
}

// ClipNames is Clip for text that is to be scrambled: a cut never leaves part of a name or address,
// which scrambling couldn't recognise. The word that was cut is dropped, and so is a name of several
// words.
func ClipNames(s string, n int, names *Names) string {
	s = norm.NFC.String(strings.TrimSpace(s))
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	cut := 0
	for range n {
		_, w := utf8.DecodeRuneInString(s[cut:])
		cut += w
	}
	for _, sp := range names.Find(s) {
		if sp[0] < cut && cut < sp[1] {
			cut = sp[0]
			break
		}
	}
	part := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) || strings.ContainsRune(`._-\@:+%`, r)
	}
	if next, _ := utf8.DecodeRuneInString(s[cut:]); part(next) {
		cut = len(strings.TrimRightFunc(s[:cut], part))
	}
	return strings.TrimSpace(s[:cut]) + "…"
}

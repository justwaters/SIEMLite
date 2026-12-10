package parser

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// MaxSampleLine is the longest stored line VariedSamples will pick.
const MaxSampleLine = 4096

var (
	shapeQuoted = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|'[^']*'`)
	shapeValue  = regexp.MustCompile(`=[^\s,;]+`)
	shapeNumber = regexp.MustCompile(`(?i)\b[0-9a-f]{8,}\b|[0-9a-f]*[0-9][0-9a-f:.\-]*`)
	shapeSpaces = regexp.MustCompile(`\s+`)
)

// LineShape is what a line looks like with its values taken out: numbers,
// addresses, quoted text and key=value values are replaced, and a JSON object
// is reduced to its sorted keys. Lines with the same shape are the same kind
// of message.
func LineShape(line string) string {
	t := strings.TrimSpace(line)
	if strings.HasPrefix(t, "{") {
		var m map[string]json.RawMessage
		if json.Unmarshal([]byte(t), &m) == nil {
			keys := make([]string, 0, len(m))
			for k := range m {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			return "json:" + strings.Join(keys, ",")
		}
	}
	t = shapeQuoted.ReplaceAllString(t, `"s"`)
	t = shapeValue.ReplaceAllString(t, "=v")
	t = shapeNumber.ReplaceAllString(t, "0")
	return shapeSpaces.ReplaceAllString(t, " ")
}

// VariedSamples picks up to max lines from newest-first lines, one of each
// shape, newest of each first. If there are fewer shapes than max, it adds a
// second line of each shape, then a third, and so on. The result is oldest
// first, as logs read. Empty, repeated and overlong lines are skipped.
func VariedSamples(lines []string, max int) []string {
	type kind struct{ lines []string }
	var order []string
	kinds := map[string]*kind{}
	pos := map[string]int{} // where each line first appears, newest first
	for i, l := range lines {
		l = strings.TrimRight(l, "\r\n")
		if _, dup := pos[l]; dup || strings.TrimSpace(l) == "" || len(l) > MaxSampleLine {
			continue
		}
		pos[l] = i
		s := LineShape(l)
		k := kinds[s]
		if k == nil {
			k = &kind{}
			kinds[s] = k
			order = append(order, s)
		}
		k.lines = append(k.lines, l)
	}
	// Round-robin over the shapes, newest first: every shape once, then a
	// second line of each, and so on.
	var picked []string
	for round := 0; len(picked) < max; round++ {
		added := false
		for _, s := range order {
			if k := kinds[s]; round < len(k.lines) {
				picked = append(picked, k.lines[round])
				added = true
				if len(picked) == max {
					break
				}
			}
		}
		if !added {
			break
		}
	}
	// Put the lines back in the order they arrived.
	sort.SliceStable(picked, func(a, b int) bool { return pos[picked[a]] > pos[picked[b]] })
	return picked
}

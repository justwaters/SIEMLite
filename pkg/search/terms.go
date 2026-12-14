package search

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"siemlite/pkg/storage"
)

// The search box takes field terms beside words: src_ip=10.0.0.1,10.0.0.2
// (commas mean "any of these") or user="John Doe" or user='John Doe'. Terms are separated
// by spaces and all apply, together with the words. A name that isn't one of the
// fields below is an extra field a parser found, such as action=login.
//
//	ip         either address       src_ip, dst_ip   one address
//	user       user name            host             reporting device
//	program    program or product   source           the source's name (or id)
//	severity   1-6 or info, low, medium, high, critical, fatal
//	category   1-6                  country          two-letter code
//	cve        true (any attempt on a known exploited vulnerability) or CVE-2021-44228
//	asn        15169 or AS15169     threat           true: only threat intel matches
//	blocked    true (either address is blocked on a block list now) or false (neither is)
var termRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.\-]*)=(.*)$`)

var cveIDRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,7}$`)

// maxTermValues bounds how long one field's list can be.
const maxTermValues = 200

var severityNames = map[string]string{
	"unknown": "0", "info": "1", "informational": "1", "low": "2", "medium": "3", "high": "4", "critical": "5", "fatal": "6",
}

// splitTokens splits s on spaces that are outside quotes. Double quotes work
// anywhere; single quotes only where a value starts (after = or a comma), so an
// apostrophe in a name such as O'Brien stays a plain character.
func splitTokens(s string) []string {
	var out []string
	var cur strings.Builder
	var quote, prev rune
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch {
		case quote == 0 && r == '"', quote == 0 && r == '\'' && (prev == '=' || prev == ','):
			quote = r
			cur.WriteRune(r)
		case quote != 0 && r == quote:
			quote = 0
			cur.WriteRune(r)
		case (r == ' ' || r == '\t' || r == '\n' || r == '\r') && quote == 0:
			flush()
		default:
			cur.WriteRune(r)
		}
		prev = r
	}
	flush()
	return out
}

// splitValues splits a field term's value on commas outside quotes ("John Doe"
// or 'John Doe') and takes the quotes off.
func splitValues(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	var quote rune
	for _, r := range s {
		switch {
		case quote == 0 && r == '"', quote == 0 && r == '\'' && strings.TrimSpace(cur.String()) == "":
			quote = r
		case quote != 0 && r == quote:
			quote = 0
		case r == ',' && quote == 0:
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("a quote isn't closed")
	}
	out = append(out, strings.TrimSpace(cur.String()))
	kept := out[:0]
	for _, v := range out {
		if v != "" {
			kept = append(kept, v)
		}
	}
	if len(kept) == 0 {
		return nil, fmt.Errorf("it needs a value")
	}
	if len(kept) > maxTermValues {
		return nil, fmt.Errorf("it has more than %d values", maxTermValues)
	}
	return kept, nil
}

// BlockedLister is what a blocked= term needs: the addresses blocked now (the Repository has it).
type BlockedLister interface {
	BlockedCond(ctx context.Context, want bool, nowMs int64) (storage.Cond, error)
}

// SourceLister is what a source= term needs to turn names into ids.
type SourceLister interface {
	ListSources(ctx context.Context) ([]storage.Source, error)
}

func (e *Engine) parseTerms(ctx context.Context, text string, q *Query) (string, []storage.Cond, bool, error) {
	return ParseTerms(ctx, e.repo, text, q.Restrict, q.AllowedSources)
}

// ParseTerms takes the field terms out of a search box's text (or an alert rule's
// search) and returns the words that are left (for the full-text search), the
// conditions, and whether only threat intel matches were asked for. Words inside
// quotes are never read as terms. For a user limited to some sources (restrict),
// source= can name only those in allowed.
func ParseTerms(ctx context.Context, sources SourceLister, text string, restrict bool, allowed []int64) (words string, conds []storage.Cond, threat bool, err error) {
	tokens := splitTokens(text)
	drop := make([]bool, len(tokens))
	isTerm := make([]bool, len(tokens))
	for i, tok := range tokens {
		isTerm[i] = termRe.MatchString(tok)
	}
	for i, tok := range tokens {
		if !isTerm[i] {
			continue
		}
		m := termRe.FindStringSubmatch(tok)
		name, rest := m[1], m[2]
		bad := func(why string) error { return &InvalidQueryError{fmt.Sprintf("%s=: %s", name, why)} }
		key := strings.ToLower(name)
		vals, verr := splitValues(rest)
		if verr != nil {
			return "", nil, false, bad(verr.Error())
		}
		// AND next to a term just joins it to the words; OR and NOT can't apply to a term.
		for _, j := range []int{i - 1, i + 1} {
			if j < 0 || j >= len(tokens) || isTerm[j] {
				continue
			}
			switch tokens[j] {
			case "OR", "NOT":
				return "", nil, false, &InvalidQueryError{fmt.Sprintf("%s=... can't be used with %s: put a space between terms, and they all apply", name, tokens[j])}
			}
		}
		if i > 0 && tokens[i-1] == "AND" && !drop[i-1] {
			drop[i-1] = true
		} else if i+1 < len(tokens) && tokens[i+1] == "AND" {
			drop[i+1] = true
		}
		drop[i] = true

		switch key {
		case "threat":
			switch strings.ToLower(vals[0]) {
			case "true", "1", "yes":
				threat = true
			case "false", "0", "no":
			default:
				return "", nil, false, bad("use true or false")
			}
			continue
		case "cve":
			// cve=true: any attempt on a known exploited vulnerability; cve=CVE-2021-44228: that one.
			var ids []string
			anyCVE := false
			for _, v := range vals {
				switch u := strings.ToUpper(strings.TrimSpace(v)); {
				case u == "TRUE" || u == "YES" || u == "1":
					anyCVE = true
				case cveIDRe.MatchString(u):
					ids = append(ids, u)
				default:
					return "", nil, false, bad("use true, or CVE ids like CVE-2021-44228")
				}
			}
			if anyCVE {
				conds = append(conds, storage.Cond{Field: storage.CondAnyCVE})
			} else {
				conds = append(conds, storage.Cond{Field: storage.CondCVE, Values: ids})
			}
			continue
		case "blocked":
			// blocked=true: either address is blocked on a block list now; blocked=false: neither is.
			// A user limited to some sources isn't told what is blocked, as in an IP's block status.
			if restrict {
				return "", nil, false, bad("isn't available to users limited to some sources")
			}
			var want bool
			switch strings.ToLower(vals[0]) {
			case "true", "1", "yes":
				want = true
			case "false", "0", "no":
			default:
				return "", nil, false, bad("use true or false")
			}
			bl, ok := sources.(BlockedLister)
			if !ok {
				return "", nil, false, bad("block lists aren't available here")
			}
			c, berr := bl.BlockedCond(ctx, want, time.Now().UnixMilli())
			if berr != nil {
				return "", nil, false, berr
			}
			conds = append(conds, c)
			continue
		case "ip", "src_ip", "dst_ip", "user", "host", "program", "country", "asn", "severity", "category":
			// checked below
		case "source":
			ids, serr := sourceIDs(ctx, sources, vals, restrict, allowed)
			if serr != nil {
				return "", nil, false, bad(serr.Error())
			}
			conds = append(conds, storage.Cond{Field: "source_id", Values: ids})
			continue
		default:
			if strings.Contains(name, `"`) {
				return "", nil, false, bad("the field name has a quote in it")
			}
			conds = append(conds, storage.Cond{Field: name, Values: vals})
			continue
		}
		norm := make([]string, 0, len(vals))
		for _, v := range vals {
			switch key {
			case "severity":
				if n, ok := severityNames[strings.ToLower(v)]; ok {
					v = n
				} else if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 6 {
					return "", nil, false, bad("use 1-6 or info, low, medium, high, critical, fatal")
				}
			case "category":
				if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 9 {
					return "", nil, false, bad("use a category number such as 3")
				}
			case "asn":
				n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(v), "AS"))
				if err != nil || n <= 0 {
					return "", nil, false, bad("use a number like 15169 or AS15169")
				}
				v = strconv.Itoa(n)
			case "country":
				v = strings.ToUpper(v)
				if len(v) != 2 {
					return "", nil, false, bad("use a two-letter country code such as NL")
				}
			}
			norm = append(norm, v)
		}
		conds = append(conds, storage.Cond{Field: key, Values: norm})
	}
	var rest []string
	for i, tok := range tokens {
		if !drop[i] {
			rest = append(rest, ftsWord(tok))
		}
	}
	return strings.Join(rest, " "), conds, threat, nil
}

var plainWordRe = regexp.MustCompile(`^[\p{L}\p{N}_]+\*?$`)

// ftsWord makes one word of the search box safe for the full-text search. Plain
// words, operators and "quoted phrases" are kept; anything else, such as an IP
// address, an email address, a path or a host name with dashes, becomes an exact
// phrase, so 172.233.174.168 finds every event holding that address instead of
// being a syntax error. Brackets around words still group them, and a trailing *
// still matches the beginning.
func ftsWord(tok string) string {
	switch tok {
	case "AND", "OR", "NOT":
		return tok
	}
	core := strings.TrimLeft(tok, "(")
	open := tok[:len(tok)-len(core)]
	trimmed := strings.TrimRight(core, ")")
	closing := core[len(trimmed):]
	core = trimmed
	if core == "" || strings.HasPrefix(core, `"`) || plainWordRe.MatchString(core) {
		return tok
	}
	star := ""
	if strings.HasSuffix(core, "*") {
		core, star = strings.TrimSuffix(core, "*"), "*"
	}
	return open + `"` + strings.ReplaceAll(core, `"`, `""`) + `"` + star + closing
}

// sourceIDs turns source names (or ids) into ids. A user limited to some sources
// can name only those: any other name is "no source called", as if it didn't
// exist, so the search can't be used to find out which sources there are.
func sourceIDs(ctx context.Context, sources SourceLister, vals []string, restrict bool, allowedIDs []int64) ([]string, error) {
	list, err := sources.ListSources(ctx)
	if err != nil {
		return nil, err
	}
	allowed := map[int64]bool{}
	for _, id := range allowedIDs {
		allowed[id] = true
	}
	var out []string
	for _, v := range vals {
		found := false
		for _, s := range list {
			if restrict && !allowed[s.ID] {
				continue
			}
			if strings.EqualFold(s.Name, v) || strconv.FormatInt(s.ID, 10) == v {
				out = append(out, strconv.FormatInt(s.ID, 10))
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("there is no source called %q", v)
		}
	}
	return out, nil
}

package aialerts

import (
	"context"
	"encoding/json"
	"strings"
	"unicode"
	"unicode/utf8"

	"siemlite/pkg/ai"
	"siemlite/pkg/storage"
)

// What a look sends holds more than the events' own users. Rules and earlier proposals can name
// people who aren't in the logs just read, and an example message can name anyone. So the user names
// scrambling is told about come from three places, none of which reads all the events:
//
//   - the events read (digest);
//   - words of the prompt that are a user name of any event in the last month, each looked up in the
//     user name index (storage.KnownUsers);
//   - names that were in the rules proposed before, kept in a setting when a proposal is, so they are
//     still known once retention has removed the events.

const (
	usersKey      = "aialerts_users"
	maxRemembered = 500
	maxCandidates = 10000 // words looked up; a prompt has far fewer
)

// promptUsers adds to names the others that prompt may mention.
func (s *Service) promptUsers(ctx context.Context, prompt string, names []string) ([]string, error) {
	found, err := s.repo.KnownUsers(ctx, candidates(prompt))
	if err != nil {
		return nil, err
	}
	kept, err := s.remembered(ctx)
	if err != nil {
		return nil, err
	}
	return append(append(names, found...), kept...), nil
}

// candidates are the words of text that could be user names, alone and in pairs (John Smith), as
// written and in lower and upper case. The end of the text comes first: that's where rules and
// proposals are.
func candidates(text string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(w string) {
		for _, v := range []string{w, strings.ToLower(w), strings.ToUpper(w)} {
			if utf8.RuneCountInString(v) >= 2 && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		words := strings.FieldsFunc(lines[i], func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r) && !strings.ContainsRune(`._-\@$`, r)
		})
		prev := ""
		for _, w := range words {
			if len(out) >= maxCandidates {
				return out
			}
			w = strings.TrimRight(w, ".")
			add(w)
			if at := strings.LastIndex(w, `\`); at >= 0 {
				add(w[at+1:]) // CORP\jdoe
			}
			if prev != "" {
				add(prev + " " + w)
			}
			prev = w
		}
	}
	return out
}

func (s *Service) remembered(ctx context.Context) ([]string, error) {
	raw, err := s.repo.Setting(ctx, usersKey, "")
	if err != nil || raw == "" {
		return nil, err
	}
	var names []string
	_ = json.Unmarshal([]byte(raw), &names) // damaged: the other two places are left
	return names, nil
}

// rememberUsers keeps the user names a proposal mentions, the newest first.
func (s *Service) rememberUsers(ctx context.Context, p storage.Proposal, names []string) error {
	known := ai.NewNames(names)
	var list []string
	for _, text := range []string{p.Name, p.Query} {
		for _, sp := range known.Find(text) {
			list = append(list, text[sp[0]:sp[1]])
		}
	}
	if len(list) == 0 {
		return nil
	}
	old, err := s.remembered(ctx)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var keep []string
	for _, n := range append(list, old...) {
		if l := strings.ToLower(n); !seen[l] && len(keep) < maxRemembered {
			seen[l] = true
			keep = append(keep, n)
		}
	}
	b, err := json.Marshal(keep)
	if err != nil {
		return err
	}
	return s.repo.SetSetting(ctx, usersKey, string(b))
}

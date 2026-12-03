package api_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// suggest asks the search box's completion for values of a field.
func (f *sourceFilterEnv) suggest(c *http.Client, field, prefix string) ([]string, int) {
	f.t.Helper()
	var res struct {
		Values []string `json:"values"`
	}
	code := f.call(c, "GET", "/api/v1/suggest?field="+field+"&prefix="+url.QueryEscape(prefix), nil, &res, nil)
	return res.Values, code
}

// A user limited to some sources is offered only what those sources hold: no source names,
// and no values that appear only in other sources, however the prefix is written.
func TestSuggestStaysInsideTheUsersSources(t *testing.T) {
	f := newSourceFilterEnv(t)
	// Source names: root can complete any of the four, sam only beta and gamma.
	got, code := f.suggest(f.root, "source", "al")
	if code != 200 || strings.Join(got, " ") != "alpha" {
		t.Errorf("root sources = %d %v", code, got)
	}
	if got, _ = f.suggest(f.root, "source", "de"); strings.Join(got, " ") != "delta" {
		t.Errorf("root completing delta = %v", got)
	}
	got, code = f.suggest(f.sam, "source", "")
	if code != 200 || strings.Join(got, " ") != "beta gamma" {
		t.Errorf("sam sources = %d %v", code, got)
	}
	if got, _ = f.suggest(f.sam, "source", "al"); len(got) != 0 {
		t.Errorf("sam was offered a source outside his own: %v", got)
	}
	if got, _ = f.suggest(f.sam, "source", "GA"); len(got) != 1 || got[0] != "gamma" {
		t.Errorf("case-insensitive prefix = %v", got)
	}
	if _, code = f.suggest(f.sam, "nope", ""); code != 400 {
		t.Errorf("an unknown field = %d", code)
	}
	if _, code = f.suggest(f.sam, "host", strings.Repeat("a", 200)); code != 400 {
		t.Errorf("a long prefix = %d", code)
	}
	var none struct{}
	if code := f.call(f.env.client(), "GET", "/api/v1/suggest?field=source", nil, &none, nil); code != 401 {
		t.Errorf("signed out = %d", code)
	}
}

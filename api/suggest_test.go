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

// The IP report refuses what isn't an address or a sensible window, needs a sign-in, and
// answers a limited user too (it counts only that user's sources).
func TestIPReportRequestChecks(t *testing.T) {
	f := newSourceFilterEnv(t)
	type report struct {
		IP       string `json:"ip"`
		BucketMs int64  `json:"bucket_ms"`
		Report   struct {
			Total   int64 `json:"total"`
			Buckets []struct {
				Count int64 `json:"count"`
			} `json:"buckets"`
		} `json:"report"`
	}
	for _, tc := range []struct {
		query string
		code  int
	}{
		{"", 400}, {"ip=nope", 400}, {"ip=1.2.3.4&amount=0", 400}, {"ip=1.2.3.4&amount=x", 400},
		{"ip=1.2.3.4&unit=weeks", 400}, {"ip=1.2.3.4&amount=91&unit=days", 400}, {"ip=1.2.3.4&amount=129601&unit=minutes", 400},
		{"ip=1.2.3.4", 200}, {"ip=2001:db8::1&amount=30&unit=minutes", 200}, {"ip=1.2.3.4&amount=90&unit=days", 200},
	} {
		for name, c := range map[string]*http.Client{"admin": f.root, "limited": f.sam} {
			var res report
			if got := f.call(c, "GET", "/api/v1/ip-report?"+tc.query, nil, &res, nil); got != tc.code {
				t.Errorf("%s %q = %d, want %d", name, tc.query, got, tc.code)
			}
		}
	}
	var res report
	f.call(f.root, "GET", "/api/v1/ip-report?ip=::ffff:1.2.3.4&amount=2&unit=hours", nil, &res, nil)
	if res.IP != "1.2.3.4" || res.Report.Total != 0 || len(res.Report.Buckets) != 24 || res.BucketMs != 5*60*1000 {
		t.Errorf("2 hours: ip %q, %d points of %d ms, total %d", res.IP, len(res.Report.Buckets), res.BucketMs, res.Report.Total)
	}
	var none struct{}
	if code := f.call(f.env.client(), "GET", "/api/v1/ip-report?ip=1.2.3.4", nil, &none, nil); code != 401 {
		t.Errorf("signed out = %d", code)
	}
}

package search

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"siemlite/pkg/storage"
)

// Words with dots, @, slashes or dashes are searched as exact phrases instead
// of being full-text syntax errors: an IP address finds every event holding it,
// in the message, either address field or a parser's fields.
func TestFreeTextWithPunctuation(t *testing.T) {
	e, repo := setup(t)
	ctx := context.Background()
	now := time.Now().UnixMilli()
	recs := []storage.Record{
		{Message: "Failed password for root from 172.233.174.168 port 22"},
		{Message: "connection accepted", SrcIP: "172.233.174.168"},
		{Message: "blocked outbound", DstIP: "172.233.174.168"},
		{Message: "request", Fields: json.RawMessage(`{"client":"172.233.174.168"}`)},
		{Message: "Failed password for root from 172.233.174.16 port 22"},
		{Message: "mail to bob@corp.example.org from GET /var/log/auth.log on web-01"},
		{Message: "nothing to see"},
	}
	for i := range recs {
		recs[i].Timestamp, recs[i].RawData = now-int64(i), recs[i].Message
	}
	if err := repo.InsertBatch(ctx, recs); err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string][]int{
		"172.233.174.168":                    {0, 1, 2, 3},
		"172.233.174.168 AND password":       {0},
		"(172.233.174.168 OR nothing)":       {0, 1, 2, 3, 6},
		"password NOT 172.233.174.168":       {4},
		"172.233.174.16":                     {4},
		"172.233.174.16*":                    {0, 1, 2, 3, 4},
		"bob@corp.example.org":               {5},
		"/var/log/auth.log web-01":           {5},
		`"from 172.233.174.168"`:             {0},
		"src_ip=172.233.174.168":             {1},
		"ip=172.233.174.168 172.233.174.168": {1, 2},
	} {
		res, err := e.Search(ctx, Query{Text: text})
		if err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		var got []int
		for _, ev := range res.Events {
			got = append(got, int(now-ev.Timestamp))
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: found %v, want %v", text, got, want)
		}
	}
}

func TestFTSWord(t *testing.T) {
	for in, want := range map[string]string{
		"failed": "failed", "admin*": "admin*", "AND": "AND", `"exact phrase"`: `"exact phrase"`,
		"10.0.0.1": `"10.0.0.1"`, "10.0*": `"10.0"*`, "(10.0.0.1": `("10.0.0.1"`, "web-01)": `"web-01")`,
		`a"b`: `"a""b"`, "(": "(", "Müller": "Müller",
	} {
		if got := ftsWord(in); got != want {
			t.Errorf("ftsWord(%q) = %q, want %q", in, got, want)
		}
	}
}

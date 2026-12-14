package search

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"siemlite/pkg/storage"
)

func setup(t *testing.T) (*Engine, *storage.Repository) {
	t.Helper()
	db, err := storage.Open(context.Background(), storage.Options{Path: filepath.Join(t.TempDir(), "s.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	repo := storage.NewRepository(db)
	return NewEngine(repo), repo
}

func TestParseTerms(t *testing.T) {
	e, _ := setup(t)
	ctx := context.Background()
	type want struct {
		words  string
		conds  []storage.Cond
		threat bool
	}
	for in, w := range map[string]want{
		``:                                           {},
		`failed AND "invalid user"`:                  {words: `failed AND "invalid user"`},
		`src_ip=10.0.0.1`:                            {conds: []storage.Cond{{Field: "src_ip", Values: []string{"10.0.0.1"}}}},
		`ip=192.168.48.20,192.168.48.21`:             {conds: []storage.Cond{{Field: "ip", Values: []string{"192.168.48.20", "192.168.48.21"}}}},
		`failed src_ip=1.1.1.1 dst_ip=2.2.2.2`:       {words: "failed", conds: []storage.Cond{{Field: "src_ip", Values: []string{"1.1.1.1"}}, {Field: "dst_ip", Values: []string{"2.2.2.2"}}}},
		`failed AND src_ip=1.1.1.1`:                  {words: "failed", conds: []storage.Cond{{Field: "src_ip", Values: []string{"1.1.1.1"}}}},
		`src_ip=1.1.1.1 AND failed`:                  {words: "failed", conds: []storage.Cond{{Field: "src_ip", Values: []string{"1.1.1.1"}}}},
		`a AND src_ip=1.1.1.1 AND b`:                 {words: "a AND b", conds: []storage.Cond{{Field: "src_ip", Values: []string{"1.1.1.1"}}}},
		`USER="John Doe",jane.doe2`:                  {conds: []storage.Cond{{Field: "user", Values: []string{"John Doe", "jane.doe2"}}}},
		`user='John Doe'`:                            {conds: []storage.Cond{{Field: "user", Values: []string{"John Doe"}}}},
		`failed user='John Doe',jane.doe2 host=web1`: {words: "failed", conds: []storage.Cond{{Field: "user", Values: []string{"John Doe", "jane.doe2"}}, {Field: "host", Values: []string{"web1"}}}},
		`user="O'Brien"`:                             {conds: []storage.Cond{{Field: "user", Values: []string{"O'Brien"}}}},
		`user=O'Brien`:                               {conds: []storage.Cond{{Field: "user", Values: []string{"O'Brien"}}}},
		`"a=b" user=x`:                               {words: `"a=b"`, conds: []storage.Cond{{Field: "user", Values: []string{"x"}}}},
		`severity=high,critical,3`:                   {conds: []storage.Cond{{Field: "severity", Values: []string{"4", "5", "3"}}}},
		`country=nl,de asn=AS15169`:                  {conds: []storage.Cond{{Field: "country", Values: []string{"NL", "DE"}}, {Field: "asn", Values: []string{"15169"}}}},
		`threat=true`:                                {threat: true},
		`action=login meta.users="Jane.Doe B"`:       {conds: []storage.Cond{{Field: "action", Values: []string{"login"}}, {Field: "meta.users", Values: []string{"Jane.Doe B"}}}},
		`(src_ip=1.1.1.1)`:                           {words: `("src_ip=1.1.1.1")`},
	} {
		words, conds, threat, err := e.parseTerms(ctx, in, &Query{})
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if words != w.words || !reflect.DeepEqual(conds, w.conds) && !(len(conds) == 0 && len(w.conds) == 0) || threat != w.threat {
			t.Errorf("%q = %q %+v %v, want %q %+v %v", in, words, conds, threat, w.words, w.conds, w.threat)
		}
	}
	for in, why := range map[string]string{
		`src_ip=`:                         "needs a value",
		`user="unclosed`:                  "quote",
		`user='unclosed`:                  "quote",
		`NOT user=jane.doe2`:              "NOT",
		`user=jane.doe2 OR user=jane.doe`: "OR",
		`severity=loud`:                   "1-6",
		`country=NLD`:                     "two-letter",
		`asn=abc`:                         "number",
		`threat=maybe`:                    "true or false",
		`source=nothing-called-this`:      "no source",
	} {
		if _, _, _, err := e.parseTerms(ctx, in, &Query{}); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%q: error = %v, want one about %q", in, err, why)
		}
	}
}

// Field terms narrow a search the way the filter boxes do, and the words still work beside them.
func TestSearchWithFieldTerms(t *testing.T) {
	e, repo := setup(t)
	ctx := context.Background()
	src, err := repo.CreateTokenSource(ctx, "Firewall", "k", nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	mk := func(i int, src4 string, dst string, user string, sev int, msg string, fields string, sourceID int64) storage.Record {
		r := storage.Record{Timestamp: now - int64(i)*1000, CategoryUID: 3, ClassUID: 3002, SeverityID: sev, SrcIP: src4, DstIP: dst,
			UserName: user, Message: msg, RawData: msg, Host: "web1", SourceID: sourceID}
		if fields != "" {
			r.Fields = json.RawMessage(fields)
		}
		return r
	}
	if err := repo.InsertBatch(ctx, []storage.Record{
		mk(0, "192.168.48.20", "10.0.0.1", "alice", 3, "login failed", "", src),
		mk(1, "192.168.48.21", "10.0.0.2", "jane.doe2", 3, "login failed", "", 0),
		mk(2, "192.168.48.22", "10.0.0.1", "alice", 1, "login ok", "", src),
		mk(3, "10.9.9.9", "192.168.48.21", "john.doe3", 5, "port scan", "", 0),
		mk(4, "", "", "system", 1, "Emailed digest", `{"action":"digest","meta.failed":"[]","meta.users":"[\"John Doe\",\"Jane.Doe B\"]","id":1782}`, 0),
	}); err != nil {
		t.Fatal(err)
	}
	count := func(q string) int {
		t.Helper()
		res, err := e.Search(ctx, Query{Text: q, Limit: 100})
		if err != nil {
			t.Fatalf("%q: %v", q, err)
		}
		return res.Count
	}
	for q, want := range map[string]int{
		`src_ip=192.168.48.20`:                1,
		`src_ip=192.168.48.20,192.168.48.21`:  2,
		`ip=192.168.48.21`:                    2, // as a source and as a destination
		`ip=192.168.48.20,192.168.48.21`:      3,
		`dst_ip=10.0.0.1`:                     2,
		`user=alice`:                          2,
		`user=alice,jane.doe2`:                3,
		`user=alice severity=info`:            1,
		`user=alice,jane.doe2 failed`:         2,
		`failed AND user=jane.doe2`:           1,
		`severity=high,critical`:              1,
		`host=web1`:                           5,
		`source=firewall`:                     2,
		`source=Firewall,internal`:            2,
		`action=digest`:                       1,
		`action=digest,login`:                 1,
		`id=1782`:                             1,
		`meta.users="John Doe"`:               1,
		`meta.users="Jane.Doe B"`:             1,
		`meta.users="Nobody"`:                 0,
		`action=nope`:                         0,
		`failed`:                              2, // the field named failed on the digest doesn't count
		`doe`:                                 1, // its value does
		`threat=true`:                         0,
		`src_ip=192.168.48.20 user=jane.doe2`: 0,
	} {
		if got := count(q); got != want {
			t.Errorf("%q found %d events, want %d", q, got, want)
		}
	}
	// Terms combine with the filter boxes (both apply).
	res, err := e.Search(ctx, Query{Text: `user=alice,jane.doe2`, SrcIP: "192.168.48.21", Limit: 10})
	if err != nil || res.Count != 1 {
		t.Errorf("a term and a filter box = %v %v", res, err)
	}
	// The old error for an unknown "=" is gone; a real mistake still is one.
	if _, err := e.Search(ctx, Query{Text: `"unterminated`}); err == nil {
		t.Error("a broken phrase should still be an invalid query")
	}
}

// A user limited to some sources can't use source= to find out which sources
// exist: one they may not see is "no source called", like one that isn't there.
func TestSourceTermDoesNotRevealOtherSources(t *testing.T) {
	e, repo := setup(t)
	ctx := context.Background()
	mine, err := repo.CreateTokenSource(ctx, "Mine", "k1", nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := repo.CreateTokenSource(ctx, "Secret", "k2", nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	restricted := Query{Restrict: true, AllowedSources: []int64{mine}}
	for _, name := range []string{"Secret", "secret", strconv.FormatInt(secret, 10), "Nothing-Like-It"} {
		_, err := e.Search(ctx, Query{Text: "source=" + name, Restrict: restricted.Restrict, AllowedSources: restricted.AllowedSources})
		if err == nil || !strings.Contains(err.Error(), "no source called") {
			t.Errorf("source=%s as a limited user: %v, want the same error as for a source that doesn't exist", name, err)
		}
	}
	if _, err := e.Search(ctx, Query{Text: "source=Mine", Restrict: true, AllowedSources: []int64{mine}}); err != nil {
		t.Errorf("a limited user's own source: %v", err)
	}
	if _, err := e.Search(ctx, Query{Text: "source=Secret"}); err != nil {
		t.Errorf("an unrestricted user can name any source: %v", err)
	}
}

func TestParseCVETerm(t *testing.T) {
	ctx := context.Background()
	_, conds, _, err := ParseTerms(ctx, nil, "cve=true", false, nil)
	if err != nil || len(conds) != 1 || conds[0].Field != storage.CondAnyCVE {
		t.Errorf("cve=true = %+v %v", conds, err)
	}
	_, conds, _, err = ParseTerms(ctx, nil, "cve=cve-2021-44228,CVE-2017-9841", false, nil)
	if err != nil || len(conds) != 1 || conds[0].Field != storage.CondCVE || len(conds[0].Values) != 2 || conds[0].Values[0] != "CVE-2021-44228" {
		t.Errorf("cve ids = %+v %v", conds, err)
	}
	for _, bad := range []string{"cve=log4j", "cve=CVE-21-1", "cve=x' OR 1"} {
		if _, _, _, err := ParseTerms(ctx, nil, bad, false, nil); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// A user limited to some sources can't ask what is blocked.
func TestBlockedTermRefusedWhenRestricted(t *testing.T) {
	_, _, _, err := ParseTerms(context.Background(), nil, "failed blocked=true", true, []int64{1})
	var bad *InvalidQueryError
	if !errors.As(err, &bad) || !strings.Contains(bad.Reason, "limited to some sources") {
		t.Errorf("restricted blocked=true: %v", err)
	}
}

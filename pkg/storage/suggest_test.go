package storage

import (
	"context"
	"reflect"
	"testing"
	"time"
)

// Suggested values come only from the sources a restricted view allows, most common first,
// and a prefix is matched literally (a % or _ in it is not a wildcard).
func TestSuggestValuesRespectsTheSourceLimit(t *testing.T) {
	ctx := context.Background()
	_, repo := openTemp(t)
	now := time.Now().UnixMilli()
	var recs []Record
	add := func(source int64, user, host, src string, n int) {
		for i := 0; i < n; i++ {
			recs = append(recs, Record{Timestamp: now - int64(i), CategoryUID: 1, ClassUID: 1001, SeverityID: 1, RawData: "x",
				UserName: user, Host: host, SrcIP: src, SourceID: source})
		}
	}
	add(1, "alice", "web1", "10.0.0.1", 3)
	add(1, "alan", "web2", "10.0.0.2", 1)
	add(2, "alex", "db1", "10.9.9.9", 5) // only in source 2
	add(2, "alice", "db1", "10.0.0.1", 1)
	add(2, "a_b", "db1", "10.0.0.3", 1)
	if err := repo.InsertBatch(ctx, recs); err != nil {
		t.Fatal(err)
	}
	get := func(field, prefix string, f Filter) []string {
		t.Helper()
		got, err := repo.SuggestValues(ctx, field, prefix, 5, f)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got, want := get("user", "al", Filter{}), []string{"alex", "alice", "alan"}; !reflect.DeepEqual(got, want) {
		t.Errorf("all sources: %v, want %v", got, want)
	}
	only1 := Filter{Restrict: true, AllowedSources: []int64{1}}
	if got, want := get("user", "al", only1), []string{"alice", "alan"}; !reflect.DeepEqual(got, want) {
		t.Errorf("source 1 only: %v, want %v", got, want)
	}
	if got := get("host", "db", only1); len(got) != 0 {
		t.Errorf("a host that appears only in source 2 was offered: %v", got)
	}
	if got := get("src_ip", "10.9", only1); len(got) != 0 {
		t.Errorf("an address that appears only in source 2 was offered: %v", got)
	}
	if got := get("ip", "10.", Filter{Restrict: true}); len(got) != 0 {
		t.Errorf("a limit with no sources offered %v", got)
	}
	if got, want := get("user", "a_", Filter{}), []string{"a_b"}; !reflect.DeepEqual(got, want) {
		t.Errorf("an underscore must match itself: %v, want %v", got, want)
	}
	if got := get("user", "a%", Filter{}); len(got) != 0 {
		t.Errorf("a percent sign must not be a wildcard: %v", got)
	}
	if _, err := repo.SuggestValues(ctx, "raw_data", "", 5, Filter{}); err == nil {
		t.Error("a field that is not suggestible was accepted")
	}
}

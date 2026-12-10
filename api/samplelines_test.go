package api_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"siemlite/pkg/auth"
	"siemlite/pkg/storage"
)

// TestParserSamplesFromASource: the parser editor can fill its sample box
// from a source's recent lines, one of each kind where it can.
func TestParserSamplesFromASource(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.user("root", auth.RoleAdmin)
	e.user("sam", auth.RoleStandard)
	root, sam := e.client(), e.client()
	e.login(root, "root", password)
	e.login(sam, "sam", password)
	now := time.Now().UnixMilli()

	web, err := e.repo.CreateTokenSource(ctx, "web shop", "hash-web", nil, false, now)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := e.repo.CreateTokenSource(ctx, "quiet app", "hash-quiet", nil, false, now)
	if err != nil {
		t.Fatal(err)
	}
	var recs []storage.Record
	for i := range 60 {
		line := fmt.Sprintf("GET /item/%d 200 %d", i, i*7)
		recs = append(recs, storage.Record{Timestamp: now - int64(60-i)*1000, SeverityID: 1, CategoryUID: 6, ClassUID: 6003,
			Message: line, RawData: line, SourceID: web})
	}
	rare := "payment gateway timeout after 30s"
	recs = append(recs, storage.Record{Timestamp: now - 120_000, SeverityID: 4, CategoryUID: 6, ClassUID: 6003,
		Message: rare, RawData: rare, SourceID: web})
	// An event whose original line has been cleared (see RawKeep) can't be a sample.
	recs = append(recs, storage.Record{Timestamp: now - 1000, SeverityID: 1, CategoryUID: 6, ClassUID: 6003,
		Message: "cleared", SourceID: web})
	if err := e.repo.InsertBatch(ctx, recs); err != nil {
		t.Fatal(err)
	}

	if got := e.call(sam, "GET", "/api/v1/parsers/sample-sources", nil, nil, nil); got != 403 {
		t.Errorf("standard user listing = %d", got)
	}
	var list []struct {
		ID    int64  `json:"id"`
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Lines int    `json:"lines"`
	}
	if got := e.call(root, "GET", "/api/v1/parsers/sample-sources", nil, &list, nil); got != 200 {
		t.Fatalf("list = %d", got)
	}
	var found bool
	for _, s := range list {
		if s.ID == empty || s.Kind == storage.SourceInternal {
			t.Errorf("listed %+v, which has no lines to pull or is the audit log", s)
		}
		if s.ID == web {
			found = true
			if s.Lines != 61 {
				t.Errorf("web shop has %d lines, want 61", s.Lines)
			}
		}
	}
	if !found {
		t.Fatalf("web shop not listed: %+v", list)
	}

	var res struct {
		Source string   `json:"source"`
		Lines  []string `json:"lines"`
	}
	if got := e.call(root, "GET", fmt.Sprintf("/api/v1/parsers/sample-lines?source=%d", web), nil, &res, nil); got != 200 {
		t.Fatalf("lines = %d", got)
	}
	if res.Source != "web shop" || len(res.Lines) != 20 || res.Lines[0] != rare || res.Lines[19] != "GET /item/59 200 413" {
		t.Errorf("lines = %q from %q; want 20, the rare line first and the newest last", res.Lines, res.Source)
	}
	if got := e.call(sam, "GET", fmt.Sprintf("/api/v1/parsers/sample-lines?source=%d", web), nil, nil, nil); got != 403 {
		t.Errorf("standard user lines = %d", got)
	}
	if got := e.call(root, "GET", "/api/v1/parsers/sample-lines?source=99999", nil, nil, nil); got != 404 {
		t.Errorf("unknown source = %d", got)
	}
	if got := e.call(root, "GET", "/api/v1/parsers/sample-lines?source=x", nil, nil, nil); got != 400 {
		t.Errorf("bad source = %d", got)
	}
	internal, err := e.repo.BuiltinSource(ctx, storage.SourceInternal)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.call(root, "GET", fmt.Sprintf("/api/v1/parsers/sample-lines?source=%d", internal.ID), nil, nil, nil); got != 404 {
		t.Errorf("audit log source = %d", got)
	}
	if got := e.call(root, "GET", fmt.Sprintf("/api/v1/parsers/sample-lines?source=%d", empty), nil, &res, nil); got != 200 || len(res.Lines) != 0 {
		t.Errorf("empty source = %d %q", got, res.Lines)
	}
}

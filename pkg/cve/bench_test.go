package cve

import (
	"testing"

	"siemlite/pkg/enrich"
)

// BenchmarkEnrichOrdinaryLine is the cost on a line with no attack, the common case.
func BenchmarkEnrichOrdinaryLine(b *testing.B) {
	m := NewMatcher()
	m.SetCatalog(map[string]string{"CVE-2021-44228": "Log4Shell"})
	ev := event(`203.0.113.7 - - [10/Dec/2026:10:00:00 +0000] "GET /static/app.js?v=3 HTTP/1.1" 200 51200 "https://shop.example.com/cart" "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"`, "203.0.113.7")
	b.ReportAllocs()
	for b.Loop() {
		var d enrich.Data
		m.Enrich(ev, &d)
	}
}

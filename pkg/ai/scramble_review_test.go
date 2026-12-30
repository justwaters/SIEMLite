package ai

import (
	"context"
	"strings"
	"testing"
)

// scrambled sends text to a model that repeats it, and returns what was sent and what came back.
func scrambled(t *testing.T, cfg Masking, users []string, text string) (sent, back string) {
	t.Helper()
	a := &answerer{reply: func(s string) string { return s }}
	back, err := scrambleService(t).newStableMasker(a, cfg).chat(WithUsers(context.Background(), users), []map[string]string{{"role": "user", "content": text}}, nil)
	if err != nil {
		t.Fatalf("refused %q: %v", text, err)
	}
	return a.sent[0], back
}

// A user really called user1 or host1 is scrambled like any other: the request isn't refused, and
// the answer never takes that name for somebody else's stand-in.
func TestScramblingUsersNamedLikeStandIns(t *testing.T) {
	cfg := Masking{IP: "full", Address: true, Users: true, Domains: true}
	for _, users := range [][]string{{"jsmith", "user1", "user2", "host1"}, {"user2", "host1", "user1", "jsmith"}, {"user1"}, nil} {
		text := "login by user1, then user=jsmith, user2 and host1 at web.corp.lan and db.corp.lan; user1 again; user=user3 too"
		sent, back := scrambled(t, cfg, users, text)
		if back != text {
			t.Errorf("%v: sent %s\n back %s", users, sent, back)
		}
		if len(users) > 1 && strings.Contains(sent, "jsmith") {
			t.Errorf("%v: sent %s", users, sent)
		}
	}
	// user1 is the first user ever seen, so its number would be 1: it still isn't sent as it is.
	if sent, back := scrambled(t, cfg, []string{"user1"}, "login by user1 ok"); strings.Contains(sent, "user1 ") || back != "login by user1 ok" {
		t.Errorf("sent %q, back %q", sent, back)
	}
}

// Keeping subnets keeps an IPv6 address's host part, but not when that is an IPv4 address.
func TestScramblingKeepSubnetHidesIPv4InsideIPv6(t *testing.T) {
	for _, addr := range []string{"fe80::5efe:192.168.1.5", "fe80::5efe:c0a8:105", "fe80::200:5efe:c0a8:105", "::ffff:0:192.168.1.5", "::ffff:0:c0a8:105", "::c0a8:105",
		"::ffff:192.168.1.5", "::ffff:c0a8:105", "64:ff9b::c0a8:105", "64:ff9b:1::c0a8:105", "2002:c0a8:105::c0a8:105", "2001:0:1:2::c0a8:105", "2001:470:1::c0a8:105", "2001:470:1::192.168.1.5"} {
		sent, back := scrambled(t, Masking{IP: "subnet"}, nil, "peer "+addr+" up")
		if strings.Contains(sent, "c0a8") || strings.Contains(sent, "192.168") {
			t.Errorf("%s: sent %s", addr, sent)
		}
		if strings.Contains(back, "stand-in") {
			t.Errorf("%s: back %s", addr, back)
		}
	}
	if sent, _ := scrambled(t, Masking{IP: "subnet"}, nil, "peer 2001:470:1::1:25 up"); !strings.Contains(sent, "::1:25 ") {
		t.Errorf("an ordinary host part wasn't kept: %s", sent)
	}
}

// tcpdump writes a port after a dot. The address is replaced and the port stays.
func TestScramblingIPv6WithAPortAfterADot(t *testing.T) {
	text := "IP6 2001:470:1::1.443 > fe80::2.53: Flags [S]; ::ffff:10.1.2.3.80 and 10.1.2.3.443"
	for _, ip := range []string{"full", "subnet"} {
		sent, back := scrambled(t, Masking{IP: ip}, nil, text)
		if strings.Contains(sent, "2001:470") || strings.Contains(sent, "fe80") || strings.Contains(sent, "10.1.2.3") || !strings.Contains(sent, ".443 >") || back != text {
			t.Errorf("%s: sent %s\n back %s", ip, sent, back)
		}
	}
}

// SIEMLite's own instructions stay as they are whatever users are called, short names and names
// written as addresses are found, and words any log is full of are left alone.
func TestScramblingKnownNamesAndOrdinaryWords(t *testing.T) {
	a := &answerer{reply: func(s string) string { return s }}
	users := []string{"query", "severity1", "jd", "password", "alice@corp.com", "张伟", "John Smith", "to"}
	msgs := []map[string]string{{"role": "system", "content": "severity1 is a query for user=admin"},
		{"role": "user", "content": `Failed password by jd to JD, alice@corp.com, 张伟 and CORP\John Smith`}}
	if _, err := scrambleService(t).newStableMasker(a, Masking{IP: "full", Users: true}).chat(WithUsers(context.Background(), users), msgs, nil); err != nil {
		t.Fatal(err)
	}
	sent := a.sent[0]
	if !strings.Contains(sent, "severity1 is a query for user=admin") || !strings.Contains(sent, "Failed password by user") || !strings.Contains(sent, " to JD,") {
		t.Errorf("ordinary words changed: %s", sent)
	}
	for _, r := range []string{"by jd", "alice", "corp.com", "张伟", "John", "Smith"} {
		if strings.Contains(sent, r) {
			t.Errorf("%q was sent: %s", r, sent)
		}
	}
}

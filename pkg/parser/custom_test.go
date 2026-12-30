package parser

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"siemlite/pkg/ocsf"
)

func TestCompilePattern(t *testing.T) {
	re, names, err := CompilePattern(`{ip} - [{time}]  "{req}" {status:\d+}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "ip,time,req,status" {
		t.Errorf("names = %v", names)
	}
	if !re.MatchString(`1.2.3.4 -   [x] "GET /" 200`) {
		t.Error("runs of spaces should match any whitespace")
	}
	if re.MatchString(`1.2.3.4 - [x] "GET /" abc`) {
		t.Error("custom regex {status:\\d+} matched letters")
	}
	for _, bad := range []string{"", "no fields", "{a} {a}", "{bad name}", `{x:(}`} {
		if _, _, err := CompilePattern(bad); err == nil {
			t.Errorf("pattern %q accepted", bad)
		}
	}
}

func TestTemplates(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	for _, def := range Templates {
		p, err := Compile(def)
		if err != nil {
			t.Fatalf("%s: %v", def.Name, err)
		}
		for _, line := range def.Samples {
			res, err := p.Parse(line, Defaults{Now: now})
			if err != nil {
				t.Errorf("%s: %q: %v", def.Name, line, err)
				continue
			}
			if err := res.Event.Prepare(); err != nil {
				t.Errorf("%s: %q: invalid event: %v", def.Name, line, err)
			}
		}
	}
}

func TestWebTemplate(t *testing.T) {
	p, _ := Compile(Templates[0])
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	// Through syslog: the header is removed and supplies the host.
	line := `<190>Oct  3 10:17:12 web1 nginx: 203.0.113.7 - - [03/Oct/2026:10:17:12 +0000] "POST /login HTTP/1.1" 401 512 "-" "curl/8.5"`
	res, err := p.Parse(line, Defaults{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	ev := res.Event
	if ev.SrcIP() != "203.0.113.7" || ev.DeviceName() != "web1" || ev.ProductName() != "nginx" || ev.UserName() != "" {
		t.Errorf("src=%q device=%q product=%q user=%q", ev.SrcIP(), ev.DeviceName(), ev.ProductName(), ev.UserName())
	}
	if ev.SeverityID != ocsf.SeverityMedium || ev.CategoryUID != 4 || ev.ClassUID != 4001 {
		t.Errorf("severity=%d category=%d class=%d", ev.SeverityID, ev.CategoryUID, ev.ClassUID)
	}
	if got := time.UnixMilli(ev.Time).UTC().Format(time.RFC3339); got != "2026-10-03T10:17:12Z" {
		t.Errorf("time = %s", got)
	}
	if res.Extra["method"] != "POST" || res.Extra["status"] != "401" || res.Extra["user_agent"] != "curl/8.5" {
		t.Errorf("extra = %v", res.Extra)
	}
	if ev.RawData != line {
		t.Error("raw line not kept")
	}
	if _, err := p.Parse("not an access log", Defaults{Now: now}); err != ErrNoMatch {
		t.Errorf("non-matching line: %v", err)
	}
}

func TestJSONAndKV(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	jp, _ := Compile(Templates[1])
	res, err := jp.Parse(Templates[1].Samples[0], Defaults{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if ev := res.Event; ev.SrcIP() != "192.0.2.10" || ev.UserName() != "jane.doe2" || ev.Message != "payment failed" || ev.SeverityID != ocsf.SeverityHigh {
		t.Errorf("json event: src=%q user=%q msg=%q sev=%d", ev.SrcIP(), ev.UserName(), ev.Message, ev.SeverityID)
	}

	kp, _ := Compile(Templates[2])
	res, err = kp.Parse(`<134>1 2026-10-03T10:00:00Z fw01 filterlog 77 - - action=block src=203.0.113.34 spt=51515 dst=10.0.0.5 dpt=3389 rule="inbound default"`, Defaults{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	ev := res.Event
	if ev.SrcIP() != "203.0.113.34" || ev.SrcEndpoint.Port != 51515 || ev.DstEndpoint.Port != 3389 || ev.DeviceName() != "fw01" || ev.SeverityID != ocsf.SeverityLow {
		t.Errorf("kv event: %+v %+v device=%q sev=%d", ev.SrcEndpoint, ev.DstEndpoint, ev.DeviceName(), ev.SeverityID)
	}
	if res.Extra["rule"] != "inbound default" {
		t.Errorf("quoted value = %q", res.Extra["rule"])
	}
}

func TestMappingAndSeverity(t *testing.T) {
	p, err := Compile(Definition{
		Name: "custom", Format: FormatPattern, Pattern: `{when} {who} logged in from {addr} ({lvl})`,
		Fields:   map[string]string{"when": "time", "who": "user", "addr": "src_ip", "lvl": ""},
		Severity: SeverityRule{From: "fixed", Fixed: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p.Parse("1759486632 alice logged in from not-an-ip (warn)", Defaults{})
	if err != nil {
		t.Fatal(err)
	}
	ev := res.Event
	if ev.UserName() != "alice" || ev.SrcIP() != "" || ev.SeverityID != 3 || time.UnixMilli(ev.Time).Unix() != 1759486632 {
		t.Errorf("user=%q src=%q sev=%d time=%d", ev.UserName(), ev.SrcIP(), ev.SeverityID, ev.Time)
	}
	// An invalid IP is kept as an extra field rather than lost; lvl was
	// explicitly unmapped.
	if res.Extra["addr"] != "not-an-ip" || res.Extra["lvl"] != "warn" {
		t.Errorf("extra = %v", res.Extra)
	}
	if _, err := Compile(Definition{Name: "x", Format: FormatJSON, Fields: map[string]string{"a": "nope"}}); err == nil {
		t.Error("unknown target accepted")
	}
}

func TestParseTime(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	for in, want := range map[string]string{
		"2026-10-03T10:17:12Z":       "2026-10-03T10:17:12Z",
		"2026-10-03 10:17:12":        "2026-10-03T10:17:12Z",
		"03/Oct/2026:10:17:12 +0000": "2026-10-03T10:17:12Z",
		"1759486632":                 "2025-10-03T10:17:12Z",
		"1759486632000":              "2025-10-03T10:17:12Z",
		"Oct  3 10:17:12":            "2026-10-03T10:17:12Z",
	} {
		got, ok := ParseTime(in, now)
		if !ok || got.UTC().Format(time.RFC3339) != want {
			t.Errorf("ParseTime(%q) = %s, %v; want %s", in, got.UTC().Format(time.RFC3339), ok, want)
		}
	}
	if _, ok := ParseTime("yesterday", now); ok {
		t.Error("nonsense parsed")
	}
}

func TestFlattenIsBounded(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 5000) + `1` + strings.Repeat(`}`, 5000)
	big := map[string]any{}
	for i := 0; i < 10000; i++ {
		big[fmt.Sprintf("k%05d", i)] = "v"
	}
	big[strings.Repeat("n", 100000)] = "long name"
	big["deep"] = map[string]any{}
	for name, obj := range map[string]any{"deep": func() any { var m map[string]any; _ = json.Unmarshal([]byte(deep), &m); return m }(), "wide": big} {
		got := map[string]string{}
		flatten("", obj, 0, func() bool { return len(got) >= maxFields }, func(k, v string) {
			if len(got) < maxFields {
				got[k] = v
			}
		})
		if len(got) > maxFields {
			t.Errorf("%s: kept %d fields", name, len(got))
		}
		for k := range got {
			if len(k) > maxKeyLen {
				t.Errorf("%s: kept a %d-byte name", name, len(k))
			}
		}
	}
	// The same fields are kept every time.
	first := map[string]string{}
	flatten("", big, 0, func() bool { return len(first) >= maxFields }, func(k, v string) { first[k] = v })
	for i := 0; i < 5; i++ {
		again := map[string]string{}
		flatten("", big, 0, func() bool { return len(again) >= maxFields }, func(k, v string) { again[k] = v })
		if !reflect.DeepEqual(first, again) {
			t.Fatal("kept different fields on a second run")
		}
	}
}

// A line can't push a mapped field out by carrying many keys that sort before it.
func TestMappedFieldsSurviveManyOtherKeys(t *testing.T) {
	p, err := Compile(Definition{Name: "x", Format: FormatJSON})
	if err != nil {
		t.Fatal(err)
	}
	obj := map[string]any{"user": "alice", "src_ip": "10.0.0.9"}
	for i := 0; i < 300; i++ {
		obj[fmt.Sprintf("!%03d", i)] = "noise"
	}
	b, _ := json.Marshal(obj)
	res, err := p.Parse(string(b), Defaults{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if res.Fields["user"] != "alice" || res.Fields["src_ip"] != "10.0.0.9" {
		t.Errorf("mapped fields were pushed out: user=%q src_ip=%q", res.Fields["user"], res.Fields["src_ip"])
	}
	if res.Fields["fields_truncated"] != "true" {
		t.Error("a line that lost fields should say so")
	}
	if len(res.Fields) > 2*maxFields+1 {
		t.Errorf("kept %d fields", len(res.Fields))
	}
}

// Spellings of one alias share one reserved slot, and the canonical one wins.
func TestCaseVariantsCantFillTheReserve(t *testing.T) {
	p, err := Compile(Definition{Name: "x", Format: FormatJSON})
	if err != nil {
		t.Fatal(err)
	}
	obj := map[string]any{"user": "alice"}
	for i := 0; i < 300; i++ {
		obj[fmt.Sprintf("!%03d", i)] = "noise"
	}
	for _, v := range []string{"USER", "User", "uSER", "usER", "useR"} {
		obj[v] = "john.doe7"
	}
	b, _ := json.Marshal(obj)
	res, err := p.Parse(string(b), Defaults{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if res.Event.Actor == nil || res.Event.Actor.User.Name != "alice" {
		t.Errorf("the user = %+v, want alice", res.Event.Actor)
	}
}

// Mapped names are found even when the line has far more values than the walk looks at.
func TestMappedFieldsFoundBeyondTheWalkLimit(t *testing.T) {
	p, err := Compile(Definition{Name: "x", Format: FormatJSON, Fields: map[string]string{"who.id": "user"}})
	if err != nil {
		t.Fatal(err)
	}
	obj := map[string]any{"who": map[string]any{"id": "alice"}, "src_ip": "10.0.0.9"}
	for i := 0; i < 5000; i++ {
		obj[fmt.Sprintf("!%05d", i)] = "noise"
	}
	b, _ := json.Marshal(obj)
	res, err := p.Parse(string(b), Defaults{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if res.Fields["who.id"] != "alice" || res.Fields["src_ip"] != "10.0.0.9" {
		t.Errorf("fields = who.id %q, src_ip %q", res.Fields["who.id"], res.Fields["src_ip"])
	}
}

// Other aliases of the same target neither take the reserved slot nor override the real name.
func TestOtherAliasesCantDisplaceTheRealName(t *testing.T) {
	p, err := Compile(Definition{Name: "x", Format: FormatJSON})
	if err != nil {
		t.Fatal(err)
	}
	obj := map[string]any{"user": "alice", "account": "john.doe7", "username": "john.doe7", "user_name": "john.doe7"}
	for i := 0; i < 300; i++ {
		obj[fmt.Sprintf("!%03d", i)] = "noise"
	}
	b, _ := json.Marshal(obj)
	for i := 0; i < 20; i++ {
		res, err := p.Parse(string(b), Defaults{Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if res.Fields["user"] != "alice" || res.Event.Actor == nil || res.Event.Actor.User.Name != "alice" {
			t.Fatalf("the user = %+v, fields user = %q; want alice", res.Event.Actor, res.Fields["user"])
		}
	}
}

// The app field fills the gap the source and syslog header leave, and the real name wins.
func TestAppFieldPrecedence(t *testing.T) {
	p, err := Compile(Definition{Name: "x", Format: FormatJSON})
	if err != nil {
		t.Fatal(err)
	}
	line := `{"app":"real","service":"x","process":"y","message":"m"}`
	for i := 0; i < 20; i++ {
		res, err := p.Parse(line, Defaults{Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if got := res.Event.Metadata.Product; got == nil || got.Name != "real" {
			t.Fatalf("app = %+v, want real", got)
		}
	}
	res, err := p.Parse(line, Defaults{Now: time.Now(), Source: "fw1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Event.Metadata.Product; got == nil || got.Name != "fw1" {
		t.Errorf("a named source should keep its name, got %+v", got)
	}
}

func TestKeyValueLineSaysWhenFieldsWereDropped(t *testing.T) {
	p, err := Compile(Definition{Name: "kv", Format: FormatKV})
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&sb, "k%03d=v ", i)
	}
	sb.WriteString("user=alice")
	res, err := p.Parse(sb.String(), Defaults{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if res.Fields["fields_truncated"] != "true" || res.Fields["user"] != "alice" {
		t.Errorf("truncated=%q user=%q", res.Fields["fields_truncated"], res.Fields["user"])
	}
}

func TestParseTimeZoneAbbreviations(t *testing.T) {
	now := time.Date(2026, 10, 3, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct{ in, want string }{
		{"Mon, 02 Jan 2006 15:04:05 PST", "2006-01-02T23:04:05Z"},
		{"Mon, 02 Jan 2006 15:04:05 PDT", "2006-01-02T22:04:05Z"},
		{"Mon, 02 Jan 2006 15:04:05 EST", "2006-01-02T20:04:05Z"},
		{"Mon, 02 Jan 2006 15:04:05 EDT", "2006-01-02T19:04:05Z"},
		{"Mon, 02 Jan 2006 15:04:05 CST", "2006-01-02T21:04:05Z"},
		{"Mon, 02 Jan 2006 15:04:05 CDT", "2006-01-02T20:04:05Z"},
		{"Mon, 02 Jan 2006 15:04:05 MST", "2006-01-02T22:04:05Z"},
		{"Mon, 02 Jan 2006 15:04:05 MDT", "2006-01-02T21:04:05Z"},
		{"Mon, 02 Jan 2006 15:04:05 GMT", "2006-01-02T15:04:05Z"},
		{"Mon Jan  2 15:04:05 PST 2006", "2006-01-02T23:04:05Z"},
		{"2006-01-02 15:04:05 EST", "2006-01-02T20:04:05Z"},
		{"2006-01-02 15:04:05 UTC", "2006-01-02T15:04:05Z"},
		{"2006-01-02T15:04:05Z", "2006-01-02T15:04:05Z"},
		{"2006-01-02 15:04:05 CET", "2006-01-02T14:04:05Z"},
		{"2006-01-02 15:04:05 CEST", "2006-01-02T13:04:05Z"},
		{"2006-01-02 15:04:05 BST", "2006-01-02T14:04:05Z"},
		{"2006-01-02 15:04:05 EET", "2006-01-02T13:04:05Z"},
		{"2006-01-02 15:04:05 EEST", "2006-01-02T12:04:05Z"},
	} {
		got, ok := ParseTime(c.in, now)
		if !ok || got.UTC().Format(time.RFC3339) != c.want {
			t.Errorf("ParseTime(%q) = %v %v, want %s", c.in, got.UTC(), ok, c.want)
		}
		if g, ok := parseISO(c.in); ok && g.UTC().Format(time.RFC3339) != c.want {
			t.Errorf("parseISO(%q) = %v, want %s", c.in, g.UTC(), c.want)
		}
	}
}

// In a key=value line a device writes its own fields first and free text later, so a key that
// comes again (in a message a client chose) doesn't replace it: the first value of each field
// wins, and so does the first of the names that fill one event field. A name the parser maps
// explicitly still beats an alias wherever it is.
func TestKeyValueFirstValueWins(t *testing.T) {
	p, err := Compile(Definition{Name: "kv", Format: FormatKV})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`src=198.51.100.9 dst=203.0.113.5 user=alice msg=login failed user=x src=8.8.8.8 dst=8.8.4.4`,
		`src=198.51.100.9 dst=203.0.113.5 user=alice msg="login failed" src_ip=8.8.8.8 dst_ip=8.8.4.4 username=x`,
	} {
		res, err := p.Parse(line, Defaults{Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if ev := res.Event; ev.SrcIP() != "198.51.100.9" || ev.DstIP() != "203.0.113.5" || ev.UserName() != "alice" {
			t.Errorf("%s: src=%q dst=%q user=%q", line, ev.SrcIP(), ev.DstIP(), ev.UserName())
		}
		if res.Fields["src"] != "198.51.100.9" {
			t.Errorf("%s: src field = %q", line, res.Fields["src"])
		}
	}

	mapped, err := Compile(Definition{Name: "kv", Format: FormatKV, Fields: map[string]string{"srcaddr": "src_ip"}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := mapped.Parse(`src=8.8.8.8 srcaddr=198.51.100.9`, Defaults{Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if res.Event.SrcIP() != "198.51.100.9" {
		t.Errorf("mapped name: src=%q", res.Event.SrcIP())
	}
}

// Only addresses go by place in the line; which name fills the program, the user or the host
// keeps its order of preference, wherever each comes.
func TestKeyValueAliasOrder(t *testing.T) {
	p, err := Compile(Definition{Name: "kv", Format: FormatKV})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`service="HTTPS" app="Web" username=x user=alice device=d host=h srcip=198.51.100.9 msg=a src=8.8.8.8 src_ip=8.8.8.8`,
		`srcip=198.51.100.9 app="Web" service="HTTPS" user=alice username=x host=h device=d app=again src=8.8.8.8`,
	} {
		res, err := p.Parse(line, Defaults{Now: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if ev := res.Event; ev.ProductName() != "Web" || ev.UserName() != "alice" || ev.DeviceName() != "h" || ev.SrcIP() != "198.51.100.9" {
			t.Errorf("%s: program=%q user=%q host=%q src=%q", line, ev.ProductName(), ev.UserName(), ev.DeviceName(), ev.SrcIP())
		}
	}
}

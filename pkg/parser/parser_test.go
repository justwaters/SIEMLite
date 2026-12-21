package parser

import (
	"strings"
	"testing"
	"time"

	"siemlite/pkg/ocsf"
)

func TestParseLine(t *testing.T) {
	now := time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC)
	d := Defaults{Now: now}

	t.Run("blank", func(t *testing.T) {
		if ParseLine("  \n", d) != nil {
			t.Fatal("blank line should yield nil")
		}
	})

	t.Run("rfc3164 failed ssh", func(t *testing.T) {
		line := "<38>Oct  2 11:58:01 web1 sshd[311]: Failed password for invalid user admin from 203.0.113.7 port 22 ssh2"
		ev := parse(t, line, d)
		if ev.SrcIP() != "203.0.113.7" {
			t.Errorf("src endpoint = %+v", ev.SrcEndpoint)
		}
		if ev.DeviceName() != "web1" || ev.ProductName() != "sshd" {
			t.Errorf("device = %+v, product = %q", ev.Device, ev.ProductName())
		}
		if ev.UserName() != "admin" {
			t.Errorf("user = %q", ev.UserName())
		}
		if ev.SeverityID != ocsf.SeverityMedium {
			t.Errorf("severity = %d", ev.SeverityID)
		}
		if ev.RawData != line {
			t.Error("raw line not preserved")
		}
		if got := time.UnixMilli(ev.Time).UTC().Format("01-02 15:04"); got != "10-02 11:58" {
			t.Errorf("time = %s", got)
		}
	})

	t.Run("syslog priority sets severity", func(t *testing.T) {
		ev := parse(t, "<10>Oct  2 11:00:00 db1 kernel: disk on fire", d)
		if ev.SeverityID != ocsf.SeverityHigh { // pri 10 -> severity 2
			t.Errorf("severity = %d", ev.SeverityID)
		}
	})

	t.Run("rfc5424 app name", func(t *testing.T) {
		ev := parse(t, "<34>1 2026-10-02T11:00:00Z fw01 pf 77 - - block in on em0 from 198.51.100.9", d)
		if ev.DeviceName() != "fw01" || ev.ProductName() != "pf" || ev.SrcIP() != "198.51.100.9" {
			t.Errorf("device = %q, product = %q, src = %q", ev.DeviceName(), ev.ProductName(), ev.SrcIP())
		}
	})

	t.Run("source default wins over tag", func(t *testing.T) {
		ev := parse(t, "Oct  2 11:58:01 web1 sshd[311]: hello", Defaults{Now: now, Source: "myapp"})
		if ev.ProductName() != "myapp" {
			t.Errorf("product = %q", ev.ProductName())
		}
	})

	t.Run("json app log", func(t *testing.T) {
		ev := parse(t, `{"ts":"2026-10-02T11:00:00Z","level":"error","msg":"db timeout"}`, d)
		if ev.SeverityID != ocsf.SeverityHigh || ev.Message != "db timeout" {
			t.Errorf("got sev=%d msg=%q", ev.SeverityID, ev.Message)
		}
	})

	t.Run("severity override", func(t *testing.T) {
		sev := ocsf.SeverityLow
		ev := parse(t, "fatal crash", Defaults{Now: now, SeverityID: &sev})
		if ev.SeverityID != ocsf.SeverityLow {
			t.Errorf("severity = %d", ev.SeverityID)
		}
	})
}

func TestParseLineMessage(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	d := Defaults{Now: now}
	cases := []struct{ name, line, message string }{
		{"3164 with PRI", "<38>Oct  3 11:58:01 web1 sshd[311]: Failed password for root from 203.0.113.7 port 22 ssh2", "Failed password for root from 203.0.113.7 port 22 ssh2"},
		{"3164 without PRI", "Oct  3 11:58:01 web1 sshd[311]: Failed password for root", "Failed password for root"},
		{"5424", "<34>1 2026-10-03T11:58:01Z host app 1234 ID47 [sd@1 a=\"b\"] hello there", "hello there"},
		{"5424 without PRI", "1 2026-10-03T11:58:01Z host app 1234 ID47 - hello there", "hello there"},
		{"no header", "user=jane.doe2 action=login", "user=jane.doe2 action=login"},
		{"PRI only", "<13>just a note", "<13>just a note"},
		{"ISO timestamp kept", "2026-10-04T13:42:07Z ERROR payment failed user=jane.doe2", "2026-10-04T13:42:07Z ERROR payment failed user=jane.doe2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if ev := parse(t, c.line, d); ev.Message != c.message {
				t.Errorf("message = %q, want %q", ev.Message, c.message)
			}
		})
	}
}

func TestParseLineHeaders(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	d := Defaults{Now: now}

	t.Run("iso timestamp and level is not a syslog header", func(t *testing.T) {
		line := "2026-10-04T13:42:07Z ERROR payment failed user=jane.doe2"
		ev := parse(t, line, d)
		if ev.Device != nil {
			t.Errorf("host = %+v, want none", ev.Device)
		}
		if got := time.UnixMilli(ev.Time).UTC().Format(time.RFC3339); got != "2026-10-04T13:42:07Z" {
			t.Errorf("time = %s", got)
		}
		if ev.SeverityID != ocsf.SeverityHigh {
			t.Errorf("severity = %d", ev.SeverityID)
		}
		if ev.Message != line || ev.UserName() != "jane.doe2" {
			t.Errorf("message = %q, user = %q", ev.Message, ev.UserName())
		}
	})

	t.Run("rfc5424", func(t *testing.T) {
		ev := parse(t, "<34>1 2026-10-03T11:58:01Z host app 1234 ID47 [sd@1 a=\"b\"] msg", d)
		if ev.DeviceName() != "host" || ev.ProductName() != "app" || ev.SeverityID != ocsf.SeverityHigh {
			t.Errorf("host = %q, product = %q, severity = %d", ev.DeviceName(), ev.ProductName(), ev.SeverityID)
		}
		if got := time.UnixMilli(ev.Time).UTC().Format(time.RFC3339); got != "2026-10-03T11:58:01Z" {
			t.Errorf("time = %s", got)
		}
	})

	t.Run("rfc5424 without PRI", func(t *testing.T) {
		ev := parse(t, "1 2026-10-03T11:58:01Z host app 1234 ID47 - msg", d)
		if ev.DeviceName() != "host" || ev.ProductName() != "app" {
			t.Errorf("host = %q, product = %q", ev.DeviceName(), ev.ProductName())
		}
	})

	for _, line := range []string{
		"<38>Oct  3 11:58:01 web1 sshd[311]: Failed password for root",
		"Oct  3 11:58:01 web1 sshd[311]: Failed password for root",
	} {
		t.Run("rfc3164 "+line[:4], func(t *testing.T) {
			ev := parse(t, line, d)
			if ev.DeviceName() != "web1" || ev.ProductName() != "sshd" {
				t.Errorf("host = %q, product = %q", ev.DeviceName(), ev.ProductName())
			}
			if got := time.UnixMilli(ev.Time).UTC().Format("01-02 15:04:05"); got != "10-03 11:58:01" {
				t.Errorf("time = %s", got)
			}
		})
	}
}

func parse(t *testing.T, line string, d Defaults) *ocsf.Event {
	t.Helper()
	ev := ParseLine(line, d)
	if ev == nil {
		t.Fatal("nil event")
	}
	if err := ev.Prepare(); err != nil {
		t.Fatalf("event invalid: %v", err)
	}
	return ev
}

func TestPlainLine(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)

	if PlainLine("  \r\n", Defaults{Now: now}) != nil {
		t.Fatal("blank line should yield nil")
	}

	for _, line := range []string{
		"<38>Oct  3 11:58:01 web1 sshd[311]: Failed password for root from 203.0.113.7 port 22 ssh2",
		"2026-10-04T13:42:07Z ERROR payment failed user=jane.doe2",
		`{"level":"error","msg":"boom","user":"jane.doe2","src_ip":"198.51.100.9"}`,
		"1 2026-10-03T11:58:01Z host app 1234 ID47 - fatal",
	} {
		ev := PlainLine(line+"\r\n", Defaults{Now: now})
		if ev == nil {
			t.Fatalf("nil event for %q", line)
		}
		if err := ev.Prepare(); err != nil {
			t.Fatalf("event invalid: %v", err)
		}
		if ev.Message != line || ev.RawData != line {
			t.Errorf("message = %q, raw = %q", ev.Message, ev.RawData)
		}
		if ev.Time != now.UnixMilli() || ev.SeverityID != ocsf.SeverityInformational {
			t.Errorf("time = %d, severity = %d for %q", ev.Time, ev.SeverityID, line)
		}
		if ev.CategoryUID != ocsf.CategoryApplicationActivity || ev.ClassUID != 6003 {
			t.Errorf("category = %d, class = %d", ev.CategoryUID, ev.ClassUID)
		}
		if ev.SrcEndpoint != nil || ev.DstEndpoint != nil || ev.Device != nil || ev.Actor != nil || ev.Unmapped != nil || ev.Metadata.Product != nil {
			t.Errorf("detected something in %q: %+v", line, ev)
		}
	}

	t.Run("explicit defaults apply", func(t *testing.T) {
		sev := ocsf.SeverityLow
		ev := PlainLine("fatal crash", Defaults{Now: now, Source: "myapp", SeverityID: &sev})
		if ev.ProductName() != "myapp" || ev.SeverityID != ocsf.SeverityLow {
			t.Errorf("product = %q, severity = %d", ev.ProductName(), ev.SeverityID)
		}
	})
}

// rsyslog's default file format (RFC 3339 time, host, tag) is a syslog header:
// the host and program are read and the message is what follows the tag. A
// level word after a timestamp is not a host.
func TestParseLineRsyslogFormat(t *testing.T) {
	for _, tc := range []struct {
		line, host, app, message string
		hostKnown                bool
	}{
		{`2026-10-03T11:58:01.123456+00:00 web1 sshd[311]: Failed password for root from 203.0.113.7`, "web1", "sshd", "Failed password for root from 203.0.113.7", true},
		{`2026-10-03T11:58:01Z web1 CRON[9]: (root) CMD (run-parts /etc/cron.hourly)`, "web1", "CRON", "(root) CMD (run-parts /etc/cron.hourly)", true},
		{`2026-10-04T13:42:07Z ERROR payment failed user=jane.doe2`, "", "", `2026-10-04T13:42:07Z ERROR payment failed user=jane.doe2`, false},
		{`2026-10-04T13:42:07Z ERROR payment: card declined`, "", "", `2026-10-04T13:42:07Z ERROR payment: card declined`, false},
	} {
		ev := ParseLine(tc.line, Defaults{Now: time.Date(2026, 10, 5, 0, 0, 0, 0, time.UTC)})
		if (ev.Device != nil) != tc.hostKnown || (tc.hostKnown && ev.Device.Hostname != tc.host) {
			t.Errorf("%q: host %+v, want %q", tc.line, ev.Device, tc.host)
		}
		if tc.app != "" && (ev.Metadata.Product == nil || ev.Metadata.Product.Name != tc.app) {
			t.Errorf("%q: program %+v, want %q", tc.line, ev.Metadata.Product, tc.app)
		}
		if ev.Message != tc.message {
			t.Errorf("%q: message %q, want %q", tc.line, ev.Message, tc.message)
		}
		if ev.Time == 0 || time.UnixMilli(ev.Time).UTC().Year() != 2026 {
			t.Errorf("%q: time %d", tc.line, ev.Time)
		}
	}
}

// A JSON line's other values are kept with the event, since its original
// line is removed after a while.
func TestJSONLineKeepsOtherValues(t *testing.T) {
	ev := ParseLine(`{"time":"2026-11-05T23:01:14Z","msg":"approved","level":"info","id":2332,"meta":{"reason":"Per chat","requested_by":"C H"},"tags":["a","b"]}`, Defaults{Now: time.Now()})
	got := ev.ExtraFields()
	want := map[string]string{"id": "2332", "meta.reason": "Per chat", "meta.requested_by": "C H", "tags": `["a","b"]`}
	if len(got) != len(want) {
		t.Fatalf("extra fields = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if ev.Message != "approved" {
		t.Errorf("message = %q", ev.Message)
	}
}

// An OCSF line keeps what the stored event has no column for: ports, the
// activity, other device details.
func TestOCSFLineKeepsOtherValues(t *testing.T) {
	ev := ParseLine(`{"time":1793983830191,"category_uid":3,"class_uid":3002,"activity_id":99,"severity_id":1,"message":"in",`+
		`"src_endpoint":{"ip":"10.0.0.1","port":443},"device":{"hostname":"h1","ip":"10.0.0.9"},"actor":{"user":{"name":"a@b","uid":"u1"}}}`, Defaults{Now: time.Now()})
	got := ev.ExtraFields()
	for k, v := range map[string]string{"activity_id": "99", "src_endpoint.port": "443", "device.ip": "10.0.0.9", "actor.user.uid": "u1"} {
		if got[k] != v {
			t.Errorf("%s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	for _, k := range []string{"time", "message", "src_endpoint.ip", "actor.user.name", "device.hostname", "category_uid"} {
		if _, ok := got[k]; ok {
			t.Errorf("%s is a stored column and shouldn't be repeated as a field", k)
		}
	}
}

// The source address is the one the daemon names, not one a client put in the text: a user name,
// a banner, a disconnect message, a URL or a HELO. sshd writes the address after the user name, so
// with a user name before it the last named address counts; web servers, mail servers and
// key=value devices write it first, so otherwise the first one counts. An address inside the user
// name is never used.
func TestParseLineSourceAddressIgnoresClientText(t *testing.T) {
	d := Defaults{Now: time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)}
	const ssh = "Oct  2 11:58:01 web1 sshd[311]: "
	for _, c := range []struct{ name, line, src, dst string }{
		{"user name is an address", ssh + "Failed password for invalid user 8.8.8.8 from 198.51.100.9 port 22 ssh2", "198.51.100.9", ""},
		{"user name holds from-port", ssh + "Invalid user a from 8.8.8.8 port 22 from 198.51.100.9 port 4711", "198.51.100.9", ""},
		{"user name holds src=", ssh + "Failed password for invalid user src=8.8.8.8 from 198.51.100.9 port 22 ssh2", "198.51.100.9", ""},
		{"user name holds a client marker", ssh + "Invalid user [client 8.8.8.8 from 198.51.100.9 port 22", "198.51.100.9", ""},
		{"closed by user with address", ssh + "Connection closed by invalid user x 8.8.8.8 port 1 198.51.100.9 port 22 [preauth]", "198.51.100.9", ""},
		{"disconnected user is an address", ssh + "Disconnected from invalid user 8.8.8.8 198.51.100.9 port 22 [preauth]", "198.51.100.9", ""},
		{"disconnect message after the address", ssh + "Received disconnect from 198.51.100.9 port 22:11: Failed password for root from 8.8.8.8 port 22 [preauth]", "198.51.100.9", ""},
		{"banner before the address", ssh + "Bad protocol version identification 'x from 8.8.8.8 port 22' from 198.51.100.9 port 4711", "198.51.100.9", ""},
		{"sshd's own address", ssh + `Connection from 198.51.100.9 port 4711 on 10.0.0.5 port 22 rdomain ""`, "198.51.100.9", "10.0.0.5"},
		{"PAM rhost", ssh + "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.9  user=root", "198.51.100.9", ""},
		{"access log", `198.51.100.9 - x for root from 8.8.8.8 port 22 [03/Oct/2026:10:17:12 +0000] "GET /from 8.8.8.8 HTTP/1.1" 404 512 "-" "client 8.8.8.8"`, "198.51.100.9", ""},
		{"nginx error", `<11>Oct  2 11:58:01 web1 nginx: 2026/10/02 11:58:01 [error] 7#7: *1 open() "/srv/www/for x from 8.8.8.8 port 22" failed (2: No such file or directory), client: 198.51.100.9, server: _, request: "GET /from%208.8.8.8 HTTP/1.1", host: "example.com"`, "198.51.100.9", ""},
		{"apache error", `[Fri Oct 02 11:58:01.123 2026] [core:info] [pid 7] [client 198.51.100.9:4711] AH00128: File does not exist: /srv/www/x from 8.8.8.8 port 22`, "198.51.100.9", ""},
		{"postfix helo", `Oct  2 11:58:01 mx1 postfix/smtpd[9]: NOQUEUE: reject: RCPT from unknown[198.51.100.9]: 554 5.7.1 <a@example.com>: Relay access denied; from=<x@example.org> to=<a@example.com> proto=ESMTP helo=<from x[8.8.8.8]>`, "198.51.100.9", ""},
		{"key=value repeated", `src=198.51.100.9 dst=203.0.113.5 action=deny msg=login failed user=x src=8.8.8.8 dst=8.8.4.4`, "198.51.100.9", "203.0.113.5"},
		{"pf", `<134>1 2026-10-02T11:58:01Z fw01 pf 77 - - block in on em0 from 198.51.100.9 to 203.0.113.5`, "198.51.100.9", "203.0.113.5"},
		{"iptables", `Oct  2 11:58:01 fw1 kernel: [12345.678] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=198.51.100.9 DST=203.0.113.5 LEN=60 PROTO=TCP SPT=4711 DPT=22`, "198.51.100.9", "203.0.113.5"},
		{"only the user name", "login: user 8.8.8.8 signed in", "", ""},
		{"no markers", "ping 198.51.100.9 203.0.113.5 ok", "198.51.100.9", "203.0.113.5"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ev := parse(t, c.line, d)
			if ev.SrcIP() != c.src || ev.DstIP() != c.dst {
				t.Errorf("src = %q, dst = %q; want %q, %q", ev.SrcIP(), ev.DstIP(), c.src, c.dst)
			}
		})
	}
}

// Text a client chooses (a user name with quotes, an unclosed quote, a fake "from" or "client:"
// marker, an address before the real one) can't steer which address is the source: the program's
// own fixed markers decide, and the injected address never becomes src_ip or dst_ip.
func TestParseLineSourceAddressAdversarial(t *testing.T) {
	d := Defaults{Now: time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)}
	const ssh = "Oct  2 11:58:01 web1 sshd[311]: "
	const real = "198.51.100.9"
	for _, c := range []struct{ name, line string }{
		{"quote in the user name", ssh + `Failed password for invalid user a" from 8.8.8.8 port 22 b" from ` + real + ` port 4711 ssh2`},
		{"unclosed double quote", ssh + `Failed password for invalid user a"b from ` + real + ` port 4711 ssh2`},
		{"unclosed quote then address", ssh + `Invalid user a" from 8.8.8.8 port 22 from ` + real + ` port 4711`},
		{"unclosed single quote", ssh + `Invalid user 'x from 8.8.8.8 port 22 from ` + real + ` port 4711 [preauth]`},
		{"fake client marker", ssh + `Failed password for invalid user client: 8.8.8.8, server: x from ` + real + ` port 22 ssh2`},
		{"fake from marker", ssh + `Failed password for from 8.8.8.8 port 1 from ` + real + ` port 22 ssh2`},
		{"user name with address and port", ssh + `Connection closed by invalid user 8.8.8.8 port 1 x ` + real + ` port 22 [preauth]`},
		{"address before the real one", ssh + `Invalid user x 8.8.8.8 ` + real + ` port 22 [preauth]`},
		{"disconnect text with a quote", ssh + `Received disconnect from ` + real + ` port 22:11: "bye from 8.8.8.8 port 22`},
		{"pam user with rhost=", ssh + `pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=` + real + `  user=root rhost=8.8.8.8 user=x`},
		{"apache with a fake marker after", `[Fri Oct 02 11:58:01.123 2026] [core:info] [pid 7] [client ` + real + `:4711] AH00128: File does not exist: /x" [client 8.8.8.8] from 8.8.8.8 port 22`},
		{"nginx referrer", `<11>Oct  2 11:58:01 web1 nginx: 2026/10/02 11:58:01 [error] 7#7: *1 open() "/srv/www/x" failed (2: No such file or directory), client: ` + real + `, server: _, request: "GET / HTTP/1.1", host: "example.com", referrer: "http://x/ client: 8.8.8.8, server: y"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			ev := parse(t, c.line, d)
			if ev.SrcIP() != real {
				t.Errorf("src = %q, want %q", ev.SrcIP(), real)
			}
			if ev.DstIP() == "8.8.8.8" {
				t.Errorf("dst = the injected address")
			}
		})
	}
}

// A fixed marker is only read on a line from the program that writes it: another program's
// line (or a user name or request path) can't forge an nginx, sshd or PAM marker, and an
// unclosed quote can't make a line lose its source.
func TestParseLineForgedMarkersAndLostSource(t *testing.T) {
	d := Defaults{Now: time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)}
	const real = "198.51.100.9"
	nginxTail := `, client: 8.8.8.8, server: _, request: "GET / HTTP/1.1", host: "h"`
	for _, c := range []struct{ name, line string }{
		{"nginx marker in another program's line", `Oct  2 11:58:01 app1 shop[5]: login from ` + real + ` as "x` + nginxTail},
		{"nginx marker in a login message", `Oct  2 11:58:01 app1 shop[5]: request from ` + real + ` path /x` + nginxTail},
		{"sshd tail in another program's line", `Oct  2 11:58:01 app1 shop[5]: login failed for x 8.8.8.8 port 22 ssh2 from ` + real + ` port 4711 on web`},
		{"sshd tail at the end of another program's line", `Oct  2 11:58:01 app1 shop[5]: connection from ` + real + ` port 4711 user 8.8.8.8 port 22`},
		{"pam rhost in another program's line", `Oct  2 11:58:01 app1 shop[5]: denied from ` + real + ` ruser=x rhost=8.8.8.8`},
		{"pam rhost with a user containing rhost=", `Oct  2 11:58:01 web1 sshd[311]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=` + real + `  user=a rhost=8.8.8.8 user=b`},
		{"nginx forged in the referrer", `<11>Oct  2 11:58:01 web1 nginx: 2026/10/02 11:58:01 [error] 7#7: *1 open() "/srv/www/x" failed (2: No such file or directory)` + strings.Replace(nginxTail, "8.8.8.8", real, 1) + `, referrer: "http://x/"` + nginxTail},
		{"nginx forged in the path", `<11>Oct  2 11:58:01 web1 nginx: 2026/10/02 11:58:01 [error] 7#7: *1 open() "/srv/www/x` + nginxTail + `" failed (2: No such file or directory), client: ` + real + `, server: _, request: "GET /x HTTP/1.1", host: "h"`},
		{"unclosed quote before the real address", `Oct  2 11:58:01 app1 shop[5]: user "x logged in from ` + real},
		{"unclosed single quote before the real address", `Oct  2 11:58:01 app1 shop[5]: hello 'x client ` + real + ` 8.8.8.8`},
		{"sshd unclosed quote user", `Oct  2 11:58:01 web1 sshd[311]: Failed password for invalid user a"b from ` + real + ` port 4711 ssh2`},
	} {
		t.Run(c.name, func(t *testing.T) {
			ev := parse(t, c.line, d)
			if ev.SrcIP() != real {
				t.Errorf("src = %q, want %q", ev.SrcIP(), real)
			}
			if ev.DstIP() == "8.8.8.8" {
				t.Errorf("dst = the injected address")
			}
		})
	}
}

// A long line full of quotes, open quotes and addresses is read in about linear time: eight
// times the line takes about eight times as long, not sixty-four.
func TestEndpointsLinearTime(t *testing.T) {
	took := func(n int) time.Duration {
		body := strings.Repeat(`'a' "b" <c> `, n) + `\" for x ` + strings.Repeat(`from 198.51.100.9 port 22 `, n) + `"\"\"'`
		best := time.Duration(1 << 62)
		for range 3 {
			start := time.Now()
			if src, _ := endpoints(body, 0, [2]int{-1, -1}); src != "198.51.100.9" {
				t.Fatalf("src = %q", src)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	small, large := took(2000), took(16000)
	if ratio := float64(large) / float64(small); ratio > 20 {
		t.Errorf("8x the line took %.0fx as long (%v, %v)", ratio, small, large)
	}
}

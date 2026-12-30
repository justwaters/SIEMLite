package parser

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	v4Client = "198.51.100.9"
	v6Client = "2001:db8::9"
	injected = "8.8.8.8" // what a client tries to make the source
)

var sourceNow = time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)

func sourceOf(line, source string) (src, dst string) {
	ev := ParseLine(line, Defaults{Source: source, Now: sourceNow})
	return ev.SrcIP(), ev.DstIP()
}

// firstIPv4 is how the source was chosen before fixed places were read: the first IPv4 address.
func firstIPv4(line string) string {
	body := line
	if h, ok := splitSyslog(line, sourceNow); ok {
		body = h.rest
	}
	for _, a := range ipv4.FindAllString(body, 2) {
		if _, err := netip.ParseAddr(a); err == nil {
			return a
		}
	}
	return ""
}

// clientLines are the messages of each program we know, with @A for the address it writes and @X
// for text the client chose.
var clientLines = []struct{ name, line string }{
	{"sshd failed", `<38>Oct  2 11:58:01 web1 sshd[311]: Failed password for invalid user @X from @A port 4711 ssh2`},
	{"sshd-session", `Oct  2 11:58:01 web1 sshd-session[311]: Failed password for @X from @A port 4711 ssh2`},
	{"sshd rfc5424", `<38>1 2026-10-02T11:58:01Z web1 sshd 311 - - Invalid user @X from @A port 4711`},
	{"sshd rsyslog file", `2026-10-02T11:58:01.123456+00:00 web1 sshd[311]: Invalid user @X from @A port 4711`},
	{"sshd no year, other time", `2026-10-02 11:58:01 web1 sshd[311]: Invalid user @X from @A port 4711`},
	{"sshd bare tag", `sshd: Failed password for @X from @A port 4711 ssh2`},
	{"sshd no tag", `Failed password for invalid user @X from @A port 4711 ssh2`},
	{"sshd old, no port", `Oct  2 11:58:01 web1 sshd[311]: Invalid user @X from @A`},
	{"sshd key", `Oct  2 11:58:01 web1 sshd[311]: Failed publickey for invalid user @X from @A port 4711 ssh2: RSA SHA256:abcdef`},
	{"sshd certificate", `Oct  2 11:58:01 web1 sshd[311]: Failed publickey for bob from @A port 4711 ssh2: RSA-CERT SHA256:abc ID @X (serial 0) CA RSA SHA256:def`},
	{"sshd attempts", `Oct  2 11:58:01 web1 sshd[311]: error: maximum authentication attempts exceeded for invalid user @X from @A port 4711 ssh2 [preauth]`},
	{"sshd PAM", `Oct  2 11:58:01 web1 sshd[311]: error: PAM: Authentication failure for illegal user @X from @A`},
	{"sshd closed", `Oct  2 11:58:01 web1 sshd[311]: Connection closed by invalid user @X @A port 4711 [preauth]`},
	{"sshd reset", `Oct  2 11:58:01 web1 sshd[311]: Connection reset by authenticating user @X @A port 4711 [preauth]`},
	{"sshd disconnected", `Oct  2 11:58:01 web1 sshd[311]: Disconnected from user @X @A port 4711`},
	{"sshd disconnecting", `Oct  2 11:58:01 web1 sshd[311]: Disconnecting invalid user @X @A port 4711: Too many authentication failures [preauth]`},
	{"sshd change of user", `Oct  2 11:58:01 web1 sshd[311]: Disconnecting invalid user a @A port 4711: Change of username or service not allowed: (a,ssh-connection) -> (@X,ssh-connection) [preauth]`},
	{"sshd change of user, first", `Oct  2 11:58:01 web1 sshd[311]: Disconnecting invalid user @X @A port 4711: Change of username or service not allowed: (@X,ssh-connection) -> (b,ssh-connection) [preauth]`},
	{"sshd disconnect text", `Oct  2 11:58:01 web1 sshd[311]: Received disconnect from @A port 4711:11: @X [preauth]`},
	{"sshd old disconnect", `Oct  2 11:58:01 web1 sshd[311]: Received disconnect from @A: 11: @X`},
	{"sshd banner", `Oct  2 11:58:01 web1 sshd[311]: Bad protocol version identification '@X' from @A port 4711`},
	{"sshd negotiate", `Oct  2 11:58:01 web1 sshd[311]: Unable to negotiate with @A port 4711: no matching key exchange method found. Their offer: @X [preauth]`},
	{"sshd repeated", `Oct  2 11:58:01 web1 sshd[311]: message repeated 2 times: [ Failed password for invalid user @X from @A port 4711 ssh2]`},
	{"PAM sshd", `Oct  2 11:58:01 web1 sshd[311]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=@A  user=@X`},
	{"PAM more", `Oct  2 11:58:01 web1 sshd[311]: PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=@A  user=@X`},
	{"PAM vsftpd", `Oct  2 11:58:01 web1 vsftpd[311]: pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=@X rhost=@A  user=@X`},
	{"nginx path", `<11>Oct  2 11:58:01 web1 nginx: 2026/10/02 11:58:01 [error] 7#7: *1 open() "/srv/www/@X" failed (2: No such file or directory), client: @A, server: _, request: "GET /x HTTP/1.1", host: "h"`},
	{"nginx no header", `2026/10/02 11:58:01 [error] 7#7: *1 open() "/srv/www/@X" failed (2: No such file or directory), client: @A, server: _, request: "GET /x HTTP/1.1", host: "h"`},
	{"nginx HTTP/1.0", `Oct  2 11:58:01 web1 nginx: 2026/10/02 11:58:01 [error] 7#7: *1 open() "/srv/www/@X" failed (2: No such file or directory), client: @A, server: _, request: "GET /x HTTP/1.0"`},
	{"nginx user", `Oct  2 11:58:01 web1 nginx: 2026/10/02 11:58:01 [error] 7#7: *1 user "@X" was not found in "/etc/nginx/pw", client: @A, server: _, request: "GET / HTTP/1.1", host: "h"`},
	{"nginx referrer", `Oct  2 11:58:01 web1 nginx: 2026/10/02 11:58:01 [error] 7#7: *1 directory index is forbidden, client: @A, server: _, request: "GET / HTTP/1.1", host: "h", referrer: "@X"`},
	{"apache error", `[Fri Oct 02 11:58:01.123 2026] [core:info] [pid 7:tid 8] [client @A:4711] AH00128: File does not exist: /srv/www/@X`},
	{"apache error, code", `[Fri Oct 02 11:58:01.123 2026] [core:error] [pid 7] (13)Permission denied: [client @A:4711] AH00035: access to /@X denied`},
	{"apache 2.2 error", `Oct  2 11:58:01 web1 httpd: [Fri Oct 02 11:58:01 2026] [error] [client @A] File does not exist: /srv/www/@X`},
	{"access path", `@A - - [02/Oct/2026:11:58:01 +0000] "GET /?src=@X HTTP/1.1" 404 5 "-" "curl"`},
	{"access user", `@A - @X [02/Oct/2026:11:58:01 +0000] "GET / HTTP/1.1" 401 5 "-" "curl"`},
	{"access agent, tagged", `Oct  2 11:58:01 web1 nginx: @A - - [02/Oct/2026:11:58:01 +0000] "GET / HTTP/1.1" 200 5 "@X" "@X"`},
	{"access with vhost", `www.example.com:443 @A - @X [02/Oct/2026:11:58:01 +0000] "GET /?src=@X HTTP/1.1" 200 5 "-" "@X"`},
	{"postfix SASL user", `Oct  2 11:58:01 mx postfix/smtpd[9]: warning: unknown[@A]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=@X`},
	{"postfix HELO", `Oct  2 11:58:01 mx postfix/smtpd[9]: NOQUEUE: reject: RCPT from unknown[@A]: 554 5.7.1 <a@example.com>: Relay access denied; from=<@X> to=<a@example.com> proto=ESMTP helo=<@X>`},
	{"postfix client", `Oct  2 11:58:01 mx postfix/submission/smtpd[9]: 4F2A1: client=unknown[@A], sasl_method=PLAIN, sasl_username=@X`},
	{"postfix command", `Oct  2 11:58:01 mx postfix/smtpd[9]: warning: non-SMTP command from unknown[@A]: @X`},
	{"postfix header check", `Oct  2 11:58:01 mx postfix/cleanup[9]: 4F2A1: warning: header Subject: @X from unknown[@A]; from=<a@example.com> to=<b@example.com> proto=ESMTP helo=<x>`},
	{"postscreen", `Oct  2 11:58:01 mx postfix/postscreen[9]: PREGREET 14 after 0.1 from [@A]:4711: @X`},
	{"dovecot", `Oct  2 11:58:01 mx dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<@X>, method=PLAIN, rip=@A, lip=192.0.2.1, session=<abc>`},
	{"dovecot auth", `Oct  2 11:58:01 mx dovecot: auth: passwd-file(@X,@A,<abc>): unknown user`},
	{"dovecot auth, no session", `Oct  2 11:58:01 mx dovecot: auth: passwd-file(@X,@A): unknown user`},
	{"dropbear", `Oct  2 11:58:01 r dropbear[9]: Bad password attempt for '@X' from @P`},
	{"dropbear unknown user", `Oct  2 11:58:01 r dropbear[9]: Login attempt for nonexistent user '@X' from @P`},
	{"dropbear exit", `Oct  2 11:58:01 r dropbear[9]: Exit before auth from <@P>: (user '@X', 1 fails): Exited normally`},
	{"vsftpd", `Fri Oct  2 11:58:01 2026 [pid 9] [@X] FAIL LOGIN: Client "@A"`},
	{"vsftpd syslog", `Oct  2 11:58:01 f vsftpd[9]: [@X] FAIL LOGIN: Client "@A"`},
	{"vsftpd command", `Fri Oct  2 11:58:01 2026 [pid 9] FTP command: Client "@A", "USER @X"`},
}

func fill(line, addr, text string) string {
	withPort := addr + ":4711"
	if strings.Contains(addr, ":") {
		withPort = "[" + addr + "]:4711"
	}
	return strings.NewReplacer("@A", addr, "@P", withPort, "@X", text).Replace(line)
}

// A program's own address is read for IPv4 and IPv6 clients, and a host name in its place gives none.
func TestKnownFormatsSource(t *testing.T) {
	for _, c := range clientLines {
		t.Run(c.name, func(t *testing.T) {
			for _, addr := range []string{v4Client, v6Client} {
				line := fill(c.line, addr, "bob")
				if src, dst := sourceOf(line, ""); src != addr || dst != "" && dst != "192.0.2.1" {
					t.Errorf("src = %q, dst = %q, want %q\n%s", src, dst, addr, line)
				}
			}
			if src, _ := sourceOf(fill(c.line, "::ffff:"+v4Client, "bob"), ""); src != v4Client {
				t.Errorf("IPv4-mapped: src = %q", src)
			}
			if src, _ := sourceOf(fill(c.line, "client.example.net", "bob"), ""); src != "" {
				t.Errorf("a host name gave src = %q", src)
			}
		})
	}
}

// Whatever the client writes, in any place it can write to and whether it comes over IPv4, IPv6 or
// is logged by name, the source is the program's address or none, never the client's text. The
// payloads hold every format's own marker.
func TestKnownFormatsCannotBeSteered(t *testing.T) {
	payloads := []string{
		`@I`, `from @I`, `x from @I port 22`, `x from @I port 22 ssh2`, `x from @I port 22 "`, `x" from @I port 22 "`,
		`x' from @I port 22 '`, `x from @I port 1 ssh2: RSA SHA256:x`, `x @I port 22 [preauth]`, `x @I port 1`,
		`x @I port 1: Too many authentication failures`, `x @I port 1: Change of username or service not allowed: (x,`,
		`src=@I`, `src="@I"`, `client @I`, `client: @I`, `[client @I]`, `[client @I:1] x`, `rhost=@I`,
		` rhost=@I  user=x`, `x ruser= rhost=@I z`, `x rhost=@I`,
		`x, client: @I, server: _, request: "GET / HTTP/1.1", host: "h"`,
		`x, client: @I, server: _, request: "GET / HTTP/1.1", host: "h", referrer: "`,
		`x" failed (2: No such file or directory), client: @I, server: _`,
		`x, client: @I, server: ` + strings.Repeat("a", 300),
		`x[@I]`, `x[@I]: SASL`, `x from h[@I]; from=<`, `client=x[@I]`, `rip=@I`, `x>, method=PLAIN, rip=@I, lip=@I, session=<x`,
		`a,@I`, `a,@I,<x>`, `a,@I,<x>): unknown user (`, `x] FAIL LOGIN: Client "@I`, `x] FAIL LOGIN: Client "@I" [`,
		`x: Client "@I"`, `x' from @I:1`, `x from <@I:1>`, `- - [02/Oct/2026:11:58:01 +0000] @I`, `@I - - [02/Oct/2026:11:58:01 +0000] "`,
		`to @I`, `-> @I`, `dst=@I`, `] times: [ from @I port 1 ssh2]`,
	}
	for _, c := range clientLines {
		t.Run(c.name, func(t *testing.T) {
			kept := 0
			for _, addr := range []string{v4Client, v6Client, "client.example.net"} {
				for _, p := range payloads {
					line := fill(c.line, addr, strings.ReplaceAll(p, "@I", injected))
					for _, source := range []string{"", "auth logs", "nginx"} {
						if source != "" && strings.Contains(c.name, "no tag") && source != "auth logs" {
							continue
						}
						src, dst := sourceOf(line, source)
						if src != "" && src != addr || dst == injected {
							t.Errorf("source %q: src = %q, dst = %q\n%s", source, src, dst, line)
						}
						if src == addr {
							kept++
						}
					}
				}
			}
			if kept == 0 {
				t.Error("no payload kept the real source, so the test shows nothing")
			}
		})
	}
	// nginx cuts a line at 2048 bytes, which can take its own ", client:" away.
	long := `2026/10/02 11:58:01 [error] 7#7: *1 open() "/srv/www/x, client: 8.8.8.8, server: ` + strings.Repeat("a", 2048)
	if src, _ := sourceOf(long[:2048], ""); src != "" {
		t.Errorf("a cut nginx line gave src = %q", src)
	}
}

// Lines in formats we don't know give what they always gave, their first address: no marker or
// quote in text a client wrote after it makes another one win. The regressions of the first
// version of this change are here.
func TestOtherFormatsKeepTheFirstAddress(t *testing.T) {
	for _, line := range []string{
		`https 2026-10-02T11:58:01.1Z app/lb/1 198.51.100.9:4711 10.0.0.1:80 0.0 0.0 0.0 200 200 1 1 "GET https://x:443/?src=8.8.8.8 HTTP/1.1" "client 8.8.8.8"`,
		`2026-10-02T11:58:01Z 198.51.100.9 "GET /?src=8.8.8.8 HTTP/1.1" 200`,
		`date=2026-10-02 time=11:58:01 devname="fw" action="ssl-login-fail" remip=198.51.100.9 user="src=8.8.8.8" msg="x"`,
		`date=2026-10-02 time=11:58:01 devname="fw" srcip=198.51.100.9 dstip=203.0.113.5 msg="from 8.8.8.8"`,
		`Oct  2 11:58:01 fw app[1]: blocked access for 198.51.100.9 too many failures`,
		`Oct  2 11:58:01 fw charon: 5[IKE] no config found for 198.51.100.9`,
		`Oct  2 11:58:01 fw %ASA-6-605004: Login denied from 198.51.100.9/4711 to outside:203.0.113.5/ssh for user "x"`,
		`Oct  2 11:58:01 fw %ASA-4-106023: Deny tcp src outside:198.51.100.9/4711 dst inside:203.0.113.5/22 by access-group "x"`,
		`Oct  2 11:58:01 fw %ASA-6-106100: access-list a denied tcp outside/198.51.100.9(4711) -> inside/203.0.113.5(22) hit-cnt 1`,
		`Oct  2 11:58:01 fw kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=198.51.100.9 DST=203.0.113.5 LEN=60`,
		`Oct  2 11:58:01 pa 1,2026/10/02 11:58:01,0011,TRAFFIC,drop,1,2026/10/02 11:58:01,198.51.100.9,203.0.113.5,0.0.0.0,0.0.0.0,rule from 8.8.8.8`,
		`Oct  2 11:58:01 lb haproxy[9]: 198.51.100.9:4711 [02/Oct/2026:11:58:01.123] fe be/srv 0/0/0/1/1 200 5 - - ---- "GET /?src=8.8.8.8 HTTP/1.1"`,
		`Oct  2 11:58:01 vpn openvpn[9]: 198.51.100.9:4711 TLS Error: from 8.8.8.8`,
		`Oct  2 11:58:01 ns named[9]: client @0x7f 198.51.100.9#53 (example.com): query (cache) 'x/A/IN' denied`,
		`Oct  2 11:58:01 ns dnsmasq[9]: query[A] example.com from 198.51.100.9`,
		`Oct  2 11:58:01 fw dhcpd: DHCPACK on 198.51.100.9 to 00:11:22:33:44:55 via eth0`,
		`Oct  2 11:58:01 h fail2ban.actions[9]: NOTICE [sshd] Ban 198.51.100.9`,
		`msg="Connection from 198.51.100.9 closed" server=10.0.0.5`,
		`<134>1 2026-10-02T11:58:01Z fw01 pf 77 - - block in on em0 from 198.51.100.9 to 203.0.113.5`,
		`[Fri Oct 02 11:58:01 2026] [error] login from 198.51.100.9 refused`,
		`Connection from gateway 198.51.100.9 was refused`,
	} {
		src, dst := sourceOf(line, "")
		if want := firstIPv4(line); want != v4Client || src != want {
			t.Errorf("src = %q, was %q\n%s", src, want, line)
		}
		if dst == injected {
			t.Errorf("dst is the client's text\n%s", line)
		}
	}
	for line, want := range map[string]string{
		`Oct  2 11:58:01 fw kernel: IN=eth0 SRC=2001:db8::9 DST=2001:db8::1 LEN=60`: "2001:db8::9",
		`login failed for user 8.8.8.8 from 198.51.100.9`:                           v4Client,
		`login failed for 8.8.8.8 from 198.51.100.9`:                                v4Client,
		`at 11:58:01 std::string 00:11:22:33:44:55:66:77 cafe::bed ok`:              "",
	} {
		if src, _ := sourceOf(line, ""); src != want {
			t.Errorf("src = %q, want %q\n%s", src, want, line)
		}
	}
}

// Every genuine line of a known format whose source was right before still gives the same one.
func TestKnownFormatsAgreeWithTheFirstAddress(t *testing.T) {
	same := 0
	for _, c := range clientLines {
		line := fill(c.line, v4Client, "bob")
		if firstIPv4(line) != v4Client {
			continue
		}
		same++
		if src, _ := sourceOf(line, ""); src != v4Client {
			t.Errorf("src = %q was %q\n%s", src, v4Client, line)
		}
	}
	if same < len(clientLines)*9/10 {
		t.Errorf("only %d of %d lines compared", same, len(clientLines))
	}
}

// sshd's rarer messages keep their source too, and where there is no client there is none.
func TestSSHDMessages(t *testing.T) {
	for msg, want := range map[string]string{
		"Did not receive identification string from @A port 4711":                                               "@A",
		"Did not receive identification string from @A":                                                         "@A",
		"Connection closed by @A [preauth]":                                                                     "@A",
		"Connection reset by @A port 4711 [preauth]":                                                            "@A",
		"Accepted publickey for bob from @A port 4711 ssh2: ED25519 SHA256:abc":                                 "@A",
		"Accepted password for bob from @A port 4711 ssh2":                                                      "@A",
		"Connection from user bob @A port 4711: x":                                                              "",
		"Address @A maps to host.example.net, but this does not map back to the address.":                       "@A",
		"reverse mapping checking getaddrinfo for 8-8-8-8.example.net [@A] failed.":                             "@A",
		"refused connect from host.example.net (@A)":                                                            "@A",
		"refused connect from @A (@A)":                                                                          "@A",
		"drop connection #10 from [@A]:4711 on [192.0.2.1]:22 past MaxStartups":                                 "@A",
		"error: Received disconnect from @A port 4711:3: x: Auth fail [preauth]":                                "@A",
		"fatal: Timeout before authentication for @A port 4711":                                                 "@A",
		"banner exchange: Connection from @A port 4711: invalid format":                                         "@A",
		"ssh_dispatch_run_fatal: Connection from @A port 4711: message authentication code incorrect [preauth]": "@A",
		"User bob from @A not allowed because not listed in AllowUsers":                                         "@A",
		"Starting session: shell on pts/0 for bob from @A port 4711 id 0":                                       "@A",
		"error: kex_exchange_identification: Connection closed by remote host":                                  "",
		"input_userauth_request: invalid user x 8.8.8.8 port 1 [preauth]":                                       "",
		"Server listening on 0.0.0.0 port 22.":                                                                  "",
	} {
		for _, addr := range []string{v4Client, v6Client} {
			line := "Oct  2 11:58:01 web1 sshd[311]: " + strings.ReplaceAll(msg, "@A", addr)
			if src, _ := sourceOf(line, ""); src != strings.ReplaceAll(want, "@A", addr) {
				t.Errorf("src = %q\n%s", src, line)
			}
		}
	}
	src, dst := sourceOf("Oct  2 11:58:01 web1 sshd[311]: Connection from 2001:db8::9 port 4711 on 2001:db8::1 port 22", "")
	if src != v6Client || dst != "2001:db8::1" {
		t.Errorf("src = %q, dst = %q", src, dst)
	}
}

// Postfix's own deliveries name a server the mail's sender chose; it isn't where anything came from.
func TestPostfixDeliveryIsADestination(t *testing.T) {
	src, dst := sourceOf(`Oct  2 11:58:01 mx postfix/smtp[9]: connect to mx.example.net[203.0.113.5]:25: Connection timed out`, "")
	if src != "" || dst != "203.0.113.5" {
		t.Errorf("src = %q, dst = %q", src, dst)
	}
}

// A long line is read in linear time whatever it holds: eight times the line takes about eight
// times as long, not sixty-four.
func TestEndpointsLinearTime(t *testing.T) {
	const ssh = "Oct  2 11:58:01 web1 sshd[311]: "
	rep := strings.Repeat
	for name, build := range map[string]func(n int) string{
		"quotes and addresses":  func(n int) string { return rep(`'a' "b" <c> `, n) + `\" for x ` + rep(`from 198.51.100.9 port 22 `, n) },
		"late user, open quote": func(n int) string { return rep("a ", 8*n) + "for x '" + rep("from 8.8.8.8 ", 2*n) },
		"users":                 func(n int) string { return rep("for 8.8.8.8 from ", 2*n) },
		"user names":            func(n int) string { return rep("user 8.8.8.8 ", 2*n) },
		"one address repeated":  func(n int) string { return rep("from 8.8.8.8 ", 2*n) },
		"spaces":                func(n int) string { return "for " + rep(" ", 20*n) + "8.8.8.8" },
		"colons":                func(n int) string { return rep("a:", 15*n) },
		"IPv6":                  func(n int) string { return rep("user 2001:db8::1 ", 2*n) },
		"dots and digits":       func(n int) string { return rep("1.", 15*n) },
		"brackets":              func(n int) string { return rep("[8.8.8.8", 3*n) },
		"open angle brackets":   func(n int) string { return rep("<", 30*n) },
		"sshd tail":             func(n int) string { return ssh + "Failed password for " + rep("x from 8.8.8.8 port 1 ", n) },
		"sshd keys":             func(n int) string { return ssh + "Failed publickey for " + rep("from 8.8.8.8 port 1 ssh2: ", n) },
		"sshd change of user": func(n int) string {
			return ssh + "Disconnecting invalid user " + rep("8.8.8.8 port 1: Change of username or service not allowed: ", n/2)
		},
		"PAM": func(n int) string {
			return ssh + "pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=" + rep(" rhost=8.8.8.8", 2*n)
		},
		"nginx":   func(n int) string { return `2026/10/02 11:58:01 [error] 7#7: *1 x` + rep(", client: 8.8.8.8", 2*n) },
		"apache":  func(n int) string { return "[Fri Oct 02 11:58:01 2026] [core:info] [pid 7] (13)" + rep("x: ", 10*n) },
		"access":  func(n int) string { return "h - " + rep("[02/Oct/2026 ", 2*n) },
		"postfix": func(n int) string { return "Oct  2 11:58:01 mx postfix/smtpd[9]: " + rep("client=x ", 3*n) },
		"postfix header": func(n int) string {
			return "Oct  2 11:58:01 mx postfix/cleanup[9]: 4F: warning: header " + rep(" from x[8.8.8.8]; from=<", n)
		},
		"dovecot": func(n int) string { return "Oct  2 11:58:01 mx dovecot: auth: " + rep(",8.8.8.8,<x>)", 2*n) },
		"dropbear": func(n int) string {
			return "Oct  2 11:58:01 r dropbear[9]: Bad password attempt for " + rep(" from 8.8.8.8:1", 2*n)
		},
		"vsftpd":   func(n int) string { return "Oct  2 11:58:01 r vsftpd[9]: " + rep(`: Client "8.8.8.8"`, 2*n) },
		"repeated": func(n int) string { return ssh + rep("message repeated 2 times: [ ", n) + rep("]", n) },
	} {
		t.Run(name, func(t *testing.T) {
			took := func(line string) time.Duration {
				start := time.Now()
				ParseLine(line, Defaults{Now: sourceNow})
				return time.Since(start)
			}
			short, long := build(500), build(4000)
			small, large := time.Duration(1<<62), time.Duration(1<<62)
			for range 5 { // a busy machine may need another try
				small, large = min(small, took(short), took(short), took(short)), min(large, took(long))
				if large < 16*small {
					return
				}
			}
			t.Errorf("8x the line took %.0fx as long (%v, %v)", float64(large)/float64(small), small, large)
		})
	}
}

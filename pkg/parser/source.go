package parser

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Which address in a line is where the connection came from. Alerts and block lists act on it, and
// a client can put any text into a log line (a user name, a banner, a URL, a HELO), so:
//
//   - A line in a format we know (sshd, PAM, nginx, Apache, Postfix, Dovecot, dropbear, vsftpd and
//     web access logs) gives only the address at the place that program writes it, found from the
//     fixed text around it. When that place holds no address (a host name), or client text makes
//     it impossible to tell which place is the program's, the line has no source.
//   - Any other line gives its first address. No word or quote in it ("from", "src=") makes a
//     later address win, since a client could write that too.
//
// Every step is a regular expression over the line (linear in Go) or a look at a few bytes around
// an address, so the time is in proportion to the line's length.

// tok is a word that may be an address.
const tok = `(\S+)`

// address reads a token as an address: "198.51.100.9", "2001:db8::1", "[2001:db8::1]:22" or
// "198.51.100.9:22". An IPv4-mapped address comes back as IPv4, and a zone is dropped. It returns
// "" for anything else, such as a host name.
func address(s string) string {
	if in, rest, ok := strings.Cut(s, "]"); ok && s[0] == '[' && (rest == "" || rest[0] == ':') {
		s = in[1:]
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return ""
		}
		a = ap.Addr()
	}
	return a.Unmap().WithZone("").String()
}

// only returns the address that every match of re names in its first group: "" when they differ,
// or any isn't an address, because then one of them may be a client's text.
func only(re *regexp.Regexp, s string) string {
	found := ""
	for i, m := range re.FindAllStringSubmatchIndex(s, -1) {
		a := address(s[m[2]:m[3]])
		if a == "" || i > 0 && a != found {
			return ""
		}
		found = a
	}
	return found
}

var (
	// inlineTag is a program's tag on a line without a syslog header, after a time and a host.
	inlineTag = regexp.MustCompile(`^(?:\S+\s+)?(sshd(?:-\w+)?|dropbear|nginx|vsftpd|dovecot|postfix/[\w/-]+)(?:\[\d+\])?:\s+`)
	startTag  = regexp.MustCompile(`^(sshd(?:-\w+)?|dropbear|nginx|vsftpd|dovecot|postfix/[\w/-]+)(?:\[\d+\])?:\s+`)
	repeated  = regexp.MustCompile(`^message repeated \d+ times: \[ ?(.*)\]$`)
)

// headerless splits a line that has no syslog header into its message and, when it starts with
// one we know, its program's tag.
func headerless(body string) (msg, program string) {
	re := startTag
	if t := isoPrefix.FindString(body); t != "" {
		body, re = strings.TrimSpace(body[len(t):]), inlineTag
	}
	if m := re.FindStringSubmatchIndex(body); m != nil {
		return body[m[1]:], body[m[2]:m[3]]
	}
	return body, ""
}

// lineAddresses returns a line's source and destination addresses ("" for none). msg is the line
// after its header, program the syslog tag of what wrote it ("" for none) and source the name of the
// log source it came from, which may be anything and only counts for a line without a tag.
func lineAddresses(msg, program, source string) (src, dst string) {
	tagged := program != ""
	if !tagged {
		program = source
	}
	program = strings.ToLower(program)
	msg = strings.TrimSpace(msg)
	if m := repeated.FindStringSubmatch(msg); m != nil { // rsyslog's reduction of repeated lines
		msg = strings.TrimSpace(m[1])
	}
	// Formats known by how the line begins, which the program writes whatever its tag is.
	if pamFailure.MatchString(msg) {
		return pamAddress(msg), ""
	}
	if strings.HasPrefix(msg, "pam_") {
		return "", ""
	}
	if m := nginxError.FindStringIndex(msg); m != nil {
		return nginxAddress(msg), ""
	}
	if m := apacheError.FindStringSubmatch(msg); m != nil &&
		(m[3] != "" || strings.Contains(m[1], ":") || strings.Contains(program, "apache") || strings.Contains(program, "httpd")) {
		return apacheAddress(m[2], m[3]), ""
	}
	if vsftpdLine.MatchString(msg) || strings.Contains(program, "vsftpd") {
		return only(vsftpdClient, msg), ""
	}
	switch {
	case strings.Contains(program, "sshd"):
		src, dst, _ = sshdAddresses(msg)
		return src, dst
	case strings.Contains(program, "dropbear"):
		return dropbearAddress(msg), ""
	case strings.Contains(program, "postfix"):
		a := postfixAddress(msg)
		if postfixOut.MatchString(program) { // the server it delivers to, which a sender's domain names
			return "", a
		}
		return a, ""
	case dovecotLogin.MatchString(msg):
		return only(dovecotRip, msg), only(dovecotLip, msg)
	case strings.Contains(program, "dovecot"):
		return only(dovecotAuth, msg), ""
	}
	if !tagged {
		if src, dst, ok := sshdAddresses(msg); ok {
			return src, dst
		}
	}
	if src, ok := accessAddress(msg); ok {
		return src, ""
	}
	return firstAddresses(msg)
}

// --- sshd ---

const sshdTail = `(?: ssh\d)?(?: \[preauth\])?$`

var (
	sshdLevel = regexp.MustCompile(`^(?:error|fatal): `)
	// Messages with the address right after sshd's own words; what follows may be the client's.
	sshdLead = regexp.MustCompile(`^(?:Received disconnect from|Disconnected from|Disconnecting|Connection (?:from|to|reset by|closed by)|` +
		`Did not receive identification string from|Unable to negotiate with|Timeout, client not responding from|` +
		`Timeout before authentication for(?: connection from)?|Read error from remote host|ROOT LOGIN REFUSED FROM|` +
		`Protocol major versions differ for|(?:banner exchange|ssh_dispatch_run_fatal|packet_write_wait|packet_write_poll): Connection (?:from|to)|Received request from|` +
		`Address|drop connection #\d+ from|User \S+ from|refused connect from(?: \S+)?|reverse mapping checking getaddrinfo for \S+) ` +
		`\(?([^\s,()]+?)\)?(?:$|[:,]? )(?:port \d+ on (\S+) port \d+)?`)
	// Messages that name the user, then the address at the very end.
	sshdEnd = []*regexp.Regexp{
		regexp.MustCompile(`^(?:Failed|Accepted|Postponed|Partial) \S+ for .* from ` + tok + ` port \d+` + sshdTail),
		regexp.MustCompile(`^maximum authentication attempts exceeded for .* from ` + tok + ` port \d+` + sshdTail),
		regexp.MustCompile(`^(?:Invalid|Illegal) user .* ?from ` + tok + `(?: port \d+)?` + sshdTail),
		regexp.MustCompile(`^PAM: .* for .* from ` + tok + sshdTail),
		regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from|Connection from|Timeout, client not responding from)(?: invalid| authenticating)? user .* ` + tok + ` port \d+` + sshdTail),
		regexp.MustCompile(`^Disconnecting (?:invalid|authenticating) user .* ` + tok + ` port \d+: Too many authentication failures(?: \[preauth\])?$`),
		regexp.MustCompile(`^Bad protocol version identification '.*' from ` + tok + `(?: port \d+)?` + sshdTail),
		regexp.MustCompile(`^(?:Starting|Close) session: .* from ` + tok + ` port \d+ id \d+$`),
		regexp.MustCompile(`^Nasty PTR record ".*" is set up for ([^\s,]+), ignoring$`),
	}
	// Messages with text the client may choose on both sides of the address: the user name before
	// it, a certificate's ID or a second user name after it. Only one place may look like sshd's.
	sshdKeyLine = regexp.MustCompile(`^(?:Failed|Accepted|Postponed|Partial) \S+ for `)
	sshdKey     = regexp.MustCompile(`from ` + tok + ` port \d+ ssh\d: `)
	// The same messages, and the others that name a user, with something after them that sshd doesn't
	// write (a forwarder's own fields, a patched sshd).
	sshdUserLine = regexp.MustCompile(`^(?:(?:Failed|Accepted|Postponed|Partial) \S+ for |(?:Invalid|Illegal) user |maximum authentication attempts exceeded for )`)
	// Ends with the user name in older versions, so an address in it is the client's.
	sshdTooMany    = regexp.MustCompile(`^(?:Disconnecting: )?Too many authentication failures for `)
	sshdFrom       = regexp.MustCompile(`\bfrom ` + tok)
	sshdChangeLine = regexp.MustCompile(`^Disconnecting (?:invalid|authenticating) user `)
	sshdChange     = regexp.MustCompile(tok + ` port \d+: Change of username or service not allowed: `)
)

// sshdCut is the shortest line a syslog relay cuts, less some room: past it, sshd's own address may be gone.
const sshdCut = 900

// sshdAddresses reads one of sshd's messages. ok is false when it isn't surely one: then a line that
// isn't known to be from sshd is read as any other.
func sshdAddresses(msg string) (src, dst string, ok bool) {
	msg = msg[len(sshdLevel.FindString(msg)):]
	for _, re := range sshdEnd {
		if m := re.FindStringSubmatch(msg); m != nil {
			return address(m[1]), "", true
		}
	}
	if sshdKeyLine.MatchString(msg) && sshdKey.MatchString(msg) {
		return only(sshdKey, msg), "", true
	}
	if sshdChangeLine.MatchString(msg) {
		return only(sshdChange, msg), "", true
	}
	// An ending we don't know: the address still counts when it is the only one. A user name can hold
	// another, and then the line has none. (sshd cuts a user name at 100 characters, so its own
	// address is there unless the whole line was cut.)
	// (Older versions write no port, so "from" and any word counts as a place.)
	if len(msg) < sshdCut && sshdUserLine.MatchString(msg) && sshdFrom.MatchString(msg) {
		return only(sshdFrom, msg), "", true
	}
	if sshdTooMany.MatchString(msg) {
		return "", "", true
	}
	if m := sshdLead.FindStringSubmatch(msg); m != nil {
		src = address(m[1])
		return src, address(m[2]), src != ""
	}
	return "", "", false
}

// --- PAM ---

// pamFailure is a PAM module's failure up to the remote user. ruser= and user= hold the name the
// client gave (vsftpd, Dovecot), and rhost= is between them; sshd leaves ruser= empty.
var (
	pamFailure = regexp.MustCompile(`^(?:pam_\w+\([^)]*\):|PAM \d+ more|\(pam_\w+\)) authentication failures?; logname=\S* uid=\d* euid=\d* tty=(\S*) ruser=`)
	pamSSHHost = regexp.MustCompile(`^ rhost=` + tok)
	pamHost    = regexp.MustCompile(` rhost=(\S*)`)
)

func pamAddress(msg string) string {
	m := pamFailure.FindStringSubmatchIndex(msg)
	rest := msg[m[1]:]
	if msg[m[2]:m[3]] == "ssh" {
		if h := pamSSHHost.FindStringSubmatch(rest); h != nil {
			return address(h[1])
		}
		return ""
	}
	return only(pamHost, rest)
}

// --- nginx ---

var (
	nginxError  = regexp.MustCompile(`^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[\w+\] \d+#\d+: `)
	nginxClient = regexp.MustCompile(`, client: ([^\s,]+)`)
	// A failed basic-auth sign-in, up to nginx's own ", client: ". The user name ends at the first
	// colon the client sent, so it can't hold a ", client: " of its own.
	nginxAuth = regexp.MustCompile(`^\S+ \S+ \[\w+\] \d+#\d+: (?:\*\d+ )?user "[^:]*"(?:: password mismatch| was not found in "[^"]*")$`)
)

// nginxCut is about how long an error line may be before nginx cuts it (at 2048 bytes).
const nginxCut = 1900

// nginxAddress reads ", client: <address>, server: ...", which nginx adds after its message. The
// message may quote a decoded path and the request and referrer follow, all as the client sent
// them, so a second ", client: " makes the line ambiguous unless nothing of the client's can be
// before the first. A message long enough to be cut may have lost nginx's own.
func nginxAddress(msg string) string {
	m := nginxClient.FindStringSubmatchIndex(msg)
	if m == nil {
		return ""
	}
	before := msg[:m[0]]
	if nginxAuth.MatchString(before) {
		if !strings.HasPrefix(msg[m[1]:], ", ") {
			return "" // cut here, perhaps in the middle of the address
		}
		return address(msg[m[2]:m[3]])
	}
	if !strings.Contains(before, `"`) && !strings.Contains(before, "[lua]") && !strings.Contains(before, "js: ") {
		return address(msg[m[2]:m[3]])
	}
	if len(msg) >= nginxCut {
		return ""
	}
	return only(nginxClient, msg)
}

// --- Apache's error log ---

// apacheError is "[time] [module:level] [pid 7:tid 8] (13)Permission denied: [client 198.51.100.9:4711] ...".
var apacheError = regexp.MustCompile(`^\[[A-Z][a-z]{2} [A-Z][a-z]{2} [^\]]*\] \[([^\]]*)\] (\[pid [^\]]*\] )?(?:\(\d+\)[^\[]*: )?(?:\[(?:client|remote) ([^\]\s]+)\])?`)

func apacheAddress(pid, client string) string {
	if pid != "" { // 2.4 adds the port, also to an IPv6 address without brackets
		if i := strings.LastIndexByte(client, ':'); i > 0 {
			if a := address(client[:i]); a != "" {
				return a
			}
		}
	}
	return address(client)
}

// --- Web access logs ---

// accessLine is a common or combined access log line, with the virtual host before it or not:
// "[host[:port] ]client ident user [02/Oct/2026:11:58:01 +0000] ...".
var accessLine = regexp.MustCompile(`^(\S+) (\S+) (- )?.*?\[\d{2}/[A-Z][a-z]{2}/\d{4}:\d\d:`)

// accessAddress reads an access log line; ok is false when the line isn't one, or puts the client
// somewhere of its own.
func accessAddress(msg string) (src string, ok bool) {
	m := accessLine.FindStringSubmatch(msg)
	if m == nil {
		return "", false
	}
	if _, err := netip.ParseAddr(m[1]); err == nil {
		return address(m[1]), true
	}
	if a := address(m[2]); a != "" {
		return a, true
	}
	// "client.example - user [" or "www.example:443 client.example - user [": the server logs
	// host names, so there is no address.
	return "", m[2] == "-" && address(m[1]) == "" || m[3] != ""
}

// --- Mail ---

var (
	// Postfix writes host[address] before anything the client chose, which is always after a "<" or
	// a "=" (except client=).
	postfixHost  = regexp.MustCompile(`^[^<=\[]*(?:\bclient=[^<=\[]*)?\[([^\]\s]+)\]`)
	postfixName  = regexp.MustCompile(`^warning: hostname \S+ does not resolve to address (\S+?)(?::? |:?$)`)
	postfixStats = regexp.MustCompile(`^statistics: [^<=]* for \([^:()]+:([^()\s]+)\)`)

	// header_checks and body_checks quote the mail before the client: "header Subject: <text> from host[address]; from=<".
	postfixCheck  = regexp.MustCompile(`^\w+: [\w-]+: (?:mime |nested )?(?:header|body) `)
	postfixQuoted = regexp.MustCompile(` from [^\s\[]*\[([^\]\s]+)\]; from=<`)
	postfixOut    = regexp.MustCompile(`postfix.*/(?:smtp|lmtp)$`)

	dovecotLogin = regexp.MustCompile(`^(?:imap|pop3|managesieve|submission)-login: (?:\w+: )*`)
	dovecotRip   = regexp.MustCompile(`\brip=([^\s,]*)`)
	dovecotLip   = regexp.MustCompile(`\blip=([^\s,]*)`)
	dovecotAuth  = regexp.MustCompile(`,([^\s,()<>]+)(?:,<[^,()<>]*>)?\)`)
)

func postfixAddress(msg string) string {
	if postfixCheck.MatchString(msg) {
		return only(postfixQuoted, msg)
	}
	for _, re := range []*regexp.Regexp{postfixName, postfixStats, postfixHost} {
		if m := re.FindStringSubmatch(msg); m != nil {
			return address(m[1])
		}
	}
	return ""
}

// --- dropbear and vsftpd ---

var (
	dropbearLead = regexp.MustCompile(`^(?:Child connection from |Exit before auth from <|Exit \([^()]*\) from <)([^\s<>]+)`)
	dropbearEnd  = regexp.MustCompile(`(?i)^(?:bad (?:\w+ )?password attempt|login attempt|password auth succeeded|pubkey auth succeeded|pam password auth succeeded|max number of auth tries reached).* from ` + tok + `$`)

	vsftpdLine   = regexp.MustCompile(`^[A-Z][a-z]{2} [A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d \d{4} \[pid \d+\] `)
	vsftpdClient = regexp.MustCompile(`: Client "([^"]*)"`)
)

func dropbearAddress(msg string) string {
	for _, re := range []*regexp.Regexp{dropbearLead, dropbearEnd} {
		if m := re.FindStringSubmatch(msg); m != nil {
			return address(m[1])
		}
	}
	return ""
}

// --- Any other line ---

// markWindow is how far before an address the words about it are looked for.
const markWindow = 32

var (
	// userBefore ends with words that make the address after them a user name.
	userBefore = regexp.MustCompile(`(?i)\b(?:user|user_?name)(?:\s*[=:]\s*|\s+)["']?$`)
	forBefore  = regexp.MustCompile(`(?i)\bfor\s+["']?$`)
	fromAfter  = regexp.MustCompile(`(?i)^["']?\s+from\s+\[?[0-9a-f]*[:.][0-9a-f:.]*\d`)
	// srcBefore and dstBefore end with words naming the address after them as where a connection
	// came from or went. They only decide what the second address is.
	srcBefore = regexp.MustCompile(`(?i)(?:\bfrom\s+|\b(?:rhost|rip|remip|src|srcip|src_ip|source_ip|client_ip|clientip|remote_addr|remote_ip)="?|\bclient(?::\s*|\s+"?))\[?$`)
	dstBefore = regexp.MustCompile(`(?i)(?:\bto\s+(?:[\w-]+[:/])?|\bdst\s+[\w-]+:|->\s*(?:[\w-]+[:/])?|\b(?:dst|dstip|dst_ip|dest|dest_ip|destination_ip|lip)="?)\[?$`)
)

type spot struct {
	start, end int
	ip         string
}

// addressSpots returns the addresses in s, in order.
func addressSpots(s string) []spot {
	var out []spot
	for _, m := range ipv4.FindAllStringIndex(s, -1) {
		if a, err := netip.ParseAddr(s[m[0]:m[1]]); err == nil {
			out = append(out, spot{m[0], m[1], a.String()})
		}
	}
	for _, m := range IPv6Re.FindAllStringIndex(s, -1) {
		if v := s[m[0]:m[1]]; standsAlone(s, m[0], m[1]) && looksIPv6(v) {
			if a, err := netip.ParseAddr(v); err == nil && !a.IsUnspecified() {
				out = append(out, spot{m[0], m[1], a.String()})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].start < out[j].start })
	return out
}

// looksIPv6 leaves out names such as "add::face" and hardware addresses of eight pairs.
func looksIPv6(v string) bool {
	if !strings.ContainsAny(v, "0123456789") {
		return false
	}
	if strings.Contains(v, "::") {
		return true
	}
	for _, g := range strings.Split(v, ":") {
		if len(g) != 2 {
			return true
		}
	}
	return false
}

// standsAlone reports whether s[from:to] isn't part of a longer word or number.
func standsAlone(s string, from, to int) bool {
	if from > 0 && (isWordByte(s[from-1]) || strings.IndexByte(":.-", s[from-1]) >= 0) {
		return false
	}
	if to < len(s) && (isWordByte(s[to]) || s[to] == ':' && to+1 < len(s) && isWordByte(s[to+1])) {
		return false
	}
	return to+1 >= len(s) || s[to] != '.' || !isWordByte(s[to+1])
}

// firstAddresses returns the first address of a line, and the one after it as the destination when
// the line names it as that, or names neither. An address that is a user name doesn't count.
func firstAddresses(s string) (src, dst string) {
	var first spot
	for _, a := range addressSpots(s) {
		from := max(0, a.start-markWindow)
		before, after := s[from:a.start], s[a.end:min(len(s), a.end+markWindow)]
		if userBefore.MatchString(before) || forBefore.MatchString(before) && fromAfter.MatchString(after) {
			continue
		}
		switch {
		case src == "":
			src, first = a.ip, a
		case a.ip == src:
		case dstBefore.MatchString(before),
			!srcBefore.MatchString(before) && !srcBefore.MatchString(s[max(0, first.start-markWindow):first.start]):
			return src, a.ip
		}
	}
	return src, ""
}

func isWordByte(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

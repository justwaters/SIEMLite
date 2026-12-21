// Package parser turns raw log lines (syslog, JSON, plain text) into OCSF
// events. The original line is always preserved in RawData so it can be
// searched and displayed exactly as received.
package parser

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"siemlite/pkg/ocsf"
)

// Defaults apply to lines that do not carry the information themselves.
type Defaults struct {
	Source     string    // product name, e.g. "nginx" or "sshd"
	SeverityID *int      // overrides severity detection when set
	Now        time.Time // fallback timestamp (default: time.Now)
}

var (
	syslogPRI  = regexp.MustCompile(`^<(\d{1,3})>`)
	syslog5424 = regexp.MustCompile(`^(\d)\s+(\d{4}-\d{2}-\d{2}T[^\s]+)\s+(\S+)`)
	// rsyslog's default file format: an RFC 3339 time, the host, then "tag:" or
	// "tag[pid]:". The tag is required: without it, a line that merely starts
	// with a timestamp and a level word ("... ERROR payment failed") would be
	// read as a host.
	syslogRFC3339 = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\S+)\s+(\S+)\s+([A-Za-z0-9_./-]{1,48})(?:\[\d+\])?:\s`)
	syslog3164    = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)`)
	syslogTag     = regexp.MustCompile(`^([A-Za-z0-9_./-]{1,48})(?:\[\d+\])?:\s`)
	isoPrefix     = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)`)
	ipv4          = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	userField     = regexp.MustCompile(`(?i)\b(?:user(?:name)?[=:]\s*|for (?:invalid user )?|user )([A-Za-z0-9_.\-]+)`)

	critical = regexp.MustCompile(`(?i)\b(fatal|panic|critical|emerg(ency)?|alert)\b`)
	high     = regexp.MustCompile(`(?i)\b(error|err|denied|blocked|attack|exploit|injection)\b`)
	medium   = regexp.MustCompile(`(?i)\b(fail(ed|ure)?|invalid|refused|unauthori[sz]ed|forbidden)\b`)
	low      = regexp.MustCompile(`(?i)\b(warn(ing)?)\b`)
)

// ParseLine converts one log line into an event. Blank lines return nil.
func ParseLine(line string, d Defaults) *ocsf.Event {
	line = strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(line) == "" {
		return nil
	}
	if d.Now.IsZero() {
		d.Now = time.Now()
	}

	if ev := parseJSON(line, d); ev != nil {
		return ev
	}

	ev := &ocsf.Event{
		Time:        d.Now.UnixMilli(),
		CategoryUID: ocsf.CategoryApplicationActivity,
		ClassUID:    6003,
		ActivityID:  99,
		SeverityID:  ocsf.SeverityInformational,
		Message:     line,
		RawData:     line,
		Metadata:    ocsf.Metadata{},
	}
	if d.Source != "" {
		ev.Metadata.Product = &ocsf.Product{Name: d.Source}
	}

	// Addresses, users and severity are looked for after the header, tag
	// included; the stored message drops the tag too.
	body := line
	var programs []string // the names the line's program is known by: the source's, and the syslog tag
	if d.Source != "" {
		programs = append(programs, strings.ToLower(d.Source))
	}
	sevFromPRI := -1
	if h, ok := splitSyslog(line, d.Now); ok {
		sevFromPRI = h.sevFromPRI
		ev.Time = h.time.UnixMilli()
		if h.host != "" {
			ev.Device = &ocsf.Endpoint{Hostname: h.host}
		}
		if h.app != "" {
			programs = append(programs, strings.ToLower(h.app))
		}
		if h.app != "" && ev.Metadata.Product == nil {
			ev.Metadata.Product = &ocsf.Product{Name: h.app}
		}
		body = h.rest
		if h.body != "" {
			ev.Message = h.body
		}
	} else {
		if m := syslogPRI.FindStringSubmatch(body); m != nil {
			pri, _ := strconv.Atoi(m[1])
			sevFromPRI = prioritySeverity(pri % 8)
			body = body[len(m[0]):]
		}
		if m := isoPrefix.FindString(body); m != "" {
			if t, ok := parseISO(m); ok {
				ev.Time = t.UnixMilli()
			}
		}
	}

	user := [2]int{-1, -1}
	if m := userField.FindStringSubmatchIndex(body); m != nil {
		user = [2]int{m[2], m[3]}
		ev.Actor = &ocsf.Actor{User: &ocsf.User{Name: body[m[2]:m[3]]}}
	}
	msgStart := 0
	if ev.Message != line && strings.HasSuffix(body, ev.Message) {
		msgStart = len(body) - len(ev.Message) // after the program tag
	}
	if src, dst := endpointsFor(body, msgStart, user, programs); src != "" {
		ev.SrcEndpoint = &ocsf.Endpoint{IP: src}
		if dst != "" {
			ev.DstEndpoint = &ocsf.Endpoint{IP: dst}
		}
	}

	switch {
	case d.SeverityID != nil:
		ev.SeverityID = *d.SeverityID
	case sevFromPRI >= 0 && sevFromPRI != ocsf.SeverityInformational:
		ev.SeverityID = sevFromPRI
	default:
		ev.SeverityID = keywordSeverity(body)
	}
	return ev
}

// Where a line names its addresses. A client can put any text into a log line (a user name, an
// SSH banner, a disconnect message, a URL, a HELO), so an address is only taken from where the
// program itself names one, never from inside the user name, and not from quoted text. The words
// are looked for just before (and after) each address, so a long line costs one pass.
var (
	// srcBefore ends with words naming the address after them as where a connection came from:
	// "from 203.0.113.7" (sshd, pf), "rhost=" (PAM), "rip=" (Dovecot), "client 203.0.113.7" and
	// "client: 203.0.113.7" (Apache, nginx, vsftpd), and key=value source fields (SRC= for iptables).
	// Postfix's "from host[203.0.113.7]" is "from" before the host name.
	srcBefore = regexp.MustCompile(`(?i)(?:\bfrom\s+|\b(?:rhost|rip|src|srcip|src_ip|source_ip|client_ip|clientip|remote_addr|remote_ip)="?|\bclient(?::\s*|\s+"?))$`)
	// dstBefore ends with words naming where a connection went: "to 203.0.113.7" (pf), sshd's own
	// address "on 10.0.0.5 port 22", "lip=" (Dovecot) and key=value destination fields.
	dstBefore = regexp.MustCompile(`(?i)(?:\bon\s+|\bto\s+|\b(?:dst|dstip|dst_ip|dest|dest_ip|destination_ip|lip)="?)$`)
	// srcHost and dstHost come before a host name with the address in brackets: host[203.0.113.7].
	srcHost = regexp.MustCompile(`(?i)\bfrom\s+$`)
	dstHost = regexp.MustCompile(`(?i)\bto\s+$`)
	// portAfter follows the address a connection came from in sshd's "203.0.113.7 port 22".
	portAfter = regexp.MustCompile(`(?i)^\s+port\s+\d`)
)

// Fixed markers: places where a program, not the client, writes the address, found by where they
// are in the line and not by any words a client could repeat in its own text. They are tried
// before the general search below, so quotes, fake "from" or "client:" words and extra addresses
// in a user name, a disconnect message or a URL don't change the choice.
const ip4 = `((?:\d{1,3}\.){3}\d{1,3})`

var (
	// sshd's messages that begin with the address: "Received disconnect from 203.0.113.7 port 22:...".
	// What follows (a client's disconnect text) is never looked at, except sshd's own "on 10.0.0.5 port 22".
	sshdLead = regexp.MustCompile(`^(?:Received disconnect from|Disconnected from|Connection (?:from|reset by|closed by)|Did not receive identification string from|Unable to negotiate with|Timeout, client not responding from|banner exchange: Connection from)\s+` + ip4 + `\s+port\s+\d+(?::\d+:)?(?:\s+on\s+` + ip4 + `\s+port\s+\d+)?`)
	// sshd's messages that end with the address (after the user name, which comes first):
	// "... from 203.0.113.7 port 22 ssh2", "... 203.0.113.7 port 22 [preauth]". sshd writes the
	// tail, so it is the last address followed by a port at the very end.
	sshdTail = regexp.MustCompile(`(?:^|\s)` + ip4 + `\s+port\s+\d+(?:\s+ssh\d)?(?:\s+\[preauth\])?\s*$`)
	// PAM writes "ruser=<remote user> rhost=<address> user=<local user>". For a login over the
	// network the client chooses only the user name, which comes last and can hold anything,
	// "rhost=" and spaces included; so the address is the first one that follows ruser=.
	pamRhost = regexp.MustCompile(`(?:^|\s)ruser=[^\s=]*\s+rhost=` + ip4 + `(?:\s|$)`)
	// Apache's error log puts the client right after the time, module and process id.
	apacheClient = regexp.MustCompile(`^\[[^\]]*\]\s+\[[^\]]*\]\s+(?:\[pid [^\]]*\]\s+)?\[client ` + ip4 + `(?::\d+)?\]`)
	// nginx's error log: "... , client: 203.0.113.7, server: s, request: "GET /u HTTP/1.1", host: "h"".
	// The first one whose request and host are written the way nginx writes them, and whose rest is
	// nothing or a ", referrer: " the client sent. A client's text in the message before it can't
	// supply the rest of that.
	nginxClient = regexp.MustCompile(`, client: ` + ip4 + `, server: [^,\s"]*, request: "[A-Z]+ \S+ HTTP/[\d.]+"(?:, upstream: "[^"]*")?, host: "[^"]*"(?:$|, referrer: )`)
)

// isProgram reports whether the line is from a program whose name holds one of names. A line
// with no program known (no tag, no source name) is allowed any: there is nothing to check.
func isProgram(programs []string, names ...string) bool {
	if len(programs) == 0 {
		return true
	}
	for _, p := range programs {
		for _, n := range names {
			if strings.Contains(p, n) {
				return true
			}
		}
	}
	return false
}

// pamLine is how a PAM module's message begins; any program can use PAM.
var pamLine = regexp.MustCompile(`^pam_\w+\(`)

// anchored returns the source address at a fixed marker, and sshd's own address when it is written
// at a fixed place too. Each marker is only read on a line from the program that writes it, so a
// client can't forge one in the text of another program's line, and a match that lies inside the
// user name is never taken. msg is the line after the program's tag; off is where it starts in
// body, for comparing with the user name's place.
func anchored(msg string, off int, user [2]int, programs []string) (src, dst string, ok bool) {
	valid := func(a string) bool { _, err := netip.ParseAddr(a); return err == nil }
	inUser := func(m []int) bool { return m[2]+off < user[1] && user[0] < m[3]+off }
	if isProgram(programs, "apache", "httpd") {
		if m := apacheClient.FindStringSubmatchIndex(msg); m != nil && valid(msg[m[2]:m[3]]) {
			return msg[m[2]:m[3]], "", true
		}
	}
	if isProgram(programs, "sshd") {
		if m := sshdLead.FindStringSubmatchIndex(msg); m != nil && valid(msg[m[2]:m[3]]) && !inUser(m) {
			if m[4] >= 0 && valid(msg[m[4]:m[5]]) {
				dst = msg[m[4]:m[5]]
			}
			return msg[m[2]:m[3]], dst, true
		}
	}
	if isProgram(programs, "nginx") {
		// Candidates are those written before the client's referrer (the last field nginx writes,
		// where a client can write anything), and the last of them counts: the client's text in the
		// message comes before the one nginx writes.
		limit := len(msg)
		if i := strings.Index(msg, ", referrer: "); i >= 0 {
			limit = i + len(", referrer: ")
		}
		var best []int
		for _, m := range nginxClient.FindAllStringSubmatchIndex(msg[:limit], -1) {
			if valid(msg[m[2]:m[3]]) && !inUser(m) {
				best = m
			}
		}
		if best != nil {
			return msg[best[2]:best[3]], "", true
		}
	}
	if pamLine.MatchString(msg) {
		if m := pamRhost.FindStringSubmatchIndex(msg); m != nil && valid(msg[m[2]:m[3]]) && !inUser(m) {
			return msg[m[2]:m[3]], "", true
		}
	}
	if isProgram(programs, "sshd") {
		if m := sshdTail.FindStringSubmatchIndex(msg); m != nil && valid(msg[m[2]:m[3]]) && !inUser(m) {
			return msg[m[2]:m[3]], "", true
		}
	}
	return "", "", false
}

// markWindow is how far before an address (or its host name) the words naming it are looked for.
const markWindow = 32

// spot is an address in a line: where the text naming it starts, and the address itself.
type spot struct {
	mark, start, end int
	ip               string
}

// endpoints picks a line's source and destination addresses. body is the line after any syslog
// header, msgStart where the message starts in it (after the program's tag), and user where the
// user name is ({-1, -1} for none).
//
// sshd and PAM write the address after the user name a client chose ("Failed password for
// invalid user X from 203.0.113.7 port 22"), so when a user name or quoted text comes before the
// first named address, the last one counts. Web servers, mail servers, firewalls and access logs
// write the client's address before anything the client chose, so otherwise the first one counts.
// A line that names no address gives its first address, and the next one as the destination.
func endpoints(body string, msgStart int, user [2]int) (src, dst string) {
	return endpointsFor(body, msgStart, user, nil)
}

// endpointsFor is endpoints for a line from the named program(s), which decides which fixed
// markers are read.
func endpointsFor(body string, msgStart int, user [2]int, programs []string) (src, dst string) {
	if s, d, ok := anchored(body[msgStart:], msgStart, user, programs); ok {
		return s, d
	}
	quoted := quotedSpans(body)
	inQuotes := func(i int) bool {
		k := sort.Search(len(quoted), func(k int) bool { return quoted[k][1] > i })
		return k < len(quoted) && quoted[k][0] <= i
	}
	// naming finds the words before an address at s that name it (src or dst), and returns where
	// they start.
	naming := func(s int) (at int, isSrc, ok bool) {
		end := s
		if end >= 7 && strings.EqualFold(body[end-7:end], "::ffff:") {
			end -= 7
		}
		srcRe, dstRe := srcBefore, dstBefore
		if end > 0 && body[end-1] == '[' { // host[address]
			end--
			for end > 0 && end > s-256 && (isWordByte(body[end-1]) || body[end-1] == '.' || body[end-1] == '-') {
				end--
			}
			srcRe, dstRe = srcHost, dstHost
		}
		from := max(0, end-markWindow)
		for _, re := range []*regexp.Regexp{srcRe, dstRe} {
			if m := re.FindStringIndex(body[from:end]); m != nil && (m[0] > 0 || from == 0 || !isWordByte(body[from-1])) {
				return from + m[0], re == srcRe, true
			}
		}
		return 0, false, false
	}
	var all, srcs, dsts []spot
	for _, m := range ipv4.FindAllStringIndex(body, -1) {
		s := spot{mark: m[0], start: m[0], end: m[1], ip: body[m[0]:m[1]]}
		if s.start < user[1] && user[0] < s.end { // inside the user name
			continue
		}
		if _, err := netip.ParseAddr(s.ip); err != nil {
			continue
		}
		all = append(all, s)
		if at, isSrc, ok := naming(s.start); ok {
			s.mark = at
			if isSrc {
				srcs = append(srcs, s)
			} else {
				dsts = append(dsts, s)
			}
		} else if portAfter.MatchString(body[s.end:min(len(body), s.end+32)]) {
			srcs = append(srcs, s)
		} else if strings.TrimSpace(body[msgStart:max(msgStart, s.start)]) == "" {
			srcs = append(srcs, s) // an access log starts with the client's address
		}
	}
	if len(all) == 0 {
		return "", ""
	}
	named := len(srcs) > 0
	srcs = slices.DeleteFunc(srcs, func(s spot) bool { return inQuotes(s.mark) })
	if named && len(srcs) == 0 {
		// Every named address is in quoted or untrusted text (an attacker can open a quote to
		// make it so). Losing the source must not be a thing a client can choose, so an address
		// the program named is still used: the last one where a user name came first (sshd and PAM
		// write the address after it), else the first.
		pick := all[0]
		for _, c := range all {
			if _, isSrc, ok := naming(c.start); ok && isSrc || portAfter.MatchString(body[c.end:min(len(body), c.end+32)]) {
				pick = c
				if !clientBefore(body, c.mark) {
					break
				}
			}
		}
		return pick.ip, ""
	}
	if len(srcs) == 0 {
		if len(all) > 1 {
			dst = all[1].ip
		}
		return all[0].ip, dst
	}
	first := srcs[0]
	afterClient := clientBefore(body, first.mark)
	chosen := first
	if afterClient {
		chosen = srcs[len(srcs)-1]
	}
	for _, d := range dsts {
		// After a client's text, an address before the source's may be part of it.
		if !inQuotes(d.mark) && (!afterClient || d.start > chosen.start) {
			return chosen.ip, d.ip
		}
	}
	return chosen.ip, ""
}

// quotedSpans returns where quoted text is in s, in order: "..." (with \" inside), <...> (Postfix's
// HELO and sender), and '...' opened at the start or after a space or separator (sshd's banner), so
// the apostrophe in "don't" opens nothing. A " or ' that is never closed makes the rest of the line
// quoted: text after it is untrusted, not unquoted.
func quotedSpans(s string) [][2]int {
	var out [][2]int
	openDouble, openSingle := false, false
	for i := 0; i < len(s); i++ {
		end := -1
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s) && s[i+1] == '"':
			i++ // an escaped quote outside quotes (a log of a log) opens nothing
		case c == '"' && !openDouble:
			for j := i + 1; j < len(s) && end < 0; j++ {
				if s[j] == '\\' {
					j++
				} else if s[j] == '"' {
					end = j + 1
				}
			}
			openDouble = end < 0
			if openDouble { // never closed: all that follows is untrusted
				out = append(out, [2]int{i, len(s)})
				return out
			}
		case c == '<':
			if j := strings.IndexAny(s[i+1:], "<>"); j >= 0 && s[i+1+j] == '>' {
				end = i + 2 + j
			}
		case c == '\'' && !openSingle && (i == 0 || strings.IndexByte(" \t=([,:", s[i-1]) >= 0):
			if j := strings.IndexByte(s[i+1:], '\''); j >= 0 {
				end = i + 2 + j
			}
			openSingle = end < 0
			if openSingle {
				out = append(out, [2]int{i, len(s)})
				return out
			}
		}
		if end > 0 {
			out = append(out, [2]int{i, end})
			i = end - 1
		}
	}
	return out
}

// clientBefore reports whether s names a user the way sshd and PAM do ("for X", "user X", any
// case) with X starting before end: then what follows is text a client chose.
func clientBefore(s string, end int) bool {
	for i := 0; i < end && i < len(s); i++ {
		if c := s[i] | 0x20; (c != 'f' && c != 'u') || (i > 0 && isWordByte(s[i-1])) {
			continue
		}
		n := 0
		switch {
		case len(s)-i >= 3 && strings.EqualFold(s[i:i+3], "for"):
			n = 3
		case len(s)-i >= 4 && strings.EqualFold(s[i:i+4], "user"):
			n = 4
		default:
			continue
		}
		k := i + n
		for k < len(s) && strings.IndexByte(" \t\n\f\r", s[k]) >= 0 {
			k++
		}
		if k > i+n && k < len(s) && k < end {
			return true
		}
	}
	return false
}

func isWordByte(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// PlainLine stores one line exactly as it arrived, with no detection: the
// message is the whole line, the time is when it arrived and the severity is
// Informational. Only the explicit defaults (product name, severity) apply.
// Blank lines return nil.
func PlainLine(line string, d Defaults) *ocsf.Event {
	line = strings.TrimRight(line, "\r\n")
	if strings.TrimSpace(line) == "" {
		return nil
	}
	if d.Now.IsZero() {
		d.Now = time.Now()
	}
	ev := &ocsf.Event{
		Time:        d.Now.UnixMilli(),
		CategoryUID: ocsf.CategoryApplicationActivity,
		ClassUID:    6003,
		ActivityID:  99,
		SeverityID:  ocsf.SeverityInformational,
		Message:     line,
		RawData:     line,
		Metadata:    ocsf.Metadata{},
	}
	if d.Source != "" {
		ev.Metadata.Product = &ocsf.Product{Name: d.Source}
	}
	if d.SeverityID != nil {
		ev.SeverityID = *d.SeverityID
	}
	return ev
}

// ParseLines parses every non-blank line of text.
func ParseLines(lines []string, d Defaults) []*ocsf.Event {
	out := make([]*ocsf.Event, 0, len(lines))
	for _, l := range lines {
		if ev := ParseLine(l, d); ev != nil {
			out = append(out, ev)
		}
	}
	return out
}

// parseJSON handles JSON-lines input. Objects that already look like OCSF
// (category_uid + class_uid) are used as-is; any other object is stored as
// an application log with its message/level fields mapped.
func parseJSON(line string, d Defaults) *ocsf.Event {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "{") {
		return nil
	}
	var generic map[string]any
	if err := json.Unmarshal([]byte(trimmed), &generic); err != nil {
		return nil
	}

	if _, hasCat := generic["category_uid"]; hasCat {
		var ev ocsf.Event
		if err := json.Unmarshal([]byte(trimmed), &ev); err == nil {
			ev.RawData = line
			ev.Unmapped = leftovers(generic, ocsfStoredKeys(&ev)...)
			return &ev
		}
	}

	ev := &ocsf.Event{
		Time:        d.Now.UnixMilli(),
		CategoryUID: ocsf.CategoryApplicationActivity,
		ClassUID:    6003,
		ActivityID:  99,
		SeverityID:  ocsf.SeverityInformational,
		RawData:     line,
	}
	if d.Source != "" {
		ev.Metadata.Product = &ocsf.Product{Name: d.Source}
	}
	// Every other value is kept with the event as an extra field: the original
	// line is removed after a while, and nothing in it should be lost with it.
	var used []string
	for _, k := range []string{"message", "msg", "log"} {
		if s, ok := generic[k].(string); ok {
			ev.Message = s
			used = append(used, k)
			break
		}
	}
	for _, k := range []string{"timestamp", "time", "ts", "@timestamp"} {
		var t time.Time
		var ok bool
		switch v := generic[k].(type) {
		case string:
			if t, ok = parseISO(v); !ok {
				t, ok = ParseTime(v, time.Now())
			}
		case float64: // Unix epoch seconds or milliseconds, as zap, pino and Bunyan write them
			t, ok = ParseTime(strconv.FormatFloat(v, 'f', -1, 64), time.Now())
		}
		if ok {
			ev.Time = t.UnixMilli()
			used = append(used, k)
			break
		}
	}
	level := ""
	for _, k := range []string{"level", "severity", "lvl"} {
		if s, ok := generic[k].(string); ok {
			level = s
			used = append(used, k)
			break
		}
	}
	ev.Unmapped = leftovers(generic, used...)
	switch {
	case d.SeverityID != nil:
		ev.SeverityID = *d.SeverityID
	case level != "":
		ev.SeverityID = keywordSeverity(level)
	default:
		ev.SeverityID = keywordSeverity(ev.Message)
	}
	return ev
}

// leftovers flattens a JSON object without the named keys (dotted for nested
// ones), as the values of an event that its fields didn't take.
func leftovers(obj map[string]any, used ...string) map[string]any {
	out := ocsf.FlattenJSON(obj, used...)
	if len(out) == 0 {
		return nil
	}
	return out
}

// ocsfStoredKeys are the dotted names of the values of an OCSF event that are
// kept as columns of the stored event, so they are not also kept as extra fields.
func ocsfStoredKeys(ev *ocsf.Event) []string {
	keys := []string{"time", "category_uid", "class_uid", "severity_id", "message", "raw_data",
		"src_endpoint.ip", "dst_endpoint.ip", "actor.user.name", "metadata.product.name", "device.hostname"}
	if ev.Device != nil && ev.Device.Hostname == "" {
		keys = append(keys, "device.ip")
	}
	return keys
}

// prioritySeverity maps a syslog severity (0-7) to OCSF severity_id.
func prioritySeverity(s int) int {
	switch {
	case s <= 1:
		return ocsf.SeverityCritical
	case s == 2:
		return ocsf.SeverityHigh
	case s == 3:
		return ocsf.SeverityMedium
	case s == 4:
		return ocsf.SeverityLow
	default:
		return ocsf.SeverityInformational
	}
}

func keywordSeverity(s string) int {
	switch {
	case critical.MatchString(s):
		return ocsf.SeverityCritical
	case high.MatchString(s):
		return ocsf.SeverityHigh
	case medium.MatchString(s):
		return ocsf.SeverityMedium
	case low.MatchString(s):
		return ocsf.SeverityLow
	default:
		return ocsf.SeverityInformational
	}
}

// syslogHeader strips an RFC5424 or RFC3164 header, returning the time, host,
// application name (APP-NAME or TAG, when present) and remaining message.
func syslogHeader(s string, now time.Time) (t time.Time, host, app, rest string, ok bool) {
	if m := syslog5424.FindStringSubmatch(s); m != nil {
		if ts, err := time.Parse(time.RFC3339Nano, m[2]); err == nil {
			host = m[3]
			if host == "-" {
				host = ""
			}
			rest = strings.TrimSpace(s[len(m[0]):])
			// RFC5424: APP-NAME PROCID MSGID ... ("-" when absent).
			if first, _, _ := strings.Cut(rest, " "); first != "-" && len(first) <= 48 {
				app = first
			}
			return ts, host, app, rest, true
		}
	}
	if idx := syslogRFC3339.FindStringSubmatchIndex(s); idx != nil {
		timeText, hostText, tag := s[idx[2]:idx[3]], s[idx[4]:idx[5]], s[idx[6]:idx[7]]
		if ts, err := time.Parse(time.RFC3339Nano, timeText); err == nil && !levelRe.MatchString(hostText) {
			return ts, hostText, tag, strings.TrimSpace(s[idx[6]:]), true
		}
	}
	if m := syslog3164.FindStringSubmatch(s); m != nil {
		// RFC3164 omits the year; assume the current one (or last year if that
		// would put the timestamp in the future).
		ts, err := time.ParseInLocation("Jan _2 15:04:05", m[1], now.Location())
		if err == nil {
			ts = ts.AddDate(now.Year(), 0, 0)
			if ts.After(now.Add(24 * time.Hour)) {
				ts = ts.AddDate(-1, 0, 0)
			}
			rest = strings.TrimSpace(s[len(m[0]):])
			if tag := syslogTag.FindStringSubmatch(rest); tag != nil {
				app = tag[1]
			}
			return ts, m[2], app, rest, true
		}
	}
	return time.Time{}, "", "", s, false
}

func parseISO(s string) (time.Time, bool) {
	s = strings.Replace(s, ",", ".", 1)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999Z07:00", "2006-01-02T15:04:05.999999999Z0700", "2006-01-02 15:04:05.999999999Z0700", "2006-01-02T15:04:05", "2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02 15:04:05.999999999 MST", "2006-01-02T15:04:05.999999999 MST"} {
		if t, err := time.Parse(layout, s); err == nil {
			return fixZone(t), true
		}
	}
	return time.Time{}, false
}

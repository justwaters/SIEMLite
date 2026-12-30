// Package parser turns raw log lines (syslog, JSON, plain text) into OCSF
// events. The original line is always preserved in RawData so it can be
// searched and displayed exactly as received.
package parser

import (
	"encoding/json"
	"regexp"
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
	msg, program := line, "" // for finding the addresses: the line after its header, and the syslog tag
	sevFromPRI := -1
	if h, ok := splitSyslog(line, d.Now); ok {
		sevFromPRI = h.sevFromPRI
		ev.Time = h.time.UnixMilli()
		if h.host != "" {
			ev.Device = &ocsf.Endpoint{Hostname: h.host}
		}
		if h.app != "" && ev.Metadata.Product == nil {
			ev.Metadata.Product = &ocsf.Product{Name: h.app}
		}
		body = h.rest
		msg, program = h.body, h.app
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
		msg, program = headerless(body)
	}

	if m := userField.FindStringSubmatch(body); m != nil {
		ev.Actor = &ocsf.Actor{User: &ocsf.User{Name: m[1]}}
	}
	src, dst := lineAddresses(msg, program, d.Source)
	if src != "" {
		ev.SrcEndpoint = &ocsf.Endpoint{IP: src}
	}
	if dst != "" {
		ev.DstEndpoint = &ocsf.Endpoint{IP: dst}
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

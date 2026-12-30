package ai

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"siemlite/pkg/parser"
)

// Scrambling with a memory: every worker that scrambles replaces a real value with the same
// stand-in, today and next month, so a model can tell that an address it saw last week is back.
// The map is kept in the database with the real values sealed and looked up by a keyed hash.
// What is replaced is set once for the install (Masking):
//
//   - IP addresses, fully (each its own stand-in in 240.0.0.0/4 or 2001:db8:5c::/48) or keeping
//     subnets (each /24 or /64 gets one stand-in network, and the host part stays), or not at all;
//   - email and MAC addresses;
//   - user names, found by the usual patterns (user=..., "for alice from") and given by the task;
//   - host and domain names.
//
// The model's answer is changed back. A stand-in the model made up (one it was never sent) is
// marked rather than passed on as if it were real.

// ScrambleStore keeps the map (storage.Repository).
type ScrambleStore interface {
	ScrambleSeq(ctx context.Context, kind, key string) (int64, bool, error)
	ScrambleAdd(ctx context.Context, kind, key, sealed string, nowMs int64) (int64, error)
	ScrambleReal(ctx context.Context, kind string, seq int64) (string, bool, error)
	ScrambleReset(ctx context.Context) error
	ScrambleCounts(ctx context.Context) (map[string]int64, error)
}

// Users the task knows are in what it sends (the events' user names), so they are found
// wherever they appear, not only where a pattern spots them.
type usersKey struct{}

// WithUsers tells scrambling about user names in what is about to be sent.
func WithUsers(ctx context.Context, users []string) context.Context {
	return context.WithValue(ctx, usersKey{}, users)
}

// userName is what the patterns take for a user name: a letter or digit in any alphabet (Émilie,
// Łukasz, 张伟), then more of them, accent marks, dots, underscores, hyphens and backslashes
// (CORP\jdoe). An @ ends it: an email address is the Address setting's.
const userName = `[\p{L}\p{N}][\p{L}\p{M}\p{N}._\\-]{0,63}`

var (
	// user=alice, "user_name":"alice", account: alice
	userKVRe = regexp.MustCompile(`(?i)\b(user|username|user_name|user\.name|account|login|acct|src_user|dst_user|target_user)(["']?\s*[=:]\s*["']?)(` + userName + `)`)
	// Failed password for alice from ..., Accepted publickey for invalid user bob from ...
	userForRe   = regexp.MustCompile(`(?i)\bfor (invalid user )?(` + userName + `) from\b`)
	fakeUserRe  = regexp.MustCompile(`\buser[0-9]+\b`)
	fakeHostRe  = regexp.MustCompile(`(?i)^host[0-9]+\.example\.net$`)
	fakeEmailRe = regexp.MustCompile(`(?i)^mail[0-9]+@example\.com$`)
	// An IPv6 address ending in an IPv4 one: ::ffff:192.0.2.7 (how a dual-stack server logs an
	// IPv4 client), 64:ff9b::192.0.2.7.
	mixedRe = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,6}\d{1,3}(?:\.\d{1,3}){3}`)
)

// commonUsers are system accounts every install has; they say nothing about this one and help
// the model, so they stay.
var commonUsers = map[string]bool{"root": true, "admin": true, "administrator": true, "system": true, "nobody": true,
	"guest": true, "daemon": true, "www-data": true, "anonymous": true, "unknown": true, "-": true, "true": true, "false": true, "null": true}

type stableMasker struct {
	next   chatter
	s      *Service
	cfg    Masking
	toFake map[string]string
	toReal map[string]string
	kinds  map[string]string // stand-in -> its kind
	ips    []string          // real IP addresses replaced, for the facts about them
	known  *Names            // the task's user names, replaced wherever they stand
	err    error
}

func (s *Service) newStableMasker(next chatter, cfg Masking) *stableMasker {
	return &stableMasker{next: next, s: s, cfg: cfg, toFake: map[string]string{}, toReal: map[string]string{}, kinds: map[string]string{}}
}

func (m *stableMasker) chat(ctx context.Context, msgs []map[string]string, schema any) (string, error) {
	if m.cfg.Users {
		m.known = m.knownUsers(ctx)
	}
	masked := make([]map[string]string, len(msgs))
	for i, msg := range msgs {
		c := map[string]string{}
		for k, v := range msg {
			c[k] = v
		}
		c["content"] = m.mask(ctx, c["content"], ownWords(c))
		masked[i] = c
	}
	if m.err != nil {
		return "", fmt.Errorf("couldn't scramble what was to be sent: %w", m.err)
	}
	for _, c := range masked {
		if m.leaks(c["content"], ownWords(c)) {
			return "", errCouldntMask
		}
	}
	m.addFacts(ctx, masked)
	out, err := m.next.chat(ctx, masked, schema)
	if err != nil {
		return "", err
	}
	return m.unmaskAnswer(ctx, out), nil
}

// ownWords reports whether a message is SIEMLite's own instructions, the same for every install.
// They hold no user names, and a user called "query" or "web1" mustn't change what they say.
func ownWords(msg map[string]string) bool { return msg["role"] == "system" }

// knownUsers are the user names the task knows. One written as an email address is left to the
// Address setting when that is on.
func (m *stableMasker) knownUsers(ctx context.Context) *Names {
	users, _ := ctx.Value(usersKey{}).([]string)
	names := make([]string, 0, len(users))
	for _, u := range users {
		if m.cfg.Address && emailRe.FindString(u) == u {
			continue
		}
		names = append(names, u)
	}
	return NewNames(names)
}

// unmaskAnswer changes an answer back. A JSON answer is changed inside each string and written
// out again, so a real value with a backslash or quote (CORP\jdoe) stays valid JSON.
func (m *stableMasker) unmaskAnswer(ctx context.Context, out string) string {
	dec := json.NewDecoder(strings.NewReader(stripFence(out)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return m.unmask(ctx, out)
	}
	if _, err := dec.Token(); err != io.EOF {
		return m.unmask(ctx, out) // more than one JSON value: treat it as text
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m.unmaskValue(ctx, v)); err != nil {
		return m.unmask(ctx, out)
	}
	return strings.TrimSpace(b.String())
}

func (m *stableMasker) unmaskValue(ctx context.Context, v any) any {
	switch x := v.(type) {
	case string:
		return m.unmask(ctx, x)
	case []any:
		for i := range x {
			x[i] = m.unmaskValue(ctx, x[i])
		}
		return x
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[m.unmask(ctx, k)] = m.unmaskValue(ctx, val)
		}
		return out
	}
	return v
}

// seq is a real value's number in the map, given the first time it's seen.
func (m *stableMasker) seq(ctx context.Context, kind, real string) (int64, bool) {
	if m.err != nil {
		return 0, false
	}
	salt, err := m.s.scrambleSalt(ctx)
	if err != nil {
		m.err = err
		return 0, false
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(kind + "\x00" + real))
	key := hex.EncodeToString(mac.Sum(nil))
	if n, ok, err := m.s.Scrambles.ScrambleSeq(ctx, kind, key); err != nil {
		m.err = err
		return 0, false
	} else if ok {
		return n, true
	}
	sealed, err := m.s.box.Seal(real)
	if err != nil {
		m.err = err
		return 0, false
	}
	n, err := m.s.Scrambles.ScrambleAdd(ctx, kind, key, sealed, time.Now().UnixMilli())
	if err != nil {
		m.err = err
		return 0, false
	}
	return n, true
}

// realOf is the real value behind a kind's number, for stand-ins the model wrote that this
// request didn't send (an address in a subnet it was shown).
func (m *stableMasker) realOf(ctx context.Context, kind string, n int64) (string, bool) {
	sealed, ok, err := m.s.Scrambles.ScrambleReal(ctx, kind, n)
	if err != nil || !ok {
		return "", false
	}
	real, err := m.s.box.Open(sealed)
	return real, err == nil
}

func (m *stableMasker) keep(real, fake, kind string) string {
	m.toFake[real], m.toReal[fake], m.kinds[fake] = fake, real, kind
	return fake
}

func ip4(n uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return netip.AddrFrom4(b).String()
}

// parseIP4 reads a dotted quad, leading zeros and all: to a reader 010.001.002.003 is 10.1.2.3
// (netip refuses it, as octal would be ambiguous).
func parseIP4(s string) (netip.Addr, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	var b [4]byte
	for i, p := range parts {
		if p == "" || len(p) > 3 || strings.Trim(p, "0123456789") != "" {
			return netip.Addr{}, false
		}
		n, _ := strconv.Atoi(p)
		if n > 255 {
			return netip.Addr{}, false
		}
		b[i] = byte(n)
	}
	return netip.AddrFrom4(b), true
}

func (m *stableMasker) fakeIP4(ctx context.Context, real string) string {
	if f, ok := m.toFake[real]; ok {
		return f
	}
	if _, isFake := m.toReal[real]; isFake {
		return real // a stand-in an earlier step made (inside ::ffff:...)
	}
	a, ok := parseIP4(real)
	if !ok {
		return real
	}
	if canon := a.String(); canon != real {
		// Written with leading zeros: the same stand-in as the address written plainly, which
		// is what the answer gets back.
		f := m.fakeIP4(ctx, canon)
		if f == canon {
			return real
		}
		m.toFake[real] = f
		return f
	}
	b := a.As4()
	if m.cfg.IP == "subnet" {
		n, ok := m.seq(ctx, "net4", fmt.Sprintf("%d.%d.%d", b[0], b[1], b[2]))
		if !ok {
			return real
		}
		// 240.0.0.0/4 holds 2^20 networks; past that, addresses get stand-ins of their own.
		if n < 1<<20 {
			m.ips = append(m.ips, real)
			return m.keep(real, ip4(0xF0000000|uint32(n)<<8|uint32(b[3])), "ip")
		}
	}
	n, ok := m.seq(ctx, "ip4", real)
	if !ok {
		return real
	}
	m.ips = append(m.ips, real)
	return m.keep(real, ip4(0xF0000000|uint32(n%(1<<28))), "ip")
}

func (m *stableMasker) fakeIP6(ctx context.Context, real string) string {
	if f, ok := m.toFake[real]; ok {
		return f
	}
	if _, isFake := m.toReal[real]; isFake {
		return real // a stand-in an earlier step made
	}
	a, err := netip.ParseAddr(real)
	if err != nil || !a.Is6() {
		return real
	}
	if head := carrierOf(a); head != "" {
		// An IPv4 address written as IPv6 (::ffff:c0a8:105): the IPv4 address's stand-in, so
		// keeping subnets can't keep the IPv4 address as an IPv6 host part.
		v4 := netip.AddrFrom4([4]byte(a.AsSlice()[12:])).String()
		f := m.fakeIP4(ctx, v4)
		if f == v4 {
			return real
		}
		return m.keep(real, head+f, "ip")
	}
	return m.standInIP6(ctx, real, a, embedsIP4(a))
}

// standInIP6 makes an IPv6 stand-in. An address with an IPv4 one in its host part gets a stand-in of
// its own even when subnets are kept: keeping the host part would send the IPv4 address in hex.
func (m *stableMasker) standInIP6(ctx context.Context, real string, a netip.Addr, holdsIP4 bool) string {
	b := a.As16()
	var f [16]byte
	copy(f[:], []byte{0x20, 0x01, 0x0d, 0xb8, 0x00, 0x5c})
	subnet := false
	if m.cfg.IP == "subnet" && !holdsIP4 {
		// Stand-in networks are 2001:db8:5dXX:XXXX::/64, room for 2^24; past that, addresses
		// get stand-ins of their own.
		n, ok := m.seq(ctx, "net6", hex.EncodeToString(b[:8]))
		if !ok {
			return real
		}
		if n < 1<<24 {
			subnet = true
			f[4], f[5], f[6], f[7] = 0x5d, byte(n>>16), byte(n>>8), byte(n)
			copy(f[8:], b[8:])
		}
	}
	if !subnet {
		n, ok := m.seq(ctx, "ip6", a.String())
		if !ok {
			return real
		}
		binary.BigEndian.PutUint64(f[8:], uint64(n))
	}
	m.ips = append(m.ips, real)
	return m.keep(real, netip.AddrFrom16(f).String(), "ip")
}

// fakeMixed replaces an IPv6 address written with an IPv4 one at its end. One that only carries
// an IPv4 address (::ffff:192.0.2.7 as a dual-stack server logs an IPv4 client, NAT64's
// 64:ff9b::192.0.2.7) is that IPv4 address: it keeps its IPv6 part and gets the IPv4 address's
// stand-in. Any other gets an IPv6 stand-in. What doesn't parse is left for the IPv4 and IPv6
// steps, and the last check.
func (m *stableMasker) fakeMixed(ctx context.Context, real string) string {
	if f, ok := m.toFake[real]; ok {
		return f
	}
	i := strings.LastIndex(real, ":")
	head, tail := real[:i+1], real[i+1:]
	v4, ok := parseIP4(tail)
	if !ok {
		return real
	}
	a, err := netip.ParseAddr(head + v4.String())
	if err != nil {
		return real
	}
	// (Written this way, ::192.0.2.7 carries an IPv4 address too.)
	if b := a.As16(); carrierOf(a) != "" || [12]byte(b[:12]) == [12]byte{} {
		f := m.fakeIP4(ctx, tail)
		if f == tail {
			return real
		}
		return m.keep(real, head+f, "ip")
	}
	return m.standInIP6(ctx, real, a, true)
}

// embedsIP4 reports whether an IPv6 address has an IPv4 address in its last 64 bits: ISATAP
// (fe80::5efe:192.168.1.5), IPv4-translated (::ffff:0:192.168.1.5), IPv4-compatible, Teredo, 6to4
// hosts, NAT64 with a local prefix, and a private IPv4 address used as the host part
// (2001:db8::192.168.1.5). They are usually logged in hex.
func embedsIP4(a netip.Addr) bool {
	b := a.As16()
	zero := func(p []byte) bool { return len(bytes.Trim(p, "\x00")) == 0 }
	switch {
	case b[8]&^2 == 0 && b[9] == 0 && b[10] == 0x5e && b[11] == 0xfe, // ISATAP
		zero(b[:8]) && b[8] == 0xff && b[9] == 0xff && zero(b[10:12]), // IPv4-translated
		zero(b[:12]) && b[12] != 0,                                    // IPv4-compatible
		b[0] == 0x20 && b[1] == 0x01 && zero(b[2:4]),                  // Teredo
		b[0] == 0x20 && b[1] == 0x02,                                  // 6to4
		b[0] == 0 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b:     // NAT64
		return true
	}
	return zero(b[8:12]) && netip.AddrFrom4([4]byte(b[12:])).IsPrivate()
}

// carrierOf is how an IPv6 address that only carries an IPv4 one is written before it
// (::ffff: for an IPv4 client of a dual-stack server, 64:ff9b:: for NAT64), or "".
func carrierOf(a netip.Addr) string {
	switch {
	case a.Is4In6():
		return "::ffff:"
	case nat64.Contains(a):
		return "64:ff9b::"
	}
	return ""
}

// hardwareRun reports whether a run ipv6Re found is bytes written as two hex digits each,
// joined by colons: a MAC address (six of them) or a firewall's MAC= field (fourteen: two
// addresses and the frame type). Eight such groups are a valid IPv6 address, so anything
// netip accepts as IPv6 is never hardware. The rest are left to the Address setting.
func hardwareRun(v string) bool {
	if strings.Contains(v, "::") {
		return false
	}
	groups := strings.Split(strings.Trim(v, ":"), ":")
	if len(groups) != 6 && len(groups) != 14 {
		return false
	}
	for _, p := range groups {
		if len(p) != 2 {
			return false
		}
	}
	if a, err := netip.ParseAddr(v); err == nil && a.Is6() {
		return false
	}
	return true
}

// moreGroupsRe is the groups that carry on a run ipv6Re stopped (it stops at eight).
var moreGroupsRe = regexp.MustCompile(`(?i)^(?::[0-9a-f]{2})+`)

// hardwareSpan is where the run starting at i ends if it, taken further than ipv6Re went (a
// firewall's 14-group MAC= field is longer than any IPv6 address), is a hardware run; else j.
func hardwareSpan(s string, i, j int) int {
	if m := moreGroupsRe.FindStringIndex(s[j:]); m != nil && hardwareRun(s[i:j+m[1]]) {
		return j + m[1]
	}
	return j
}

// mixedAt is where an IPv6 address written with an IPv4 one at its end, starting at i, ends; or 0.
func mixedAt(s string, i int) int {
	const longest = 6*5 + 15
	if mx := mixedRe.FindStringIndex(s[i:min(len(s), i+longest)]); mx != nil && mx[0] == 0 {
		return i + mx[1]
	}
	return 0
}

// replaceIPv6 replaces the runs ipv6Re finds, except the IPv6 part of an address that ends in
// IPv4 form (::ffff:240.0.0.7), which the mixed step has dealt with. (One it couldn't is
// still found by the last check.)
func replaceIPv6(s string, fn func(string) string) string {
	var b strings.Builder
	last := 0
	for _, loc := range ipv6Re.FindAllStringIndex(s, -1) {
		i, j := loc[0], loc[1]
		if i < last {
			continue // inside a hardware run already passed over
		}
		if end := hardwareSpan(s, i, j); end > j {
			b.WriteString(s[last:end])
			last = end
			continue
		}
		// (Not a port after a dot, as tcpdump writes one: 2001:db8::1.443.)
		if mixedAt(s, i) > j {
			continue
		}
		b.WriteString(s[last:i])
		b.WriteString(fn(s[i:j]))
		last = j
	}
	b.WriteString(s[last:])
	return b.String()
}

// isIPv6 reports whether a run ipv6Re found is to be treated as an IPv6 address.
func isIPv6(v string) bool { return parser.IPv6Address(v) && !hardwareRun(v) }

func (m *stableMasker) simple(ctx context.Context, kind, real, format string) string {
	if f, ok := m.toFake[real]; ok {
		return f
	}
	if _, isFake := m.toReal[real]; isFake {
		return real
	}
	n, ok := m.seq(ctx, kind, strings.ToLower(real))
	if !ok {
		return real
	}
	if kind == "mac" {
		return m.keep(real, fmt.Sprintf("02:5c:%02x:%02x:%02x:%02x", byte(n>>24), byte(n>>16), byte(n>>8), byte(n)), kind)
	}
	return m.keep(real, fmt.Sprintf(format, n), kind)
}

func isExample(host string) bool {
	l := strings.ToLower(host)
	return l == "example.com" || l == "example.net" || strings.HasSuffix(l, ".example.com") || strings.HasSuffix(l, ".example.net")
}

// preserve notes real values that look like stand-ins (240.1.2.3, mail1@example.com), so they are
// neither replaced nor, when the model repeats them, marked as made up. (A user really called user1 is
// replaced like any other: see maskUsers.)
func (m *stableMasker) preserve(s string) {
	for _, re := range []*regexp.Regexp{emailRe, hostRe, ipv4Re, ipv6Re} {
		for _, v := range re.FindAllString(s, -1) {
			if _, ok := m.toReal[v]; ok {
				continue
			}
			fake := fakeEmailRe.MatchString(v) || fakeHostRe.MatchString(v)
			if a, err := netip.ParseAddr(v); err == nil && fakeIP(a) {
				fake = true
			}
			if fake {
				m.toReal[v], m.toFake[v] = v, v
			}
		}
	}
}

func (m *stableMasker) mask(ctx context.Context, s string, own bool) string {
	// One spelling for every accented letter (É, not E plus an accent mark), so a name matches
	// however its log source encoded it and gets the same stand-in each time.
	s = norm.NFC.String(s)
	m.preserve(s)
	if m.cfg.Users && !own {
		// Users first, so a user name that looks like a host isn't taken for one.
		s = m.maskUsers(ctx, s)
	}
	if m.cfg.Address {
		s = emailRe.ReplaceAllStringFunc(s, func(v string) string {
			if fakeEmailRe.MatchString(v) {
				return v
			}
			return m.simple(ctx, "email", v, "mail%d@example.com")
		})
	}
	if m.cfg.IP != "none" {
		s = mixedRe.ReplaceAllStringFunc(s, func(v string) string { return m.fakeMixed(ctx, v) })
		s = ipv4Re.ReplaceAllStringFunc(s, func(v string) string {
			if !parser.IPv4Address(v) {
				return v
			}
			return m.fakeIP4(ctx, v)
		})
	}
	if m.cfg.Address {
		s = macRe.ReplaceAllStringFunc(s, func(v string) string { return m.simple(ctx, "mac", v, "") })
	}
	if m.cfg.IP != "none" {
		s = replaceIPv6(s, func(v string) string {
			if !isIPv6(v) {
				return v
			}
			return m.fakeIP6(ctx, v)
		})
	}
	if m.cfg.Domains {
		s = hostRe.ReplaceAllStringFunc(s, func(v string) string {
			if _, isFake := m.toReal[v]; isFake || isExample(v) {
				return v
			}
			return m.simple(ctx, "host", v, "host%d.example.net")
		})
	}
	return s
}

// maskUsers replaces user names: where the usual patterns find one, and the names the task knows
// wherever they stand. Everything is found in the text as it was and replaced in one go, so a
// stand-in is never taken for a name. That lets a user really called user1 be replaced like any other
// (so is any user<number>): what is sent holds no user<number> that isn't a stand-in, and the answer
// can't mix the two up.
func (m *stableMasker) maskUsers(ctx context.Context, s string) string {
	spans := m.known.Find(s)
	for _, x := range userKVRe.FindAllStringSubmatchIndex(s, -1) {
		if name := s[x[6]:x[7]]; !commonUsers[strings.ToLower(name)] && !isNumber(name) {
			spans = append(spans, [2]int{x[6], x[7]})
		}
	}
	for _, x := range userForRe.FindAllStringSubmatchIndex(s, -1) {
		if !commonUsers[strings.ToLower(s[x[4]:x[5]])] {
			spans = append(spans, [2]int{x[4], x[5]})
		}
	}
	for _, x := range fakeUserRe.FindAllStringIndex(s, -1) {
		spans = append(spans, [2]int{x[0], x[1]})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	var b strings.Builder
	last := 0
	for i := 0; i < len(spans); {
		// Names that overlap (jdoe in CORP\jdoe) are one name, so no part of either is left.
		from, to := spans[i][0], spans[i][1]
		for i++; i < len(spans) && spans[i][0] < to; i++ {
			to = max(to, spans[i][1])
		}
		b.WriteString(s[last:from])
		b.WriteString(m.fakeUser(ctx, s[from:to]))
		last = to
	}
	b.WriteString(s[last:])
	return b.String()
}

// fakeUser is a user name's stand-in, never the name itself.
func (m *stableMasker) fakeUser(ctx context.Context, real string) string {
	if f, ok := m.toFake[real]; ok && m.kinds[f] == "user" {
		return f
	}
	key := strings.ToLower(real)
	for range 2 {
		n, ok := m.seq(ctx, "user", key)
		if !ok {
			return real
		}
		if f := fmt.Sprintf("user%d", n); f != strings.ToLower(real) {
			return m.keep(real, f, "user")
		}
		key += "\x00" // user3 was given user3: take another number
	}
	return real
}

func isNumber(s string) bool {
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

// leaks reports whether text about to go still holds a value of a kind being scrambled
// that isn't a stand-in, or a telling piece of one that was replaced.
// own is for SIEMLite's own instructions, which hold no user names.
func (m *stableMasker) leaks(text string, own bool) bool {
	check := func(re interface{ FindAllString(string, int) []string }, ok func(string) bool) bool {
		for _, v := range re.FindAllString(text, -1) {
			if (ok == nil || ok(v)) && !m.standIn(v) {
				return true
			}
		}
		return false
	}
	if m.cfg.Address && (check(emailRe, nil) || check(macRe, nil)) {
		return true
	}
	if m.cfg.IP != "none" && (check(ipv4Re, parser.IPv4Address) || m.leaksIPv6(text)) {
		return true
	}
	if m.cfg.Domains && check(hostRe, nil) {
		return true
	}
	if m.cfg.Users && !own {
		for _, sp := range m.known.Find(text) {
			if !m.inStandIn(text, sp[0], sp[1]) {
				return true
			}
		}
	}
	// Pieces of replaced values are looked for outside the stand-ins: 240.0.0.1 holds 0.0.1,
	// a piece of 10.0.0.1, without saying anything about it.
	low := strings.ToLower(m.withoutStandIns(text))
	for real, fake := range m.toFake {
		if real == fake {
			continue // a real value that only looks like a stand-in
		}
		kind := m.kinds[fake]
		if kind == "user" || (kind == "ip" && m.cfg.IP == "subnet") {
			continue // a user name has no pieces; a subnet stand-in keeps the host part on purpose
		}
		for _, f := range fragments(real) {
			if strings.Contains(low, f) {
				return true
			}
		}
	}
	return false
}

// leaksIPv6 reports whether text holds an IPv6 address that isn't a stand-in. The IPv6 part of
// a stand-in like ::ffff:240.0.0.7 is part of that stand-in.
func (m *stableMasker) leaksIPv6(text string) bool {
	for _, loc := range ipv6Re.FindAllStringIndex(text, -1) {
		v := text[loc[0]:loc[1]]
		if !isIPv6(v) || m.standIn(v) {
			continue
		}
		if hardwareSpan(text, loc[0], loc[1]) > loc[1] {
			continue
		}
		if end := mixedAt(text, loc[0]); end > 0 {
			if _, ok := m.toReal[text[loc[0]:end]]; ok {
				continue
			}
		}
		return true
	}
	return false
}

// inStandIn reports whether text[i:j] is, or is part of, a stand-in: a user called host1 isn't what
// host1.example.net says.
func (m *stableMasker) inStandIn(text string, i, j int) bool {
	for f, real := range m.toReal {
		if f != real && strings.Contains(f, text[i:j]) && strings.Contains(text[max(0, j-len(f)):min(len(text), i+len(f))], f) {
			return true
		}
	}
	return false
}

// withoutStandIns is text with the stand-ins in it blanked out, longest first.
func (m *stableMasker) withoutStandIns(text string) string {
	var fakes []string
	for f, r := range m.toReal {
		if f != r {
			fakes = append(fakes, f)
		}
	}
	if len(fakes) == 0 {
		return text
	}
	sort.Slice(fakes, func(i, j int) bool {
		return len(fakes[i]) > len(fakes[j]) || len(fakes[i]) == len(fakes[j]) && fakes[i] < fakes[j]
	})
	pairs := make([]string, 0, 2*len(fakes))
	for _, f := range fakes {
		pairs = append(pairs, f, " ")
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

func (m *stableMasker) standIn(v string) bool {
	if _, ok := m.toReal[v]; ok {
		return true
	}
	if isExample(v) {
		return true
	}
	if a, err := netip.ParseAddr(v); err == nil {
		return fakeIP(a)
	}
	for f := range m.toReal {
		if strings.Contains(f, v) {
			return true
		}
	}
	return false
}

// fakeIP reports whether an address is in the stand-in ranges.
func fakeIP(a netip.Addr) bool {
	if a.Is4() {
		return a.As4()[0]&0xF0 == 0xF0
	}
	b := a.As16()
	return b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8 && (b[4] == 0x00 && b[5] == 0x5c || b[4] == 0x5d)
}

// addFacts tells the model what is known about the addresses it can no longer recognise
// (inside or outside the network, country, network, threat lists), after the last message.
func (m *stableMasker) addFacts(ctx context.Context, msgs []map[string]string) {
	if m.s.Facts == nil || len(m.ips) == 0 || len(msgs) == 0 {
		return
	}
	var lines []string
	seen := map[string]bool{}
	for _, real := range m.ips {
		if seen[real] || len(lines) >= 60 {
			continue
		}
		seen[real] = true
		if f := strings.TrimSpace(m.s.Facts(ctx, real)); f != "" {
			lines = append(lines, "- "+m.toFake[real]+": "+f)
		}
	}
	if len(lines) == 0 {
		return
	}
	last := msgs[len(msgs)-1]
	last["content"] += "\n\nThe addresses above are stand-ins for real ones, which are hidden. What is known about them:\n" + strings.Join(lines, "\n")
}

// unmask puts real values back into the answer, whole values only. A stand-in the model made up
// is marked, so it isn't taken for a real value.
func (m *stableMasker) unmask(ctx context.Context, s string) string {
	mark := func(v string) string { return "[unknown stand-in " + v + "]" }
	back := func(v string) string {
		if r, ok := m.toReal[v]; ok {
			return r
		}
		return v
	}
	if m.cfg.Domains {
		s = hostRe.ReplaceAllStringFunc(s, func(v string) string {
			if r, ok := m.toReal[v]; ok {
				return r
			}
			if fakeHostRe.MatchString(v) {
				return mark(v)
			}
			return v
		})
	}
	if m.cfg.IP != "none" {
		ipBack := func(v string) string {
			if r, ok := m.toReal[v]; ok {
				return r
			}
			a, err := netip.ParseAddr(v)
			if err != nil || !fakeIP(a) {
				return v
			}
			// In subnet mode an address the model wrote in a stand-in network maps back to
			// the same host in the real one.
			if m.cfg.IP == "subnet" {
				if a.Is4() {
					b := a.As4()
					n := int64(binary.BigEndian.Uint32(b[:])&0x0FFFFFFF) >> 8
					if prefix, ok := m.realOf(ctx, "net4", n); ok {
						return prefix + "." + strconv.Itoa(int(b[3]))
					}
				} else if b := a.As16(); b[4] == 0x5d {
					n := int64(b[5])<<16 | int64(b[6])<<8 | int64(b[7])
					if p, ok := m.realOf(ctx, "net6", n); ok {
						if raw, err := hex.DecodeString(p); err == nil && len(raw) == 8 {
							var r [16]byte
							copy(r[:8], raw)
							copy(r[8:], b[8:])
							return netip.AddrFrom16(r).String()
						}
					}
				}
			}
			return mark(v)
		}
		s = ipv6Re.ReplaceAllStringFunc(s, ipBack)
		s = ipv4Re.ReplaceAllStringFunc(s, ipBack)
	}
	if m.cfg.Address {
		s = macRe.ReplaceAllStringFunc(s, back)
		s = emailRe.ReplaceAllStringFunc(s, func(v string) string {
			if r, ok := m.toReal[v]; ok {
				return r
			}
			if fakeEmailRe.MatchString(v) {
				return mark(v)
			}
			return v
		})
	}
	if m.cfg.Users {
		s = fakeUserRe.ReplaceAllStringFunc(s, func(v string) string {
			if r, ok := m.toReal[v]; ok {
				return r
			}
			return mark(v)
		})
	}
	return s
}

// ScrambleCounts says how many values of each kind have stand-ins.
func (s *Service) ScrambleCounts(ctx context.Context) (map[string]int64, error) {
	if s.Scrambles == nil {
		return map[string]int64{}, nil
	}
	return s.Scrambles.ScrambleCounts(ctx)
}

package blocklist

import (
	"cmp"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Addresses that are never blocked, whatever strikes them: blocking them would cut off the
// firewall's own network, SIEMLite or its log sources, or makes no sense on the internet.
// Documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) are not
// among them: examples and tests use them as outside addresses.
var reserved = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",      // "this network", unspecified
		"10.0.0.0/8",     // private
		"100.64.0.0/10",  // carrier-grade NAT
		"127.0.0.0/8",    // loopback
		"169.254.0.0/16", // link-local
		"172.16.0.0/12",  // private
		"192.0.0.0/24",   // IETF protocol assignments
		"192.168.0.0/16", // private
		"198.18.0.0/15",  // benchmarking
		"224.0.0.0/4",    // multicast
		"240.0.0.0/4",    // reserved, and the broadcast address
		"::/128",         // unspecified
		"::1/128",        // loopback
		"::ffff:0:0/96",  // IPv4-mapped (normalised to IPv4 before this is checked)
		"100::/64",       // discard
		"fc00::/7",       // unique local
		"fe80::/10",      // link-local
		"ff00::/8",       // multicast
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// Reserved reports whether an address is private or reserved (an IPv4-mapped IPv6 address is
// judged as its IPv4 address).
func Reserved(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range reserved {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ReservedOverlap reports whether a range holds any private or reserved address.
func ReservedOverlap(p netip.Prefix) bool {
	for _, r := range reserved {
		if r.Overlaps(p) {
			return true
		}
	}
	return false
}

// Peers remembers SIEMLite's own clients: the addresses of signed-in admins, of firewalls that
// fetch a block list, and of log sources that have sent lately. None is ever blocked. Admins and
// firewalls are kept in the database too (Service.Restore reads them back at start); sources
// count again from their next message after a restart.
type Peers struct {
	admins, sources, feeds tracker
	now                    func() time.Time
}

// AdminWindow is how long an admin's address counts after their last request: a session's length.
const AdminWindow = 12 * time.Hour

// SourceWindow is how long a log source's address counts after its last message.
const SourceWindow = 24 * time.Hour

// FeedWindow is how long the address a block list was fetched from counts after the fetch: long
// enough for a firewall that polls once a day, or is off for a few days.
const FeedWindow = 7 * 24 * time.Hour

// maxPeers bounds each set; beyond it, addresses not seen within the window are dropped first.
const maxPeers = 100_000

// NewPeers returns an empty set.
func NewPeers() *Peers { return &Peers{now: time.Now} }

// NoteAdmin records a request from a signed-in admin.
func (p *Peers) NoteAdmin(a netip.Addr) {
	if p != nil {
		p.admins.note(a, p.now(), AdminWindow)
	}
}

// NoteSource records a message from a log source. It is on the ingest path, so it is cheap for an
// address already known.
func (p *Peers) NoteSource(a netip.Addr) {
	if p != nil {
		p.sources.note(a, p.now(), SourceWindow)
	}
}

// NoteFeed records a fetch of a block list's feed: the firewall holding its secret URL.
func (p *Peers) NoteFeed(a netip.Addr) {
	if p != nil {
		p.feeds.note(a, p.now(), FeedWindow)
	}
}

// Feed reports whether a block list was fetched from a within FeedWindow.
func (p *Peers) Feed(a netip.Addr) bool {
	return p != nil && p.feeds.seen(a, p.now(), FeedWindow)
}

// FeedIn reports whether a range holds an address a block list was fetched from lately.
func (p *Peers) FeedIn(r netip.Prefix) bool {
	return p != nil && p.feeds.any(r, p.now(), FeedWindow)
}

// Admin reports whether an admin has used SIEMLite from a within AdminWindow.
func (p *Peers) Admin(a netip.Addr) bool {
	return p != nil && p.admins.seen(a, p.now(), AdminWindow)
}

// Source reports whether a log source has sent from a within SourceWindow.
func (p *Peers) Source(a netip.Addr) bool {
	return p != nil && p.sources.seen(a, p.now(), SourceWindow)
}

// AdminIn and SourceIn report whether a range holds a recent admin's or source's address.
func (p *Peers) AdminIn(r netip.Prefix) bool {
	return p != nil && p.admins.any(r, p.now(), AdminWindow)
}

func (p *Peers) SourceIn(r netip.Prefix) bool {
	return p != nil && p.sources.any(r, p.now(), SourceWindow)
}

// tracker is a set of addresses with when each was last seen (Unix seconds).
type tracker struct {
	mu sync.RWMutex
	m  map[netip.Addr]*atomic.Int64
}

func (t *tracker) note(a netip.Addr, now time.Time, window time.Duration) {
	if !a.IsValid() {
		return
	}
	a = a.Unmap().WithZone("")
	sec := now.Unix()
	t.mu.RLock()
	v := t.m[a]
	t.mu.RUnlock()
	if v != nil {
		if v.Load() < sec {
			v.Store(sec)
		}
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[netip.Addr]*atomic.Int64{}
	}
	if v := t.m[a]; v != nil {
		v.Store(max(v.Load(), sec))
		return
	}
	if len(t.m) >= maxPeers {
		cut := now.Add(-window).Unix()
		for k, x := range t.m {
			if x.Load() < cut {
				delete(t.m, k)
			}
		}
		if len(t.m) >= maxPeers {
			return
		}
	}
	v = &atomic.Int64{}
	v.Store(sec)
	t.m[a] = v
}

func (t *tracker) seen(a netip.Addr, now time.Time, window time.Duration) bool {
	a = a.Unmap().WithZone("")
	t.mu.RLock()
	v := t.m[a]
	t.mu.RUnlock()
	return v != nil && v.Load() >= now.Add(-window).Unix()
}

func (t *tracker) any(r netip.Prefix, now time.Time, window time.Duration) bool {
	cut := now.Add(-window).Unix()
	t.mu.RLock()
	defer t.mu.RUnlock()
	for a, v := range t.m {
		if r.Contains(a) && v.Load() >= cut {
			return true
		}
	}
	return false
}

// recent returns the addresses seen within window, at most max of them (the latest), with when
// each was last seen (Unix seconds).
func (t *tracker) recent(now time.Time, window time.Duration, max int) map[string]int64 {
	cut := now.Add(-window).Unix()
	type seenAt struct {
		a   netip.Addr
		sec int64
	}
	var all []seenAt
	t.mu.RLock()
	for a, v := range t.m {
		if sec := v.Load(); sec >= cut {
			all = append(all, seenAt{a, sec})
		}
	}
	t.mu.RUnlock()
	slices.SortFunc(all, func(x, y seenAt) int { return cmp.Compare(y.sec, x.sec) })
	out := map[string]int64{}
	for _, x := range all[:min(len(all), max)] {
		out[x.a.String()] = x.sec
	}
	return out
}

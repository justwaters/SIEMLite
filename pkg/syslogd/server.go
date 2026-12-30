// Package syslogd receives syslog over UDP, TCP and TLS (RFC 5426, 6587 and
// 5425) and feeds each message through the same parser as /api/v1/logs.
//
// Syslog has no authentication, so senders are restricted to an allowlist
// of networks (by default loopback and private ranges).
package syslogd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"siemlite/pkg/ocsf"
	"siemlite/pkg/parser"
)

const (
	// MaxMessageSize is the largest message accepted; longer ones are dropped.
	MaxMessageSize = 64 << 10
	// DefaultMaxConnsPerSender is how many connections one sender address may hold open, so a
	// single allowed host can't take every slot and reset the real senders. A relay or a busy
	// host needs a handful; many senders behind one NAT address need more (MaxConnsPerSender).
	DefaultMaxConnsPerSender = 16
	// MaxConns is how many TCP and TLS connections are open at once.
	MaxConns      = 512
	udpSubmitWait = 200 * time.Millisecond
	tcpSubmitWait = 5 * time.Second
)

// A quiet sender keeps its connection: rsyslog and others hold one open and
// write only when there is something to send, and closing it after a quiet
// spell loses the next message (the sender's write succeeds into the closed
// connection). Senders that have gone away are found by TCP keepalive
// instead: unanswered probes from keepAliveIdle of silence close the
// connection after about keepAliveIdle + keepAliveCount*keepAliveInterval.
const (
	keepAliveIdle     = 2 * time.Minute
	keepAliveInterval = 30 * time.Second
	keepAliveCount    = 4
)

// handshakeTimeout is how long a TLS sender has to finish the handshake, so a
// connection that never starts one can't hold a slot. A var for tests.
var handshakeTimeout = 30 * time.Second

var streamListen = net.ListenConfig{KeepAliveConfig: net.KeepAliveConfig{
	Enable: true, Idle: keepAliveIdle, Interval: keepAliveInterval, Count: keepAliveCount,
}}

// DefaultAllow is the allowlist used when Config.Allow is empty: loopback,
// RFC 1918, CGNAT, IPv6 unique-local and link-local.
var DefaultAllow = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// SubmitFunc queues one event with any extra fields its parser extracted.
type SubmitFunc func(ctx context.Context, ev *ocsf.Event, fields map[string]string) error

// ParseFunc turns one message into an event (nil for blank lines). The
// default is the automatic parser.
type ParseFunc func(ctx context.Context, line string) (*ocsf.Event, map[string]string, error)

// Config selects listeners. An empty address disables that listener.
type Config struct {
	UDPAddr   string
	TCPAddr   string
	TLSAddr   string
	TLSConfig *tls.Config // required with TLSAddr
	Allow     []netip.Prefix
	// MaxConnsPerSender is how many TCP and TLS connections one sender address may hold open
	// (0: DefaultMaxConnsPerSender).
	MaxConnsPerSender int
	Parse             ParseFunc
	Submit            SubmitFunc
	Logger            *slog.Logger

	peer func(net.Conn) (netip.Addr, bool) // who a connection is from; tests replace it
}

// Stats counts messages since start.
type Stats struct {
	Received    uint64 `json:"received"`
	Rejected    uint64 `json:"rejected"` // invalid or oversized
	Dropped     uint64 `json:"dropped"`  // ingest queue full
	Denied      uint64 `json:"denied"`   // sender not in the allowlist
	Connections int64  `json:"connections"`
}

// Server is a running set of syslog listeners.
type Server struct {
	cfg Config
	// allow is the live allowlist; SetAllow swaps it without a restart.
	allow atomic.Pointer[[]netip.Prefix]

	udp       net.PacketConn
	listeners []net.Listener

	mu         sync.Mutex
	conns      map[net.Conn]netip.Addr // each open connection and its sender
	perIP      map[netip.Addr]int      // open connections per sender
	lastCapLog time.Time
	closed     bool
	wg         sync.WaitGroup
	slots      chan struct{}

	received, rejected, dropped, denied atomic.Uint64
	active                              atomic.Int64
	lastDenyLog                         atomic.Int64
}

// Start binds the configured listeners and starts serving. It fails without
// leaving anything running if any address cannot be bound.
func Start(cfg Config) (*Server, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Submit == nil {
		return nil, errors.New("syslogd: Submit is required")
	}
	if cfg.Parse == nil {
		cfg.Parse = func(_ context.Context, line string) (*ocsf.Event, map[string]string, error) {
			return parser.ParseLine(line, parser.Defaults{}), nil, nil
		}
	}
	if cfg.MaxConnsPerSender <= 0 {
		cfg.MaxConnsPerSender = DefaultMaxConnsPerSender
	}
	if cfg.peer == nil {
		cfg.peer = func(c net.Conn) (netip.Addr, bool) { return addrOf(c.RemoteAddr()) }
	}
	s := &Server{cfg: cfg, conns: map[net.Conn]netip.Addr{}, perIP: map[netip.Addr]int{}, slots: make(chan struct{}, MaxConns)}
	s.SetAllow(cfg.Allow)

	fail := func(err error) (*Server, error) {
		s.Close()
		return nil, err
	}
	if cfg.UDPAddr != "" {
		pc, err := net.ListenPacket("udp", cfg.UDPAddr)
		if err != nil {
			return fail(err)
		}
		s.udp = pc
	}
	if cfg.TCPAddr != "" {
		ln, err := streamListen.Listen(context.Background(), "tcp", cfg.TCPAddr)
		if err != nil {
			return fail(err)
		}
		s.listeners = append(s.listeners, ln)
	}
	if cfg.TLSAddr != "" {
		if cfg.TLSConfig == nil {
			return fail(errors.New("syslogd: TLSConfig is required for a TLS listener"))
		}
		ln, err := streamListen.Listen(context.Background(), "tcp", cfg.TLSAddr)
		if err != nil {
			return fail(err)
		}
		s.listeners = append(s.listeners, tls.NewListener(ln, cfg.TLSConfig))
	}

	if s.udp != nil {
		s.wg.Add(1)
		go s.serveUDP()
	}
	for _, ln := range s.listeners {
		s.wg.Add(1)
		go s.serveStream(ln)
	}
	return s, nil
}

// UDPAddr returns the bound UDP address, or nil.
func (s *Server) UDPAddr() net.Addr {
	if s.udp == nil {
		return nil
	}
	return s.udp.LocalAddr()
}

// StreamAddrs returns the bound TCP and TLS addresses, in that order.
func (s *Server) StreamAddrs() []net.Addr {
	out := make([]net.Addr, len(s.listeners))
	for i, ln := range s.listeners {
		out[i] = ln.Addr()
	}
	return out
}

// Close stops all listeners, disconnects senders and waits for in-flight
// messages to be submitted.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.udp != nil {
		s.udp.Close()
	}
	for _, ln := range s.listeners {
		ln.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

// Stats returns current counters.
func (s *Server) Stats() Stats {
	return Stats{
		Received:    s.received.Load(),
		Rejected:    s.rejected.Load(),
		Dropped:     s.dropped.Load(),
		Denied:      s.denied.Load(),
		Connections: s.active.Load(),
	}
}

// SetAllow replaces the networks allowed to send, taking effect at once for
// new datagrams and connections. An empty list means DefaultAllow. TCP and TLS
// connections from senders the new list doesn't allow are closed.
func (s *Server) SetAllow(allow []netip.Prefix) {
	if len(allow) == 0 {
		allow = DefaultAllow
	}
	cp := make([]netip.Prefix, 0, len(allow))
	for _, p := range allow {
		if p, ok := plainPrefix(p); ok {
			cp = append(cp, p)
		}
	}
	// Stored under the lock that register takes: a connection is either registered already and
	// checked below, or is checked against the new list when it registers.
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allow.Store(&cp)
	for c, a := range s.conns {
		if !matches(cp, a) {
			c.Close() // serveConn sees the close and lets go of its slot
		}
	}
}

// plainPrefix reads a prefix as the addresses it matches are read: an IPv4 one for a 4-in-6 prefix
// (::ffff:10.0.0.0/104 is 10.0.0.0/8), without a zone. A 4-in-6 prefix wider than the IPv4 space
// isn't one network of IPv4 addresses, so it is refused.
func plainPrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return p, false
	}
	bits := p.Bits()
	if p.Addr().Is4In6() {
		if bits < 96 {
			return p, false
		}
		bits -= 96
	}
	return netip.PrefixFrom(p.Addr().Unmap().WithZone(""), bits).Masked(), true
}

// matches reports whether a sender is in the networks, ignoring its IPv6 zone (fe80::1%eth0): a
// prefix never contains a zoned address.
func matches(nets []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	for _, p := range nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// senderConns is how many connections a sender holds open.
func (s *Server) senderConns(a netip.Addr) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.perIP[a.Unmap().WithZone("")]
}

// Allow returns the networks currently allowed to send.
func (s *Server) Allow() []netip.Prefix { return *s.allow.Load() }

// ParseAllow parses comma-, space- or newline-separated CIDRs and bare IPs.
func ParseAllow(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) }) {
		if !strings.Contains(part, "/") {
			a, err := netip.ParseAddr(part)
			if err != nil {
				return nil, fmt.Errorf("%q is not an IP address or network", part)
			}
			a = a.Unmap().WithZone("")
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or network", part)
		}
		p, ok := plainPrefix(p)
		if !ok {
			return nil, fmt.Errorf("%q is not an IPv4 network written as IPv6 (an IPv4-mapped network is ::ffff:a.b.c.d/96 to /128)", part)
		}
		out = append(out, p)
	}
	return out, nil
}

// NamesSender reports whether the allowlist names addr specifically: an entry holding it that
// is a /24 or smaller for IPv4, or a /48 or smaller for IPv6. A wide entry such as 0.0.0.0/0
// lets anyone send, so a sender it admits isn't one an admin chose.
func (s *Server) NamesSender(addr netip.Addr) bool {
	if s == nil {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range *s.allow.Load() {
		if p.Contains(addr) && ((addr.Is4() && p.Bits() >= 24) || (addr.Is6() && p.Bits() >= 48)) {
			return true
		}
	}
	return false
}

func (s *Server) allowed(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if matches(*s.allow.Load(), addr) {
		return true
	}
	s.denied.Add(1)
	// Log at most once a minute so a flood cannot fill the log.
	now := time.Now().Unix()
	if last := s.lastDenyLog.Load(); now-last >= 60 && s.lastDenyLog.CompareAndSwap(last, now) {
		s.cfg.Logger.Warn("syslog sender not in allowlist; dropping (see Manage on the Syslog source, on the Sources tab of the Ingest page)", "sender", addr)
	}
	return false
}

func (s *Server) serveUDP() {
	defer s.wg.Done()
	buf := make([]byte, MaxMessageSize)
	for {
		n, from, err := s.udp.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.cfg.Logger.Warn("syslog udp read failed", "err", err)
			continue
		}
		addr, ok := addrOf(from)
		if !ok || !s.allowed(addr) {
			continue
		}
		// One message per datagram (RFC 5426), but tolerate senders that
		// batch several newline-separated lines.
		for _, msg := range bytes.Split(buf[:n], []byte("\n")) {
			s.handle(msg, addr, udpSubmitWait)
		}
	}
}

func (s *Server) serveStream(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			s.cfg.Logger.Warn("syslog accept failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		addr, ok := s.cfg.peer(conn)
		if !ok || !s.allowed(addr) {
			conn.Close()
			continue
		}
		select {
		case s.slots <- struct{}{}:
		default:
			s.cfg.Logger.Warn("syslog connection limit reached; refusing", "sender", addr, "limit", MaxConns)
			conn.Close()
			continue
		}
		if !s.register(conn, addr) {
			conn.Close()
			<-s.slots
			continue
		}
		go s.serveConn(conn, addr)
	}
}

// register takes note of an accepted connection, or reports false when it must be refused: the
// server is closing, the allowlist changed since the sender was checked, or the sender holds as
// many connections as it may.
func (s *Server) register(conn net.Conn, addr netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false // the closed listener ends the accept loop
	}
	if !s.allowed(addr) {
		return false
	}
	if s.perIP[addr] >= s.cfg.MaxConnsPerSender {
		if time.Since(s.lastCapLog) >= time.Minute { // at most once a minute, so a flood can't fill the log
			s.lastCapLog = time.Now()
			s.cfg.Logger.Warn("syslog sender holds too many connections; refusing more (raise -syslog-max-conns-per-sender if many senders share this address)",
				"sender", addr, "limit", s.cfg.MaxConnsPerSender)
		}
		return false
	}
	s.conns[conn] = addr
	s.perIP[addr]++
	s.wg.Add(1)
	return true
}

func (s *Server) serveConn(conn net.Conn, addr netip.Addr) {
	s.active.Add(1)
	defer func() {
		conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		if s.perIP[addr]--; s.perIP[addr] <= 0 {
			delete(s.perIP, addr)
		}
		s.mu.Unlock()
		s.active.Add(-1)
		<-s.slots
		s.wg.Done()
	}()
	if tc, ok := conn.(*tls.Conn); ok {
		ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
		err := tc.HandshakeContext(ctx)
		cancel()
		if err != nil {
			s.cfg.Logger.Debug("syslog TLS handshake failed", "sender", addr, "err", err)
			return
		}
	}
	r := bufio.NewReaderSize(conn, MaxMessageSize+16)
	for {
		msg, err := readFrame(r)
		if errors.Is(err, errTooLong) {
			s.rejected.Add(1)
			continue
		}
		if err != nil {
			if len(msg) > 0 { // final line without a trailing newline
				s.handle(msg, addr, tcpSubmitWait)
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.cfg.Logger.Debug("syslog connection ended", "sender", addr, "err", err)
			}
			return
		}
		s.handle(msg, addr, tcpSubmitWait)
	}
}

var errTooLong = errors.New("syslog message too long")

// readFrame reads one message using octet-counting ("LEN SP MSG", RFC 6587
// 3.4.1 and RFC 5425) when the frame starts with a length, otherwise
// newline-delimited framing. Each frame is detected separately, so senders
// may mix them.
func readFrame(r *bufio.Reader) ([]byte, error) {
	for i := 1; i <= 7; i++ {
		b, err := r.Peek(i)
		if err != nil {
			if len(b) == 0 {
				return nil, err
			}
			break
		}
		c := b[i-1]
		if c == ' ' && i > 1 {
			n, _ := strconv.Atoi(string(b[:i-1]))
			if n <= 0 {
				break
			}
			// A counted message starts with its <PRI>. "10 failed logins" at the
			// start of a newline-delimited line is not a count.
			if next, err := r.Peek(i + 1); err != nil || next[i] != '<' {
				break
			}
			r.Discard(i)
			if n > MaxMessageSize {
				_, err := r.Discard(n)
				if err != nil {
					return nil, err
				}
				return nil, errTooLong
			}
			msg := make([]byte, n)
			if _, err := io.ReadFull(r, msg); err != nil {
				return nil, err
			}
			return msg, nil
		}
		if c < '0' || c > '9' || (i == 1 && c == '0') {
			break
		}
	}

	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		// Skip the rest of the oversized line.
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = r.ReadSlice('\n')
		}
		if err != nil {
			return nil, err
		}
		return nil, errTooLong
	}
	return bytes.Clone(line), err
}

// handle parses one message and submits it.
func (s *Server) handle(msg []byte, from netip.Addr, wait time.Duration) {
	defer func() { // a parser that panics on one message must not end the process
		if p := recover(); p != nil {
			s.dropped.Add(1)
			s.cfg.Logger.Error("syslog message handling panicked; message dropped", "sender", from, "panic", p)
		}
	}()
	msg = bytes.TrimRight(msg, "\r\n\x00")
	if len(bytes.TrimSpace(msg)) == 0 {
		return
	}
	s.received.Add(1)
	if len(msg) > MaxMessageSize {
		s.rejected.Add(1)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	ev, fields, err := s.cfg.Parse(ctx, string(msg))
	if err != nil {
		s.dropped.Add(1)
		return
	}
	if ev == nil {
		return
	}
	if ev.Metadata.Product == nil {
		ev.Metadata.Product = &ocsf.Product{Name: "syslog"}
	}
	if ev.Device == nil {
		ev.Device = &ocsf.Endpoint{}
	}
	ev.Device.IP = from.Unmap().String()

	err = s.cfg.Submit(ctx, ev, fields)
	var verr *ocsf.ValidationError
	switch {
	case err == nil:
	case errors.As(err, &verr):
		s.rejected.Add(1)
	default:
		s.dropped.Add(1)
	}
}

func addrOf(a net.Addr) (netip.Addr, bool) {
	switch v := a.(type) {
	case *net.UDPAddr:
		ap := v.AddrPort()
		return ap.Addr().Unmap().WithZone(""), ap.Addr().IsValid()
	case *net.TCPAddr:
		ap := v.AddrPort()
		return ap.Addr().Unmap().WithZone(""), ap.Addr().IsValid()
	}
	ap, err := netip.ParseAddrPort(a.String())
	return ap.Addr().Unmap().WithZone(""), err == nil
}

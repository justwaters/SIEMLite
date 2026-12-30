package syslogd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"siemlite/pkg/ocsf"
)

// senders gives each connection of a test server the sender address its dial chose: loopback
// addresses other than 127.0.0.1 can't be dialled from everywhere (macOS has only that one).
type senders chan netip.Addr

func (q senders) peer(net.Conn) (netip.Addr, bool) { return <-q, true }

// dial connects as the sender; the server accepts connections in the order they are made.
func (q senders) dial(t *testing.T, sender, remote string) net.Conn {
	t.Helper()
	q <- netip.MustParseAddr(sender)
	c, err := net.DialTimeout("tcp", remote, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// closedByServer reports whether the server has closed c (a read ends rather than waiting).
func closedByServer(c net.Conn) bool {
	c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

// One allowed host can't hold every connection slot: past DefaultMaxConnsPerSender its new
// connections are refused, while another sender still gets in. Idle connections stay open.
func TestPerSenderConnectionCap(t *testing.T) {
	var got sink
	from := make(senders, 64)
	srv, err := Start(Config{TCPAddr: "127.0.0.1:0", Submit: got.submit, peer: from.peer})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	addr := srv.StreamAddrs()[0].String()
	var held []net.Conn
	for range DefaultMaxConnsPerSender {
		held = append(held, from.dial(t, "127.0.0.1", addr))
	}
	extra := from.dial(t, "127.0.0.1", addr)
	if !closedByServer(extra) {
		t.Error("a connection past the per-sender cap was kept")
	}
	other := from.dial(t, "127.0.0.2", addr)
	if _, err := io.WriteString(other, "<13>Oct  2 12:00:00 web1 app: from another sender\n"); err != nil {
		t.Fatal(err)
	}
	got.wait(t, 1)
	for i, c := range held {
		if closedByServer(c) {
			t.Fatalf("idle connection %d was closed", i)
		}
	}
	// A slot freed by a sender's own connection closing is usable again.
	held[0].Close()
	deadline := time.Now().Add(2 * time.Second)
	for srv.senderConns(netip.MustParseAddr("127.0.0.1")) >= DefaultMaxConnsPerSender && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	again := from.dial(t, "127.0.0.1", addr)
	if closedByServer(again) {
		t.Error("a freed slot was not usable")
	}
}

// The cap is a setting, and the log line of a refusal names it.
func TestPerSenderCapIsConfigurable(t *testing.T) {
	var got sink
	var logged bytes.Buffer
	from := make(senders, 64)
	srv, err := Start(Config{TCPAddr: "127.0.0.1:0", Submit: got.submit, peer: from.peer, MaxConnsPerSender: 2,
		Logger: slog.New(slog.NewTextHandler(&logged, nil))})
	if err != nil {
		t.Fatal(err)
	}
	addr := srv.StreamAddrs()[0].String()
	for i := range 2 {
		if closedByServer(from.dial(t, "10.0.0.1", addr)) {
			t.Fatalf("connection %d of 2 was refused", i+1)
		}
	}
	if !closedByServer(from.dial(t, "10.0.0.1", addr)) {
		t.Error("a third connection was kept")
	}
	srv.Close() // the log is written by the server's goroutines
	if s := logged.String(); !strings.Contains(s, "-syslog-max-conns-per-sender") || !strings.Contains(s, "limit=2") {
		t.Errorf("log: %s", s)
	}
}

// A sender checked against the old allowlist, whose connection is registered only after the new
// list was applied, is refused then: SetAllow couldn't see the connection to close it.
func TestSetAllowBetweenCheckAndRegister(t *testing.T) {
	var got sink
	srv, err := Start(Config{Submit: got.submit})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	a := netip.MustParseAddr("10.0.0.1")
	if !srv.allowed(a) {
		t.Fatal("not allowed by the default list")
	}
	srv.SetAllow([]netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")})
	c, other := net.Pipe()
	defer c.Close()
	defer other.Close()
	if srv.register(c, a) {
		srv.wg.Done()
		t.Error("a sender no longer allowed was registered")
	}
	if n := srv.senderConns(a); n != 0 {
		t.Errorf("%d connections counted", n)
	}
}

// Removing a sender from the allowlist closes its connections that are open; others stay.
func TestSetAllowClosesConnectionsOfRemovedSenders(t *testing.T) {
	var got sink
	from := make(senders, 64)
	srv, err := Start(Config{TCPAddr: "127.0.0.1:0", Submit: got.submit, peer: from.peer})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	addr := srv.StreamAddrs()[0].String()
	gone := from.dial(t, "127.0.0.1", addr)
	stays := from.dial(t, "127.0.0.2", addr)
	io.WriteString(gone, "<13>Oct  2 12:00:00 web1 app: x\n")
	io.WriteString(stays, "<13>Oct  2 12:00:00 web1 app: y\n")
	got.wait(t, 2)
	srv.SetAllow([]netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")})
	if !closedByServer(gone) {
		t.Error("a sender no longer allowed stayed connected")
	}
	if closedByServer(stays) {
		t.Error("an allowed sender was disconnected")
	}
}

// A zoned link-local address matches the default fe80::/10, and a 4-in-6 network means its IPv4 one.
func TestAllowlistZonesAndMappedNetworks(t *testing.T) {
	srv := &Server{cfg: Config{Logger: slog.Default()}}
	srv.SetAllow(nil)
	if !srv.allowed(netip.MustParseAddr("fe80::1%eth0")) {
		t.Error("a zoned link-local sender is not allowed by the default list")
	}
	if a, ok := addrOf(&net.TCPAddr{IP: net.ParseIP("fe80::1"), Port: 5, Zone: "eth0"}); !ok || a.Zone() != "" {
		t.Errorf("addrOf kept the zone: %v", a)
	}
	allow, err := ParseAllow("::ffff:10.0.0.0/104, ::ffff:192.0.2.9/128")
	if err != nil {
		t.Fatal(err)
	}
	srv.SetAllow(allow)
	for ip, want := range map[string]bool{"10.1.2.3": true, "::ffff:10.1.2.3": true, "192.0.2.9": true, "11.0.0.1": false} {
		if got := srv.allowed(netip.MustParseAddr(ip)); got != want {
			t.Errorf("allowed(%s) = %v, want %v", ip, got, want)
		}
	}
	if !srv.NamesSender(netip.MustParseAddr("192.0.2.9")) {
		t.Error("a 4-in-6 host entry doesn't name its sender")
	}
	if _, err := ParseAllow("::ffff:0.0.0.0/80"); err == nil {
		t.Error("a 4-in-6 network wider than IPv4 was accepted")
	}
	srv.SetAllow([]netip.Prefix{netip.MustParsePrefix("fe80::/48")})
	if !srv.NamesSender(netip.MustParseAddr("fe80::1%eth0")) {
		t.Error("a zoned sender isn't named by fe80::/48")
	}
}

// A parser that panics on a message costs that message, not the process.
func TestPanicInParserDropsTheMessage(t *testing.T) {
	var got sink
	srv := &Server{cfg: Config{Logger: slog.Default(), Submit: got.submit,
		Parse: func(context.Context, string) (*ocsf.Event, map[string]string, error) { panic("boom") }}}
	srv.handle([]byte("hello"), netip.MustParseAddr("10.0.0.1"), time.Second)
	if srv.dropped.Load() != 1 {
		t.Errorf("dropped = %d, want 1", srv.dropped.Load())
	}
}

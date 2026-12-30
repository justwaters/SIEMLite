package api

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// aged puts a pair in place as SIEMLite makes it, but due to expire at notAfter.
func aged(t *testing.T, notAfter time.Time) (certFile, keyFile, fingerprint string) {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "siemlite.crt"), filepath.Join(dir, "siemlite.key")
	oldNow := certNow
	certNow = func() time.Time { return notAfter.AddDate(-2, 0, 0) }
	defer func() { certNow = oldNow }()
	fp, _, err := EnsureCertificate(certFile, keyFile, []string{"localhost"})
	if err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, fp
}

func served(t *testing.T, certFile, keyFile string) string {
	t.Helper()
	p, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("the pair doesn't load: %v", err)
	}
	return fingerprintOf(p.Certificate[0])
}

func leftovers(t *testing.T, certFile string) {
	t.Helper()
	if es, _ := os.ReadDir(filepath.Dir(certFile)); len(es) != 2 {
		t.Errorf("files left: %v", es)
	}
}

// The kind with name constraints is renewed too, once it is within 30 days of expiring, and the key
// keeps a stricter mode.
func TestConstrainedCertificateIsRenewed(t *testing.T) {
	c, k, fp := aged(t, time.Now().AddDate(0, 2, 0))
	if got, generated, err := EnsureCertificate(c, k, []string{"localhost"}); err != nil || generated || got != fp {
		t.Errorf("one that is still good: generated %v, err %v", generated, err)
	}
	c, k, fp = aged(t, time.Now().AddDate(0, 0, 10))
	if err := os.Chmod(k, 0o400); err != nil {
		t.Fatal(err)
	}
	got, generated, err := EnsureCertificate(c, k, []string{"localhost"})
	if err != nil || !generated || got == fp || served(t, c, k) != got {
		t.Fatalf("generated %v, err %v", generated, err)
	}
	if info, _ := os.Stat(k); info.Mode().Perm()&^0o444 != 0 && info.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", info.Mode().Perm())
	}
	leftovers(t, c)
}

// Whichever step of a renewal fails, the old pair is still there and is used.
func TestFailedRenewalKeepsTheOldPair(t *testing.T) {
	t.Cleanup(func() { rename = os.Rename })
	for failing := 1; failing <= 2; failing++ {
		c, k, fp := aged(t, time.Now().AddDate(0, 0, 10))
		n := 0
		rename = func(from, to string) error {
			if n++; n == failing {
				return errors.New("no")
			}
			return os.Rename(from, to)
		}
		got, generated, err := EnsureCertificate(c, k, []string{"localhost"})
		if err != nil || generated || got != fp || served(t, c, k) != fp {
			t.Errorf("move %d failed: generated %v, err %v", failing, generated, err)
		}
		leftovers(t, c)
	}
}

// Stopped between the two moves, the next start finishes the renewal instead of refusing the pair.
// The same goes for the first certificate.
func TestStoppedRenewalIsFinished(t *testing.T) {
	t.Cleanup(func() { rename = os.Rename })
	for _, first := range []bool{false, true} {
		c, k, fp := aged(t, time.Now().AddDate(0, 0, 10))
		if first {
			os.Remove(c)
			os.Remove(k)
		}
		n := 0
		rename = func(from, to string) error {
			if n++; n == 2 {
				panic("stopped")
			}
			return os.Rename(from, to)
		}
		func() {
			defer func() { recover() }()
			EnsureCertificate(c, k, []string{"localhost"})
		}()
		rename = os.Rename
		if _, err := tls.LoadX509KeyPair(c, k); err == nil {
			t.Fatal("the pair wasn't left half replaced, so this tests nothing")
		}
		got, _, err := EnsureCertificate(c, k, []string{"localhost"})
		if err != nil || got == fp || served(t, c, k) != got {
			t.Errorf("first %v: next start: %v", first, err)
		}
		leftovers(t, c)
	}
}

// Names that can't be in a certificate are put right or left out, and the pair loads again.
func TestCertificateForOddHostNames(t *testing.T) {
	dir := t.TempDir()
	c, k := filepath.Join(dir, "c"), filepath.Join(dir, "k")
	hosts := []string{"localhost", "Siem.lan.", "web 1", "Jd’s-Mac", "[::1]", "fe80::1%eth0", "https://x.lan", "x.lan:8443", "a..b", ".", "", "my_host", "*.corp.example", "127.0.0.1", "LOCALHOST"}
	for range 2 { // the second is the next start
		if _, _, err := EnsureCertificate(c, k, hosts); err != nil {
			t.Fatal(err)
		}
	}
	p, err := tls.LoadX509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"localhost", "siem.lan", "my_host", "*.corp.example"}; !slices.Equal(p.Leaf.DNSNames, want) {
		t.Errorf("names %v, want %v", p.Leaf.DNSNames, want)
	}
	if want := []net.IP{net.ParseIP("::1"), net.ParseIP("fe80::1"), net.ParseIP("127.0.0.1")}; !slices.EqualFunc(p.Leaf.IPAddresses, want, net.IP.Equal) {
		t.Errorf("addresses %v, want %v", p.Leaf.IPAddresses, want)
	}
	roots := x509.NewCertPool()
	roots.AddCert(p.Leaf)
	for _, n := range []string{"siem.lan", "a.corp.example", "fe80::1"} {
		if _, err := p.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: n}); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
}

// A certificate somebody made with SIEMLite's name on it, but not the way SIEMLite makes one, is
// theirs.
func TestLookalikeCertificateIsNotRenewed(t *testing.T) {
	c, k, fp := aged(t, time.Now().AddDate(0, 0, 10))
	p, err := tls.LoadX509KeyPair(c, k)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*x509.Certificate){
		"another validity": func(t *x509.Certificate) { t.NotBefore = t.NotAfter.AddDate(-1, 0, 0) },
		"another purpose":  func(t *x509.Certificate) { t.ExtKeyUsage = append(t.ExtKeyUsage, x509.ExtKeyUsageClientAuth) },
		"another subject":  func(t *x509.Certificate) { t.Subject.Country = []string{"NL"} },
	} {
		tmpl := *p.Leaf
		tmpl.Subject.Names, tmpl.RawSubject, tmpl.RawIssuer = nil, nil, nil
		change(&tmpl)
		der, err := x509.CreateCertificate(nil, &tmpl, &tmpl, p.Leaf.PublicKey, p.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		if renewable(der, time.Now()) {
			t.Errorf("%s: taken for SIEMLite's own (%s)", name, fp)
		}
	}
}

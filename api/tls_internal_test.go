package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"testing"
	"time"
)

// The self-signed certificate is a trust anchor people install (curl --cacert, a browser's
// authorities), so its key must not be able to vouch for any other site: a certificate for
// accounts.google.com or 8.8.8.8 signed with it is refused by a client that trusts only it.
// It still verifies for its own names and addresses.
func TestSelfSignedCertificateCanOnlyVouchForItself(t *testing.T) {
	hosts := []string{"localhost", "127.0.0.1", "::1", "siem.lan", "10.1.2.3"}
	der, keyPEM, err := selfSigned(hosts)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(keyPEM)
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	// Still a trust anchor that serves itself, for every name and address it was made for.
	for _, name := range hosts {
		if _, err := ca.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Errorf("the certificate itself for %s: %v", name, err)
		}
	}
	if !ca.IsCA || !ca.PermittedDNSDomainsCritical || ca.MaxPathLen != 0 || !ca.MaxPathLenZero {
		t.Errorf("IsCA %v, name constraints critical %v, path length %d (zero %v)", ca.IsCA, ca.PermittedDNSDomainsCritical, ca.MaxPathLen, ca.MaxPathLenZero)
	}

	leaf := func(dns string, ip net.IP) *x509.Certificate {
		t.Helper()
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: dns},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if dns != "" {
			tmpl.DNSNames = []string{dns}
		}
		if ip != nil {
			tmpl.IPAddresses = []net.IP{ip}
		}
		d, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(d)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, tc := range []struct {
		name string
		ip   net.IP
		as   string
	}{
		{"accounts.google.com", nil, "accounts.google.com"},
		{"", net.ParseIP("8.8.8.8"), "8.8.8.8"},
		{"", net.ParseIP("2001:4860:4860::8888"), "2001:4860:4860::8888"},
		{"", net.ParseIP("10.1.2.4"), "10.1.2.4"},
		{"siem.lan.evil.example", nil, "siem.lan.evil.example"},
	} {
		if _, err := leaf(tc.name, tc.ip).Verify(x509.VerifyOptions{Roots: roots, DNSName: tc.as}); err == nil {
			t.Errorf("a certificate for %s signed with SIEMLite's key was accepted", tc.as)
		}
	}
	// The refusal is the name constraints, not something else about the forged certificates.
	if _, err := leaf("siem.lan", nil).Verify(x509.VerifyOptions{Roots: roots, DNSName: "siem.lan"}); err != nil {
		t.Errorf("a certificate for its own name: %v", err)
	}
}

// An unconstrained certificate SIEMLite made earlier keeps working until it is due for renewal
// (clients that trust or pin it aren't broken); then it is replaced by a constrained one. A
// certificate somebody brought is never touched.
func TestEnsureCertificateRenewsOnlyOldGeneratedCertificates(t *testing.T) {
	legacy := func(cn string, notAfter time.Time) (certPEM, keyPEM []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn, Organization: []string{cn}},
			NotBefore: notAfter.AddDate(-2, 0, 0).Add(-time.Hour), NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, DNSNames: []string{"localhost"}}
		d, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		kd, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
	}
	for _, tc := range []struct {
		name      string
		cn        string
		notAfter  time.Time
		regenerat bool
	}{
		{"old and still good", "SIEMLite", time.Now().AddDate(1, 0, 0), false},
		{"old and nearly expired", "SIEMLite", time.Now().AddDate(0, 0, 10), true},
		{"old and expired", "SIEMLite", time.Now().Add(-time.Hour), true},
		{"somebody else's, expired", "corp", time.Now().Add(-time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			certFile, keyFile := dir+"/c.crt", dir+"/c.key"
			c, k := legacy(tc.cn, tc.notAfter)
			os.WriteFile(certFile, c, 0o644)
			os.WriteFile(keyFile, k, 0o600)
			_, generated, err := EnsureCertificate(certFile, keyFile, []string{"localhost"})
			if err != nil || generated != tc.regenerat {
				t.Fatalf("generated %v, err %v; want generated %v", generated, err, tc.regenerat)
			}
			if generated {
				b, _ := os.ReadFile(certFile)
				blk, _ := pem.Decode(b)
				n, _ := x509.ParseCertificate(blk.Bytes)
				if len(n.PermittedDNSDomains) == 0 {
					t.Error("the replacement has no name constraints")
				}
			}
		})
	}
}

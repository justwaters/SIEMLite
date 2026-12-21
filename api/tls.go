package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// EnsureCertificate makes sure certFile/keyFile exist. If both are present
// they are used untouched (bring your own cert). If neither exists, a
// self-signed ECDSA certificate valid for hosts is generated. It returns the
// SHA-256 fingerprint of the certificate so clients can pin it.
func EnsureCertificate(certFile, keyFile string, hosts []string) (fingerprint string, generated bool, err error) {
	_, certErr := os.Stat(certFile)
	_, keyErr := os.Stat(keyFile)
	switch {
	case certErr == nil && keyErr == nil:
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return "", false, fmt.Errorf("load TLS certificate: %w", err)
		}
		if !oldGeneratedCertificate(pair.Certificate[0], time.Now()) {
			return fingerprintOf(pair.Certificate[0]), false, nil
		}
		// One SIEMLite made before its certificates were name-constrained, and it is due for
		// renewal: replace it with a constrained one (below).
	case certErr == nil || keyErr == nil:
		return "", false, errors.New("TLS certificate and key must both exist or both be absent")
	}

	der, keyPEM, err := selfSigned(hosts)
	if err != nil {
		return "", false, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certFile, certPEM, 0o644); err != nil {
		return "", false, fmt.Errorf("write certificate: %w", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return "", false, fmt.Errorf("write private key: %w", err)
	}
	return fingerprintOf(der), true, nil
}

// oldGeneratedCertificate reports whether der is a certificate SIEMLite generated itself
// (self-signed, a CA, issued to SIEMLite) without name constraints that has expired or is
// within 30 days of it. Those are replaced at start-up; one that is still good is left alone, so
// clients that trust or pin it keep working until then. Certificates people brought are never
// touched.
func oldGeneratedCertificate(der []byte, now time.Time) bool {
	c, err := x509.ParseCertificate(der)
	if err != nil || !c.IsCA || len(c.PermittedDNSDomains) > 0 || len(c.PermittedIPRanges) > 0 {
		return false
	}
	if c.Subject.CommonName != "SIEMLite" || len(c.Subject.Organization) != 1 || c.Subject.Organization[0] != "SIEMLite" ||
		c.CheckSignatureFrom(c) != nil {
		return false
	}
	return now.After(c.NotAfter.AddDate(0, 0, -30))
}

func selfSigned(hosts []string) (der, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "SIEMLite", Organization: []string{"SIEMLite"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		// Self-signed and a CA, so it is usable directly as a trust anchor (curl --cacert, a
		// browser's authorities), but only for its own names: critical name constraints stop
		// its key vouching for any other site, and it can't sign another CA.
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip, bits = ip4, 32
			}
			tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
			tmpl.PermittedDNSDomains = append(tmpl.PermittedDNSDomains, h)
		}
	}
	if len(tmpl.PermittedDNSDomains) == 0 {
		// No constraint at all would permit every name; this one permits none that exist.
		tmpl.PermittedDNSDomains = []string{"siemlite.invalid"}
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return der, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

func fingerprintOf(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

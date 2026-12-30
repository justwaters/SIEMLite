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
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// EnsureCertificate makes sure certFile/keyFile exist. If both are present and somebody brought them
// they are used untouched. If neither exists, a self-signed ECDSA certificate valid for hosts is
// generated, and one SIEMLite generated is replaced when it is within 30 days of expiring. If that
// fails, the old pair stays and is used. It returns the SHA-256 fingerprint of the certificate so
// clients can pin it.
func EnsureCertificate(certFile, keyFile string, hosts []string) (fingerprint string, generated bool, err error) {
	// The files themselves where these are links, so replacing one doesn't replace the link.
	certFile, keyFile = linkTarget(certFile), linkTarget(keyFile)
	if err := finishReplacing(certFile, keyFile); err != nil {
		return "", false, err
	}
	_, certErr := os.Stat(certFile)
	_, keyErr := os.Stat(keyFile)
	old := ""
	switch {
	case certErr == nil && keyErr == nil:
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return "", false, fmt.Errorf("load TLS certificate: %w", err)
		}
		old = fingerprintOf(pair.Certificate[0])
		if len(pair.Certificate) != 1 || !renewable(pair.Certificate[0], time.Now()) {
			return old, false, nil
		}
	case certErr == nil || keyErr == nil:
		return "", false, errors.New("TLS certificate and key must both exist or both be absent")
	}

	der, err := generatePair(certFile, keyFile, hosts)
	if err != nil {
		if old != "" {
			slog.Warn("couldn't renew the self-signed TLS certificate; still using the old one", "cert", certFile, "err", err)
			return old, false, nil
		}
		return "", false, err
	}
	if old != "" {
		slog.Warn("renewed the self-signed TLS certificate, which was about to expire or had; clients that trust or pin the old one need the new one", "cert", certFile)
	}
	return fingerprintOf(der), true, nil
}

func linkTarget(path string) string {
	if p, err := filepath.EvalSymlinks(path); err == nil {
		return p
	}
	return path
}

// newSuffix is added to the names of a new certificate and key until they are moved into place.
const newSuffix = ".siemlite-new"

// rename is os.Rename (replaced by tests).
var rename = os.Rename

// generatePair makes a certificate and key and puts them in place. Both are written in full beside
// the files they replace, then the key is moved into place, then the certificate. Stopped between the
// two moves, the next start finds a new certificate waiting that belongs to the key, and finishes
// (finishReplacing). If a step fails, what was there is put back.
func generatePair(certFile, keyFile string, hosts []string) (der []byte, err error) {
	der, keyPEM, err := selfSigned(hosts)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, fmt.Errorf("the certificate made can't be used: %w", err)
	}
	newCert, newKey := certFile+newSuffix, keyFile+newSuffix
	defer os.Remove(newKey)
	if err := writeNew(newCert, certPEM, modeOf(certFile, 0o644)); err != nil {
		os.Remove(newCert)
		return nil, fmt.Errorf("write certificate: %w", err)
	}
	if err := writeNew(newKey, keyPEM, modeOf(keyFile, 0o600)&0o600); err != nil {
		os.Remove(newCert)
		return nil, fmt.Errorf("write private key: %w", err)
	}
	oldKey, readErr := os.ReadFile(keyFile)
	keyMode := modeOf(keyFile, 0o600)
	if err := rename(newKey, keyFile); err != nil {
		os.Remove(newCert)
		return nil, fmt.Errorf("write private key: %w", err)
	}
	if err := rename(newCert, certFile); err != nil {
		if readErr != nil {
			os.Remove(keyFile) // there was none
		} else if rerr := errors.Join(writeNew(newKey, oldKey, keyMode), os.Rename(newKey, keyFile)); rerr != nil {
			// The new certificate stays where the next start looks for it.
			return nil, fmt.Errorf("write certificate: %w (and the old key couldn't be put back: %w)", err, rerr)
		}
		os.Remove(newCert)
		return nil, fmt.Errorf("write certificate: %w", err)
	}
	return der, nil
}

// finishReplacing completes generatePair if SIEMLite was stopped in the middle of it: a new
// certificate that belongs to the key in place is moved into place too. Anything else left over is
// from before the first move and is removed.
func finishReplacing(certFile, keyFile string) error {
	newCert, newKey := certFile+newSuffix, keyFile+newSuffix
	if _, err := os.Stat(newCert); err == nil {
		if _, err := tls.LoadX509KeyPair(newCert, keyFile); err == nil {
			if err := rename(newCert, certFile); err != nil {
				return fmt.Errorf("finish renewing the TLS certificate: %w", err)
			}
		}
	}
	os.Remove(newCert)
	os.Remove(newKey)
	return nil
}

func modeOf(path string, otherwise os.FileMode) os.FileMode {
	if info, err := os.Stat(path); err == nil {
		return info.Mode().Perm()
	}
	return otherwise
}

// writeNew writes a file that isn't there yet, on disk before it returns, with exactly this mode.
func writeNew(path string, data []byte, mode os.FileMode) error {
	os.Remove(path)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode&0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(path, mode)
	}
	return err
}

// renewable reports whether der is a certificate SIEMLite generated itself that has expired or is
// within 30 days of it. One that is still good is left alone, so clients that trust or pin it keep
// working until then. Certificates people brought are never touched, so it has to be just what
// selfSigned makes (or made, before name constraints): self-signed, a CA for servers, issued to
// SIEMLite and nothing more, with a P-256 key, for two years.
func renewable(der []byte, now time.Time) bool {
	c, err := x509.ParseCertificate(der)
	if err != nil || !c.IsCA || c.CheckSignatureFrom(c) != nil {
		return false
	}
	key, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return false
	}
	if c.Subject.CommonName != "SIEMLite" || len(c.Subject.Names) != 2 || len(c.Subject.Organization) != 1 || c.Subject.Organization[0] != "SIEMLite" ||
		c.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageCertSign ||
		len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(c.UnknownExtKeyUsage) != 0 {
		return false
	}
	// Two years and the hour it is backdated by; a day either way for clock changes.
	if d := c.NotAfter.Sub(c.NotBefore.AddDate(2, 0, 0)); d < -24*time.Hour || d > 25*time.Hour {
		return false
	}
	return now.After(c.NotAfter.AddDate(0, 0, -30))
}

// certHosts sorts out what a certificate can be made for: addresses, and names in the form a
// certificate takes (no dot at the end, no brackets or zone on an address). What can't be put in one
// is left out and logged, since a certificate with it might not load.
func certHosts(hosts []string) (names []string, ips []net.IP) {
	seen := map[string]bool{}
	for _, h := range hosts {
		n := strings.TrimSpace(h)
		if len(n) > 1 && n[0] == '[' && n[len(n)-1] == ']' {
			n = n[1 : len(n)-1]
		}
		if a, err := netip.ParseAddr(n); err == nil {
			if a = a.WithZone("").Unmap(); !seen[a.String()] {
				seen[a.String()] = true
				ips = append(ips, net.IP(a.AsSlice()))
			}
			continue
		}
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if n == "" {
			continue
		}
		if !dnsName(n) {
			slog.Warn("left a name out of the TLS certificate: it isn't a host name or an IP address", "name", h)
			continue
		}
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	return names, ips
}

// dnsName reports whether a certificate can be made for a name: labels of letters, digits, hyphens
// and underscores (which machine names have), with *. in front for every name under it.
func dnsName(n string) bool {
	n = strings.TrimPrefix(n, "*.")
	if len(n) > 253 {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	return true
}

// certNow is when a certificate is made (tests make old ones).
var certNow = time.Now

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
		NotBefore:             certNow().Add(-time.Hour),
		NotAfter:              certNow().AddDate(2, 0, 0),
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
	names, ips := certHosts(hosts)
	for _, ip := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, &net.IPNet{IP: ip, Mask: net.CIDRMask(len(ip)*8, len(ip)*8)})
	}
	for _, n := range names {
		tmpl.DNSNames = append(tmpl.DNSNames, n)
		tmpl.PermittedDNSDomains = append(tmpl.PermittedDNSDomains, strings.TrimPrefix(n, "*."))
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

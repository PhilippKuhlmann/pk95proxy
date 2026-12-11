package main

// Beispieldaten der Seite Zertifikate: Zertifikate der Hosts (ein kleiner TLS-Dienst im Prozess, den die
// Zertifikatsprüfung statt Caddy fragt), Let's-Encrypt-Einträge für andere Anwendungen samt Export-Ordner
// und ein hochgeladenes eigenes Zertifikat. Alles mit einer erfundenen Demo-CA, nur *.example.com.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func init() {
	demoSeeders = append(demoSeeders, seedDemoCertificates)
}

const demoIssuer = "Demo-CA"

type demoCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newDemoCA(org string, now time.Time) (*demoCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{Organization: []string{org}, CommonName: org + " Root"},
		NotBefore: now.Add(-365 * 24 * time.Hour), NotAfter: now.Add(5 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return &demoCA{cert: cert, key: key}, err
}

// issue stellt ein Zertifikat für names aus, gültig 90 Tage bis notAfter.
func (ca *demoCA) issue(names []string, notAfter time.Time) (chainPEM, keyPEM []byte, leaf *x509.Certificate, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		return nil, nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, nil, nil, err
	}
	if leaf, err = x509.ParseCertificate(der); err != nil {
		return nil, nil, nil, err
	}
	rawKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	chainPEM = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey})
	return chainPEM, keyPEM, leaf, nil
}

// demoTLSProbe beantwortet TLS-Handshakes mit dem Zertifikat zum Namen, wie Caddy es täte.
func demoTLSProbe(certs map[string]*tls.Certificate) (string, error) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return certs[hello.ServerName], nil },
	})
	if err != nil {
		return "", err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
			}(conn)
		}
	}()
	return ln.Addr().String(), nil
}

func seedDemoCertificates(s *demoSeed) error {
	ca, err := newDemoCA(demoIssuer, s.now)
	if err != nil {
		return err
	}
	day := 24 * time.Hour
	serve := map[string]*tls.Certificate{}

	// Eigenes Zertifikat: selbstsigniertes Wildcard einer internen CA, läuft in 25 Tagen ab.
	internal, err := newDemoCA("Beispiel GmbH", s.now)
	if err != nil {
		return err
	}
	chain, key, _, err := internal.issue([]string{"*.example.com", "example.com"}, s.now.Add(25*day))
	if err != nil {
		return err
	}
	if _, err := s.call("POST", "/api/certificates", map[string]any{"name": "Wildcard intern", "certificate": string(chain), "key": string(key)}); err != nil {
		return err
	}
	wildcard, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return err
	}

	// Zertifikate der Hosts: was die Prüfung per Handshake sieht. home und media liefern das eigene.
	hosts, err := s.app.db.ListHosts(s.app.db.sql)
	if err != nil {
		return err
	}
	left := []int{71, 64, 58, 52, 45, 39, 33, 77, 61, 68}
	for i, h := range hosts {
		for _, d := range h.Domains {
			if d == "home.example.com" || d == "media.example.com" {
				serve[d] = &wildcard
				continue
			}
			chain, key, _, err := ca.issue([]string{d}, s.now.Add(time.Duration(left[i%len(left)])*day+3*time.Hour))
			if err != nil {
				return err
			}
			pair, err := tls.X509KeyPair(chain, key)
			if err != nil {
				return err
			}
			serve[d] = &pair
		}
	}
	addr, err := demoTLSProbe(serve)
	if err != nil {
		return err
	}
	s.app.checks.probe = addr

	// Let's Encrypt für andere Anwendungen: drei ausgestellt (eines läuft bald ab), eines wird gerade geholt.
	acme := []struct {
		domain, note string
		days         int
		age          time.Duration
	}{
		{"mail.example.com", "Mailserver", 47, 43 * day},
		{"nas.example.com", "NAS im Keller", 9, 81 * day},
		{"vpn.example.com", "", 78, 12 * day},
		{"printer.example.com", "Drucker im Büro", 0, 2 * time.Minute},
	}
	exportDir := s.app.acmeExportDir()
	status := map[string]AcmeStatus{}
	for _, c := range acme {
		if err := s.exec(`INSERT INTO acme_certs(domain,note,created_at) VALUES(?,?,?)`, c.domain, c.note, s.ms(c.age)); err != nil {
			return err
		}
		if c.days == 0 {
			continue
		}
		chain, key, leaf, err := ca.issue([]string{c.domain}, s.now.Add(time.Duration(c.days)*day+5*time.Hour))
		if err != nil {
			return err
		}
		dir := filepath.Join(exportDir, c.domain)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, acmeKeyFile), key, 0o640); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, acmeChainFile), chain, 0o640); err != nil {
			return err
		}
		sum := sha256.Sum256(leaf.Raw)
		status[c.domain] = AcmeStatus{NotBefore: leaf.NotBefore.Unix(), NotAfter: leaf.NotAfter.Unix(), Issuer: demoIssuer,
			Fingerprint: hex.EncodeToString(sum[:]), UpdatedAt: s.ms(time.Duration(90-c.days) * day)}
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(exportDir, acmeStatusName), raw, 0o640)
}

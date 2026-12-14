package main

// Beispieldaten der Seite Zertifikate: Zertifikate der Hosts (ein kleiner TLS-Dienst im Prozess, den die
// Zertifikatsprüfung statt Caddy fragt), Let's-Encrypt-Zertifikate für die Proxmox-Knoten samt
// Export-Ordner und ein hochgeladenes Zertifikat der internen Firmen-CA. Alle Zertifikate stellen
// erfundene CAs im Prozess aus, nur für *.muster.example, wie im Demo von PK95 Core.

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

// demoIssuer: Aussteller der Zertifikate von Hosts und Proxmox-Knoten, wie die Seite ihn zeigt.
const demoIssuer = "Let's Encrypt"

type demoCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// newDemoCA: eine CA, die nur im Prozess existiert; org ist der Aussteller, den die Seite zeigt.
func newDemoCA(org, cn string, now time.Time) (*demoCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{Organization: []string{org}, CommonName: cn},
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

// issue stellt ein Zertifikat für names aus, gültig von notBefore bis notAfter.
func (ca *demoCA) issue(names []string, notBefore, notAfter time.Time) (chainPEM, keyPEM []byte, leaf *x509.Certificate, err error) {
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
		NotBefore: notBefore, NotAfter: notAfter,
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

// demoAcmeCerts: Let's-Encrypt-Zertifikate für andere Anwendungen (ids 1–2): angelegt vor age Tagen,
// noch left Tage gültig.
var demoAcmeCerts = []struct {
	domain, note string
	age, left    int
}{
	{"pve1.muster.example", "Proxmox-Knoten pve1 (Weboberfläche)", 52, 74},
	{"pve2.muster.example", "Proxmox-Knoten pve2 (Weboberfläche)", 52, 74},
}

func seedDemoCertificates(s *demoSeed) error {
	day := 24 * time.Hour
	le, err := newDemoCA(demoIssuer, "R12", s.now)
	if err != nil {
		return err
	}

	// Eigenes Zertifikat: Wildcard der internen Firmen-CA, vor 125 Tagen hochgeladen, noch 240 Tage gültig.
	internal, err := newDemoCA("Muster GmbH Root CA", "Muster GmbH Root CA", s.now.Add(-200*day))
	if err != nil {
		return err
	}
	chain, key, _, err := internal.issue([]string{"*.intern.muster.example"}, s.now.Add(-125*day), s.now.Add(240*day))
	if err != nil {
		return err
	}
	if _, err := s.call("POST", "/api/certificates", map[string]any{"name": "Firmen-CA intern", "certificate": string(chain), "key": string(key)}); err != nil {
		return err
	}
	if err := s.exec(`UPDATE custom_certs SET created_at=?`, s.ms(125*day)); err != nil {
		return err
	}

	// Zertifikate der Hosts: was die Prüfung per Handshake sieht; Ablauf je Host wie certExpiry() in PK95 Core.
	serve := map[string]*tls.Certificate{}
	for _, h := range demoHosts {
		notAfter := s.now.Add(time.Duration(h.certDays)*day + time.Duration(h.id+2)*time.Hour)
		chain, key, _, err := le.issue([]string{h.domain}, notAfter.Add(-90*day), notAfter)
		if err != nil {
			return err
		}
		pair, err := tls.X509KeyPair(chain, key)
		if err != nil {
			return err
		}
		serve[h.domain] = &pair
	}
	addr, err := demoTLSProbe(serve)
	if err != nil {
		return err
	}
	s.app.checks.probe = addr

	// Let's Encrypt für die Proxmox-Knoten, mit Dateien im Export-Ordner.
	exportDir := s.app.acmeExportDir()
	status := map[string]AcmeStatus{}
	for _, c := range demoAcmeCerts {
		if err := s.exec(`INSERT INTO acme_certs(domain,note,created_at) VALUES(?,?,?)`, c.domain, c.note, s.ms(time.Duration(c.age)*day)); err != nil {
			return err
		}
		notBefore := s.now.Add(-time.Duration(90-c.left) * day)
		chain, key, leaf, err := le.issue([]string{c.domain}, notBefore, s.now.Add(time.Duration(c.left)*day))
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
			Fingerprint: hex.EncodeToString(sum[:]), UpdatedAt: notBefore.UnixMilli()}
	}
	raw, err := json.Marshal(status)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(exportDir, acmeStatusName), raw, 0o640)
}

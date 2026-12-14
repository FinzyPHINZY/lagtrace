package testfix

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

type CertKind int

const (
	CertValid CertKind = iota
	CertExpired
	CertNotYetValid
	CertWrongHost
	CertSelfSigned
	CertUntrustedChain
)

type CA struct {
	t    *testing.T
	root *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func template(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	return &x509.Certificate{SerialNumber: serial.Add(serial, big.NewInt(1)), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
}

func sign(t *testing.T, tmpl, issuer *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func NewCA(t *testing.T) *CA {
	t.Helper()
	key := newKey(t)
	root := template(t, "lagtrace test root")
	root.IsCA, root.BasicConstraintsValid = true, true
	root.KeyUsage |= x509.KeyUsageCertSign
	return &CA{t: t, key: key, root: sign(t, root, root, key, key)}
}

func (ca *CA) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.root)
	return pool
}

func (ca *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.root.Raw})
}

func (ca *CA) ClientCert() tls.Certificate {
	return ca.issue(CertValid, x509.ExtKeyUsageClientAuth, "test client")
}

func (ca *CA) Issue(kind CertKind, hosts ...string) tls.Certificate {
	if len(hosts) == 0 {
		hosts = []string{"localhost", "127.0.0.1", "::1"}
	}
	return ca.issue(kind, x509.ExtKeyUsageServerAuth, hosts...)
}

func (ca *CA) issue(kind CertKind, usage x509.ExtKeyUsage, hosts ...string) tls.Certificate {
	t := ca.t
	t.Helper()
	key := newKey(t)
	if kind == CertWrongHost {
		hosts = []string{"other.test"}
	}
	leaf := template(t, hosts[0])
	leaf.ExtKeyUsage = []x509.ExtKeyUsage{usage}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			leaf.IPAddresses = append(leaf.IPAddresses, ip)
		} else {
			leaf.DNSNames = append(leaf.DNSNames, host)
		}
	}
	issuer, signer := ca.root, ca.key
	switch kind {
	case CertValid, CertWrongHost:
	case CertExpired:
		leaf.NotBefore = time.Now().Add(-48 * time.Hour)
		leaf.NotAfter = time.Now().Add(-24 * time.Hour)
	case CertNotYetValid:
		leaf.NotBefore = time.Now().Add(24 * time.Hour)
	case CertSelfSigned:
		issuer, signer = leaf, key
	case CertUntrustedChain:
		other := NewCA(t)
		issuer, signer = other.root, other.key
	default:
		t.Fatalf("unknown certificate kind %d", kind)
	}
	leaf = sign(t, leaf, issuer, key, signer)
	cert := tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	if kind == CertUntrustedChain {
		cert.Certificate = append(cert.Certificate, issuer.Raw)
	}
	return cert
}

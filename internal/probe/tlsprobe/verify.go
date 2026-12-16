package tlsprobe

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func summarizeTLS(state tls.ConnectionState, serverName string, insecure bool, now time.Time) *observe.TLSInfo {
	info := &observe.TLSInfo{
		Version: tlsVersion(state.Version), Cipher: tls.CipherSuiteName(state.CipherSuite), ALPN: state.NegotiatedProtocol,
		ServerName: serverName, Resumed: state.DidResume, Insecure: insecure, Verified: false, Revocation: "unknown",
		Chain: []observe.CertSummary{},
	}
	for _, cert := range state.PeerCertificates {
		info.Chain = append(info.Chain, summarizeCert(cert))
	}
	if len(state.PeerCertificates) > 0 {
		days := int(state.PeerCertificates[0].NotAfter.Sub(now) / (24 * time.Hour))
		info.DaysRemaining = &days
	}
	return info
}

func summarizeCert(cert *x509.Certificate) observe.CertSummary {
	sans := make([]string, 0, len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.EmailAddresses)+len(cert.URIs))
	sans = append(sans, cert.DNSNames...)
	for _, ip := range cert.IPAddresses {
		sans = append(sans, ip.String())
	}
	sans = append(sans, cert.EmailAddresses...)
	for _, uri := range cert.URIs {
		if uri != nil {
			sans = append(sans, uri.String())
		}
	}
	hash := sha256.Sum256(cert.Raw)
	return observe.CertSummary{Subject: cert.Subject.String(), Issuer: cert.Issuer.String(), SANs: sans, NotBefore: cert.NotBefore, NotAfter: cert.NotAfter, SHA256: hex.EncodeToString(hash[:])}
}

func summarizeVerifyError(err error, now time.Time) *observe.VerifyError {
	category := "other"
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var authority x509.UnknownAuthorityError
	switch {
	case errors.As(err, &invalid):
		if invalid.Cert != nil && invalid.Cert.NotBefore.After(now) {
			category = "not_yet_valid"
		} else if invalid.Reason == x509.Expired {
			category = "expired"
		}
	case errors.As(err, &hostname):
		category = "hostname_mismatch"
	case errors.As(err, &authority):
		category = "unknown_authority"
	}
	return &observe.VerifyError{Category: category, Detail: err.Error()}
}

func tlsVersion(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	default:
		return "unknown"
	}
}

// Package tlsprobe performs a TLS handshake and captures peer certificates
// even when normal certificate verification rejects them.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

type Options struct {
	ServerName string
	ALPN       []string
	RootCAs    *x509.CertPool
	ClientCert *tls.Certificate
	Insecure   bool
	Timeout    time.Duration
	Now        func() time.Time

	OnClientCertRequest func()
}

func Handshake(ctx context.Context, clk *observe.Clock, conn net.Conn, opts Options) (*tls.Conn, *observe.TLSInfo, int64, int64, *observe.ErrorInfo) {
	if ctx == nil {
		ctx = context.Background()
	}
	if clk == nil {
		clk = observe.NewClock()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if conn == nil {
		start := clk.Now()
		end := clk.Now()
		return nil, nil, start, end, &observe.ErrorInfo{Category: observe.ErrorTLSHandshake, Phase: observe.PhaseTLS, Message: "TLS connection is nil"}
	}
	serverName := opts.ServerName
	if serverName == "" {
		serverName = remoteHost(conn.RemoteAddr())
	}
	if serverName == "" {
		start := clk.Now()
		end := clk.Now()
		_ = conn.Close()
		return nil, nil, start, end, &observe.ErrorInfo{Category: observe.ErrorTLSHandshake, Phase: observe.PhaseTLS, Message: "server name is unavailable for certificate verification"}
	}
	alpn := opts.ALPN
	if alpn == nil {
		alpn = []string{"h2", "http/1.1"}
	}
	verifyNow := opts.Now
	var info *observe.TLSInfo
	var verifyErr error
	config := &tls.Config{
		ServerName:         serverName,
		NextProtos:         append([]string(nil), alpn...),
		RootCAs:            opts.RootCAs,
		InsecureSkipVerify: true, // Verification is performed below so failures can be reported with the peer chain.
		VerifyConnection: func(state tls.ConnectionState) error {
			now := verifyNow()
			info = summarizeTLS(state, serverName, opts.Insecure, now)
			verifyErr = verifyPeer(state, opts.RootCAs, serverName, now)
			if verifyErr != nil {
				info.Verified = false
				info.VerifyError = summarizeVerifyError(verifyErr, now)
				if !opts.Insecure {
					return verifyErr
				}
				return nil
			}
			info.Verified = true
			return nil
		},
	}
	if opts.ClientCert != nil {
		config.Certificates = []tls.Certificate{*opts.ClientCert}
	}
	if opts.OnClientCertRequest != nil {
		config.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			opts.OnClientCertRequest()
			if opts.ClientCert != nil && request.SupportsCertificate(opts.ClientCert) == nil {
				return opts.ClientCert, nil
			}
			return new(tls.Certificate), nil
		}
	}
	tlsConn := tls.Client(conn, config)
	start := clk.Now()
	handshakeCtx := ctx
	var cancel context.CancelFunc
	if opts.Timeout > 0 {
		handshakeCtx, cancel = context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
	}
	err := tlsConn.HandshakeContext(handshakeCtx)
	end := clk.Now()
	if err == nil {
		return tlsConn, info, start, end, nil
	}
	if info == nil {
		state := tlsConn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			now := opts.Now()
			info = summarizeTLS(state, serverName, opts.Insecure, now)
			verifyErr = verifyPeer(state, opts.RootCAs, serverName, now)
			if verifyErr == nil {
				info.Verified = true
			} else {
				info.VerifyError = summarizeVerifyError(verifyErr, now)
			}
		}
	}
	_ = tlsConn.Close()
	category := observe.ErrorTLSHandshake
	if verifyErr != nil && !opts.Insecure {
		category = observe.ErrorTLSVerify
	} else if errors.Is(err, context.DeadlineExceeded) || (handshakeCtx.Err() == context.DeadlineExceeded) || isTimeout(err) {
		category = observe.ErrorTLSTimeout
	} else if ctx.Err() != nil {
		category = observe.ErrorCancelled
	}
	return nil, info, start, end, &observe.ErrorInfo{Category: category, Phase: observe.PhaseTLS, Message: err.Error()}
}

func LoadClientCert(certFile, keyFile string) (*tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

var systemRoots sync.Once

func PreloadSystemRoots() {
	systemRoots.Do(func() { _, _ = x509.SystemCertPool() })
}

func LoadCAPool(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s contains no valid CA certificates", file)
	}
	return pool, nil
}

func verifyPeer(state tls.ConnectionState, roots *x509.CertPool, serverName string, now time.Time) error {
	if len(state.PeerCertificates) == 0 {
		return errors.New("peer sent no certificates")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	_, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, DNSName: serverName, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

func remoteHost(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	if ip, err := netip.ParseAddr(addr.String()); err == nil {
		return ip.String()
	}
	return ""
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

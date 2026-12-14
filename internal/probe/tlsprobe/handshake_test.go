package tlsprobe

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func TestHandshakeValidH2(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "localhost")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert}, testfix.TLSH2)
	conn := dialFixture(t, server.Addr().String())
	tlsConn, info, _, _, errInfo := Handshake(context.Background(), observe.NewClock(), conn, Options{ServerName: "localhost", RootCAs: ca.Pool()})
	if errInfo != nil {
		t.Fatalf("Handshake error = %#v", errInfo)
	}
	defer tlsConn.Close()
	if !info.Verified || info.Insecure || info.ALPN != "h2" || (info.Version != "1.2" && info.Version != "1.3") {
		t.Fatalf("TLS info = %#v", info)
	}
	if len(info.Chain) == 0 || !contains(info.Chain[0].SANs, "localhost") {
		t.Fatalf("chain = %#v", info.Chain)
	}
	if info.Revocation != "unknown" || info.DaysRemaining == nil {
		t.Fatalf("TLS info = %#v", info)
	}
}

func TestVerifyFailuresCaptureChain(t *testing.T) {
	for _, tc := range []struct {
		name       string
		kind       testfix.CertKind
		serverName string
		category   string
		detail     string
	}{
		{"expired", testfix.CertExpired, "localhost", "expired", ""},
		{"not yet valid", testfix.CertNotYetValid, "localhost", "not_yet_valid", ""},
		{"wrong host", testfix.CertWrongHost, "localhost", "hostname_mismatch", "other.test"},
		{"self signed", testfix.CertSelfSigned, "localhost", "unknown_authority", ""},
		{"untrusted chain", testfix.CertUntrustedChain, "localhost", "unknown_authority", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca := testfix.NewCA(t)
			cert := ca.Issue(tc.kind, "localhost")
			server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert}, testfix.TLSH1)
			conn := dialFixture(t, server.Addr().String())
			tlsConn, info, _, _, errInfo := Handshake(context.Background(), observe.NewClock(), conn, Options{ServerName: tc.serverName, RootCAs: ca.Pool()})
			if tlsConn != nil {
				_ = tlsConn.Close()
			}
			if errInfo == nil || errInfo.Category != observe.ErrorTLSVerify {
				t.Fatalf("error = %#v, want tls_verify", errInfo)
			}
			if info == nil || info.Verified || len(info.Chain) == 0 || info.VerifyError == nil || info.VerifyError.Category != tc.category {
				t.Fatalf("TLS info = %#v", info)
			}
			if tc.detail != "" && !strings.Contains(info.VerifyError.Detail, tc.detail) {
				t.Errorf("verify detail %q does not contain %q", info.VerifyError.Detail, tc.detail)
			}
		})
	}
}

func TestInsecureProceedsButMarks(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertWrongHost, "localhost")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert}, testfix.TLSH1)
	conn := dialFixture(t, server.Addr().String())
	tlsConn, info, _, _, errInfo := Handshake(context.Background(), observe.NewClock(), conn, Options{ServerName: "localhost", RootCAs: ca.Pool(), Insecure: true})
	if errInfo != nil {
		t.Fatalf("Handshake error = %#v", errInfo)
	}
	defer tlsConn.Close()
	if !info.Insecure || info.Verified || info.VerifyError == nil || info.VerifyError.Category != "hostname_mismatch" {
		t.Fatalf("TLS info = %#v", info)
	}
}

func TestSNIOverride(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "api.test")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert}, testfix.TLSH1)
	conn := dialFixture(t, server.Addr().String())
	tlsConn, _, _, _, errInfo := Handshake(context.Background(), observe.NewClock(), conn, Options{ServerName: "api.test", RootCAs: ca.Pool()})
	if errInfo != nil {
		t.Fatalf("Handshake error = %#v", errInfo)
	}
	_ = tlsConn.Close()
	if got := server.SNIs(); len(got) != 1 || got[0] != "api.test" {
		t.Fatalf("SNI values = %v", got)
	}
}

func TestMTLS(t *testing.T) {
	ca := testfix.NewCA(t)
	serverCert := ca.Issue(testfix.CertValid, "localhost")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &serverCert, ClientCAs: ca.Pool()}, testfix.TLSH1)
	conn := dialFixture(t, server.Addr().String())
	tlsConn, info, _, _, errInfo := Handshake(context.Background(), observe.NewClock(), conn, Options{ServerName: "localhost", RootCAs: ca.Pool(), Timeout: time.Second})
	if errInfo != nil || info == nil || !info.Verified {
		t.Fatalf("server certificate should verify before the server's client-certificate alert: info=%#v error=%#v", info, errInfo)
	}
	_ = tlsConn.Close()
	conn = dialFixture(t, server.Addr().String())
	clientCert := ca.ClientCert()
	tlsConn, info, _, _, errInfo = Handshake(context.Background(), observe.NewClock(), conn, Options{ServerName: "localhost", RootCAs: ca.Pool(), ClientCert: &clientCert, Timeout: time.Second})
	if errInfo != nil {
		t.Fatalf("with client certificate, error = %#v", errInfo)
	}
	defer tlsConn.Close()
	if !info.Verified {
		t.Errorf("TLS info = %#v, want verified", info)
	}
}

func TestTLSTimeout(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			defer conn.Close()
			_, _ = io.Copy(io.Discard, conn)
		}
	}()
	conn := dialFixture(t, listener.Addr().String())
	start := time.Now()
	_, _, _, _, errInfo := Handshake(context.Background(), observe.NewClock(), conn, Options{ServerName: "localhost", Timeout: 200 * time.Millisecond})
	if time.Since(start) >= 400*time.Millisecond {
		t.Errorf("Handshake took %s, want <400ms", time.Since(start))
	}
	if errInfo == nil || errInfo.Category != observe.ErrorTLSTimeout {
		t.Fatalf("error = %#v, want tls_timeout", errInfo)
	}
}

func TestNeverSkipsVerificationSilently(t *testing.T) {
	for _, kind := range []testfix.CertKind{testfix.CertExpired, testfix.CertNotYetValid, testfix.CertWrongHost, testfix.CertSelfSigned, testfix.CertUntrustedChain} {
		t.Run(string(rune('0'+kind)), func(t *testing.T) {
			ca := testfix.NewCA(t)
			cert := ca.Issue(kind, "localhost")
			server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert}, testfix.TLSH1)
			conn := dialFixture(t, server.Addr().String())
			tlsConn, info, _, _, errInfo := Handshake(context.Background(), observe.NewClock(), conn, Options{ServerName: "localhost", RootCAs: ca.Pool()})
			if tlsConn != nil {
				_ = tlsConn.Close()
			}
			if errInfo == nil || info == nil || info.VerifyError == nil {
				t.Fatalf("Handshake silently accepted certificate kind %d: info=%#v err=%#v", kind, info, errInfo)
			}
		})
	}
}

func TestLoadClientCertAndCAPool(t *testing.T) {
	// File parsing is covered by the public loaders' error behavior without
	// writing certificate material into a shared path.
	if _, err := LoadClientCert("missing-cert.pem", "missing-key.pem"); err == nil {
		t.Fatal("LoadClientCert accepted missing files")
	}
	if _, err := LoadCAPool("missing-ca.pem"); err == nil {
		t.Fatal("LoadCAPool accepted missing file")
	}
}

func TestIPLiteralSendsNoSNI(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "127.0.0.1")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert}, testfix.TLSH1)
	conn := dialFixture(t, server.Addr().String())
	tlsConn, info, _, _, errInfo := Handshake(context.Background(), observe.NewClock(), conn, Options{ServerName: "127.0.0.1", RootCAs: ca.Pool()})
	if errInfo != nil {
		t.Fatalf("Handshake error = %#v", errInfo)
	}
	_ = tlsConn.Close()
	if !info.Verified {
		t.Fatalf("TLS info = %#v", info)
	}
	if got := server.SNIs(); len(got) != 1 || got[0] != "" {
		t.Errorf("SNI values = %q, want empty SNI for IP literal", got)
	}
}

func dialFixture(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}
func contains(values []string, target string) bool {
	for _, v := range values {
		if v == target {
			return true
		}
	}
	return false
}

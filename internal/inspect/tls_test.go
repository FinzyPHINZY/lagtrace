package inspect

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func fixtureSpec(t *testing.T, kind testfix.CertKind, opts testfix.HTTPOptions) (TLSSpec, *testfix.CA, *testfix.HTTPServer) {
	t.Helper()
	ca := testfix.NewCA(t)
	cert := ca.Issue(kind, "localhost")
	opts.Cert = &cert
	server := testfix.NewHTTPServer(t, opts, testfix.TLSH2)
	return TLSSpec{Host: "localhost", Port: server.Addr().Port(), ConnectTo: server.Addr().String(), RootCAs: ca.Pool(), Timeout: 5 * time.Second}, ca, server
}

func TestTLSTrusted(t *testing.T) {
	spec, _, server := fixtureSpec(t, testfix.CertValid, testfix.HTTPOptions{})
	report := TLS(context.Background(), spec)
	if report.Status != "ok" || report.Error != nil || report.TLS == nil || !report.TLS.Verified || report.TLS.ALPN != "h2" {
		t.Fatalf("report = %#v tls = %#v error = %#v", report, report.TLS, report.Error)
	}
	if report.SchemaVersion != "1" || report.Kind != "tls" || report.Target != "localhost:"+strings.Split(server.Addr().String(), ":")[1] {
		t.Fatalf("schema %q kind %q target %q", report.SchemaVersion, report.Kind, report.Target)
	}
	if report.ClientCertificate.Outcome != "not_requested" {
		t.Fatalf("client certificate = %#v", report.ClientCertificate)
	}
	if got := report.Phases[observe.PhaseDNS]; got == nil || got.UnavailableReason != "skipped_connect_to" {
		t.Fatalf("dns phase = %#v", got)
	}
	for _, p := range []observe.Phase{observe.PhaseTCPConnect, observe.PhaseTLS, observe.PhaseTotal} {
		if got := report.Phases[p]; got == nil || got.DurationNS == nil {
			t.Fatalf("%s phase = %#v", p, got)
		}
	}
	if len(server.Requests()) != 0 {
		t.Fatal("an HTTP request was sent")
	}
}

func TestTLSCertificateProblems(t *testing.T) {
	for _, tc := range []struct {
		kind testfix.CertKind
		want string
	}{
		{testfix.CertExpired, "expired"},
		{testfix.CertNotYetValid, "not_yet_valid"},
		{testfix.CertWrongHost, "hostname_mismatch"},
		{testfix.CertSelfSigned, "unknown_authority"},
		{testfix.CertUntrustedChain, "unknown_authority"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			spec, _, _ := fixtureSpec(t, tc.kind, testfix.HTTPOptions{})
			strict := TLS(context.Background(), spec)
			if strict.Status != "failed" || strict.Error == nil || strict.Error.Category != observe.ErrorTLSVerify || strict.TLS == nil || len(strict.TLS.Chain) == 0 || strict.TLS.VerifyError == nil || strict.TLS.VerifyError.Category != tc.want {
				t.Fatalf("strict: status %s error %#v tls %#v", strict.Status, strict.Error, strict.TLS)
			}
			if strict.ClientCertificate.Outcome != "unknown" {
				t.Fatalf("client certificate = %#v", strict.ClientCertificate)
			}
			spec.Insecure = true
			loose := TLS(context.Background(), spec)
			if loose.Status != "ok" || loose.Error != nil || loose.TLS.Verified || loose.TLS.VerifyError == nil || loose.TLS.VerifyError.Category != tc.want {
				t.Fatalf("insecure: status %s error %#v tls %#v", loose.Status, loose.Error, loose.TLS)
			}
		})
	}
}

func TestTLSSNIOverride(t *testing.T) {
	spec, _, server := fixtureSpec(t, testfix.CertValid, testfix.HTTPOptions{})
	spec.Host, spec.SNI = "other.test", "localhost"
	if report := TLS(context.Background(), spec); report.Status != "ok" || report.TLS.ServerName != "localhost" {
		t.Fatalf("status %s tls %#v", report.Status, report.TLS)
	}
	if got := server.SNIs(); len(got) != 1 || got[0] != "localhost" {
		t.Fatalf("SNIs = %v", got)
	}
}

func TestTLSClientCertificate(t *testing.T) {
	for attempt := 0; ; attempt++ {
		spec, ca, _ := mTLSSpec(t)
		report := TLS(context.Background(), spec)
		got := report.ClientCertificate
		if !got.Requested || got.Provided || report.Status != "failed" || report.TLS == nil || !report.TLS.Verified || report.Error == nil || report.Error.Phase != observe.PhaseTLS {
			t.Fatalf("missing certificate: status %s client %#v error %#v", report.Status, got, report.Error)
		}
		if got.Outcome == "connection_closed" && attempt < 10 {
			continue
		}
		if got.Outcome != "rejected" {
			t.Fatalf("outcome = %q", got.Outcome)
		}
		cert := ca.ClientCert()
		spec.ClientCert = &cert
		report = TLS(context.Background(), spec)
		if got := report.ClientCertificate; report.Status != "ok" || !got.Requested || !got.Provided || got.Outcome != "no_rejection_seen" {
			t.Fatalf("with certificate: status %s client %#v error %#v", report.Status, got, report.Error)
		}
		return
	}
}

func mTLSSpec(t *testing.T) (TLSSpec, *testfix.CA, *testfix.HTTPServer) {
	t.Helper()
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "localhost")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert, ClientCAs: ca.Pool()}, testfix.TLSH2)
	return TLSSpec{Host: "localhost", Port: server.Addr().Port(), ConnectTo: server.Addr().String(), RootCAs: ca.Pool(), Timeout: 5 * time.Second}, ca, server
}

func rawTLSServer(t *testing.T, config *tls.Config, after func(*tls.Conn)) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		conn := tls.Server(raw, config)
		if conn.Handshake() == nil {
			after(conn)
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); <-done })
	return listener.Addr().(*net.TCPAddr).AddrPort()
}

func TestTLSClientCertificateOptionalAndClosed(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "localhost")
	config := &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequestClientCert}
	for _, tc := range []struct {
		want, status string
		after        func(*tls.Conn)
	}{
		{"no_rejection_seen", "ok", func(c *tls.Conn) { _, _ = io.Copy(io.Discard, c) }},
		{"connection_closed", "failed", func(*tls.Conn) {}},
	} {
		t.Run(tc.want, func(t *testing.T) {
			addr := rawTLSServer(t, config, tc.after)
			report := TLS(context.Background(), TLSSpec{Host: "localhost", Port: addr.Port(), ConnectTo: addr.String(), RootCAs: ca.Pool(), Timeout: 5 * time.Second})
			if report.Status != tc.status || !report.ClientCertificate.Requested || report.ClientCertificate.Outcome != tc.want {
				t.Fatalf("status %s client %#v error %#v", report.Status, report.ClientCertificate, report.Error)
			}
		})
	}
}

func TestTLSClientCertificateRejectedInTLS12(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "localhost")
	addr := rawTLSServer(t, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, MaxVersion: tls.VersionTLS12}, func(*tls.Conn) {})
	report := TLS(context.Background(), TLSSpec{Host: "localhost", Port: addr.Port(), ConnectTo: addr.String(), RootCAs: ca.Pool(), Timeout: 5 * time.Second})
	got := report.ClientCertificate
	if report.Status != "failed" || !got.Requested || (got.Outcome != "rejected" && got.Outcome != "connection_closed") {
		t.Fatalf("status %s client %#v error %#v", report.Status, got, report.Error)
	}
}

func TestTLSConnectionFailures(t *testing.T) {
	refused, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refusedAddr := refused.Addr().String()
	_ = refused.Close()
	silent, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	dns := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"missing.test": {Rcode: 3}, "slow.test": {Delay: 5 * time.Second}})
	for _, tc := range []struct {
		name  string
		spec  TLSSpec
		want  observe.ErrorCategory
		phase observe.Phase
	}{
		{"refused", TLSSpec{Host: "localhost", Port: 443, ConnectTo: refusedAddr, Timeout: 5 * time.Second}, observe.ErrorConnectRefused, observe.PhaseTCPConnect},
		{"nxdomain", TLSSpec{Host: "missing.test", Port: 443, Resolver: dns.Addr(), Timeout: 5 * time.Second}, observe.ErrorDNSNXDomain, observe.PhaseDNS},
		{"dns timeout", TLSSpec{Host: "slow.test", Port: 443, Resolver: dns.Addr(), Timeout: 200 * time.Millisecond}, observe.ErrorDNSTimeout, observe.PhaseDNS},
		{"tls timeout", TLSSpec{Host: "localhost", Port: 443, ConnectTo: silent.Addr().String(), Timeout: 200 * time.Millisecond}, observe.ErrorTLSTimeout, observe.PhaseTLS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := TLS(context.Background(), tc.spec)
			if report.Status != "failed" || report.Error == nil || report.Error.Category != tc.want || report.Error.Phase != tc.phase {
				t.Fatalf("status %s error %#v", report.Status, report.Error)
			}
			if got := report.Phases[observe.PhaseTLS]; tc.phase != observe.PhaseTLS && (got == nil || got.UnavailableReason != "not_reached") {
				t.Fatalf("tls phase = %#v", got)
			}
		})
	}
}

func TestTLSConnectTimeout(t *testing.T) {
	addr := testfix.BlackholeAddr(t)
	report := TLS(context.Background(), TLSSpec{Host: "localhost", Port: 443, ConnectTo: addr.String(), Timeout: 300 * time.Millisecond})
	if report.Status != "failed" || report.Error == nil || report.Error.Category != observe.ErrorConnectTimeout {
		t.Fatalf("status %s error %#v attempts %+v total %v", report.Status, report.Error, report.ConnectAttempts, report.Phases[observe.PhaseTotal].DurationNS)
	}
}

func TestTLSInterrupted(t *testing.T) {
	spec, _, _ := fixtureSpec(t, testfix.CertValid, testfix.HTTPOptions{TLSHandshakeDelay: 5 * time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	report := TLS(ctx, spec)
	if report.Status != "interrupted" || report.Error == nil || report.Error.Category != observe.ErrorCancelled || report.Phases[observe.PhaseTCPConnect].DurationNS == nil {
		t.Fatalf("status %s error %#v", report.Status, report.Error)
	}
}

func TestTLSProxyNote(t *testing.T) {
	for _, tc := range []struct {
		proxy, noProxy string
		want           bool
	}{{"http://user:pw-canary@proxy.test:3128", "", true}, {"http://proxy.test:3128", "example.test", false}, {"", "", false}} {
		env := map[string]string{"HTTPS_PROXY": tc.proxy, "NO_PROXY": tc.noProxy}
		spec, _, _ := fixtureSpec(t, testfix.CertValid, testfix.HTTPOptions{})
		spec.Host, spec.SNI, spec.Env = "example.test", "localhost", func(name string) string { return env[name] }
		report := TLS(context.Background(), spec)
		noted := slices.ContainsFunc(report.Notes, func(n string) bool { return strings.Contains(n, "proxy") })
		if noted != tc.want || strings.Contains(strings.Join(report.Notes, ""), "pw-canary") {
			t.Errorf("proxy %q no_proxy %q: notes %q", tc.proxy, tc.noProxy, report.Notes)
		}
	}
}

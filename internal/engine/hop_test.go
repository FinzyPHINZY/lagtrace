package engine

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/proxyprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func TestHopPlainHTTP(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Timeout: time.Second, ConnectTimeout: time.Second, DNSTimeout: time.Second, MaxBody: 1024})
	if run.Status != "ok" || len(run.Samples) != 1 || len(run.Samples[0].Hops) != 1 {
		t.Fatalf("run = %#v error=%#v", run, run.Samples[0].Hops[0].Error)
	}
	hop := run.Samples[0].Hops[0]
	if len(hop.Phases) != len(observe.PhaseOrder)+1 {
		t.Fatalf("phase keys = %v", hop.Phases)
	}
	var previousEnd, sum int64
	for _, phase := range observe.PhaseOrder {
		observation := hop.Phases[phase]
		if observation.StartNS == nil || observation.DurationNS == nil {
			continue
		}
		if *observation.StartNS < previousEnd {
			t.Errorf("phase %s overlaps its predecessor", phase)
		}
		previousEnd = *observation.StartNS + *observation.DurationNS
		sum += *observation.DurationNS
	}
	if hop.Phases[observe.PhaseTotal].DurationNS == nil || *hop.Phases[observe.PhaseTotal].DurationNS < sum {
		t.Errorf("total phase is shorter than measured phases: total=%v sum=%d", hop.Phases[observe.PhaseTotal], sum)
	}
	if hop.HTTP == nil || hop.HTTP.Status != http.StatusOK {
		t.Fatalf("hop = %#v", hop)
	}
	if got := hop.Phases[observe.PhaseTLS]; got == nil || got.UnavailableReason != "plain_http" {
		t.Fatalf("TLS phase = %#v", got)
	}
}

func TestHopIPLiteral(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Timeout: time.Second, ConnectTimeout: time.Second, DNSTimeout: time.Second, MaxBody: 1024})
	if got := run.Samples[0].Hops[0].Phases[observe.PhaseDNS]; got == nil || got.UnavailableReason != "ip_literal" {
		t.Fatalf("DNS phase = %#v", got)
	}
}

func TestHopHTTPSFullPipeline(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "localhost")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert, BodyBytes: 1}, testfix.TLSH2)
	u, _ := url.Parse("https://localhost/")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, ConnectTo: server.Addr().String(), RootCAs: ca.Pool(), Timeout: time.Second, ConnectTimeout: time.Second, TLSTimeout: time.Second, DNSTimeout: time.Second, MaxBody: 1024})
	if run.Status != "ok" {
		t.Fatalf("run status=%s sample=%#v", run.Status, run.Samples)
	}
	hop := run.Samples[0].Hops[0]
	for _, phase := range append(append([]observe.Phase{}, observe.PhaseOrder...), observe.PhaseTotal) {
		if hop.Phases[phase] == nil {
			t.Errorf("missing phase %s", phase)
		}
	}
	if got := hop.Phases[observe.PhaseDNS]; got.UnavailableReason != "skipped_connect_to" {
		t.Errorf("DNS = %#v", got)
	}
	if got := hop.Phases[observe.PhaseProxyConnect]; got.UnavailableReason != "no_proxy" {
		t.Errorf("proxy = %#v", got)
	}
	if hop.TLS == nil || hop.HTTP == nil || hop.HTTP.Protocol != "HTTP/2.0" {
		t.Fatalf("TLS/HTTP = %#v %#v", hop.TLS, hop.HTTP)
	}
	if hop.Phases[observe.PhaseTotal].StartNS == nil || *hop.Phases[observe.PhaseTotal].StartNS != 0 {
		t.Fatalf("total = %#v", hop.Phases[observe.PhaseTotal])
	}
}

func TestHopUsesResolver(t *testing.T) {
	dns := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"svc.test": {A: []string{"127.0.0.1"}}})
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	// The explicit local resolver supplies the target address; the fixture port remains in the URL.
	_, port, _ := net.SplitHostPort(server.Addr().String())
	u, _ := url.Parse("http://svc.test:" + port + "/")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Resolver: dns.Addr(), Timeout: 2 * time.Second, ConnectTimeout: time.Second, DNSTimeout: time.Second, MaxBody: 1024})
	if run.Status != "ok" {
		t.Fatalf("run=%#v", run)
	}
	hop := run.Samples[0].Hops[0]
	if hop.DNS == nil || hop.DNS.Path != "explicit" || hop.Phases[observe.PhaseDNS].DurationNS == nil {
		t.Fatalf("DNS=%#v phases=%#v", hop.DNS, hop.Phases)
	}
	if got := server.Requests()[0].Header.Get("Host"); got != "svc.test:"+port {
		t.Fatalf("Host=%q", got)
	}
}

func TestConnectToKeepsHostAndSNI(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "api.test")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert, BodyBytes: 1}, testfix.TLSH1)
	u, _ := url.Parse("https://api.test/")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, ConnectTo: server.Addr().String(), RootCAs: ca.Pool(), Timeout: time.Second, ConnectTimeout: time.Second, TLSTimeout: time.Second, MaxBody: 1024})
	if run.Status != "ok" {
		t.Fatalf("run=%#v", run)
	}
	if got := server.Requests()[0].Header.Get("Host"); got != "api.test" {
		t.Errorf("Host=%q", got)
	}
	if got := server.SNIs(); len(got) != 1 || got[0] != "api.test" {
		t.Errorf("SNI=%v", got)
	}
}

func TestPhaseTimeoutNamesPhase(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: testServerCert(t), TLSHandshakeDelay: time.Second}, testfix.TLSH1)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Timeout: 2 * time.Second, ConnectTimeout: time.Second, TLSTimeout: 200 * time.Millisecond, MaxBody: 1024})
	hop := run.Samples[0].Hops[0]
	if hop.Error == nil || hop.Error.Category != observe.ErrorTLSTimeout || hop.Error.Phase != observe.PhaseTLS || run.Status != "failed" {
		t.Fatalf("run=%#v", run)
	}
	if got := hop.Phases[observe.PhaseRequestWrite]; got == nil || got.UnavailableReason != "not_reached" {
		t.Fatalf("request phase=%#v", got)
	}
}

func TestOverallTimeout(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{InfiniteBody: true, BodyDripInterval: 10 * time.Millisecond}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	start := time.Now()
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Timeout: 500 * time.Millisecond, ConnectTimeout: time.Second, MaxBody: 1 << 40})
	if elapsed := time.Since(start); elapsed >= 800*time.Millisecond {
		t.Fatalf("Run took %s", elapsed)
	}
	hop := run.Samples[0].Hops[0]
	if hop.Error == nil || hop.Error.Category != observe.ErrorTimeoutTotal || hop.Error.Phase != observe.PhaseBodyDownload || hop.HTTP == nil || hop.HTTP.ResponseBytes == 0 {
		t.Fatalf("run=%#v", run)
	}
}

func TestCancellationPartialReport(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: time.Second}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	defer cancel()
	run := runLocal(ctx, RunSpec{Target: u, Method: http.MethodGet, Timeout: 3 * time.Second, ConnectTimeout: time.Second, MaxBody: 1024})
	if run.Status != "interrupted" || len(run.Samples) != 1 || len(run.Samples[0].Hops) != 1 {
		t.Fatalf("run=%#v", run)
	}
	hop := run.Samples[0].Hops[0]
	if hop.Error == nil || hop.Error.Category != observe.ErrorCancelled {
		t.Fatalf("error=%#v", hop.Error)
	}
	for _, p := range []observe.Phase{observe.PhaseDNS, observe.PhaseTCPConnect, observe.PhaseTLS} {
		if hop.Phases[p] == nil {
			t.Errorf("missing %s", p)
		}
	}
}

func TestUnsafeMethodRequiresAllow(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodPost, Timeout: time.Second})
	if run.Status != "failed" || len(server.Requests()) != 0 || run.Samples[0].Hops[0].Error == nil || run.Samples[0].Hops[0].Error.Category != observe.ErrorInternal || run.Samples[0].Hops[0].Error.Message != "unsafe method without AllowUnsafe" {
		t.Fatalf("run=%#v requests=%v", run, server.Requests())
	}
}

func TestRunRedactsTargetAndHopURL(t *testing.T) {
	u, _ := url.Parse("http://user:password@127.0.0.1:1/path?token=secret&x=1")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodPost, Timeout: time.Second})
	for _, value := range []string{run.Target, run.Samples[0].Hops[0].URL} {
		if strings.Contains(value, "password") || strings.Contains(value, "secret") {
			t.Errorf("unredacted target %q", value)
		}
	}
}

func TestProxyConnectPhase(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "localhost")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert, BodyBytes: 1}, testfix.TLSH1)
	proxy := testfix.NewConnectProxy(t, "")
	u, _ := url.Parse("https://localhost:" + portOf(t, server.Addr().String()) + "/")
	proxyURL, _ := url.Parse(proxy.URL())
	proxyURL.User = url.UserPassword("user", "pw")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Proxy: proxyprobe.Config{Proxy: proxyURL.String()}, RootCAs: ca.Pool(), Timeout: 2 * time.Second, ConnectTimeout: time.Second, TLSTimeout: time.Second, MaxBody: 1024})
	if run.Status != "ok" {
		t.Fatalf("run=%#v", run)
	}
	hop := run.Samples[0].Hops[0]
	if hop.Phases[observe.PhaseProxyConnect].DurationNS == nil || hop.Proxy == nil || hop.Proxy.ConnectStatus == nil || *hop.Proxy.ConnectStatus != 200 || strings.Contains(hop.Proxy.URL, "pw") {
		t.Fatalf("proxy=%#v phases=%#v", hop.Proxy, hop.Phases)
	}
	if got := server.SNIs(); len(got) != 1 || got[0] != "localhost" {
		t.Fatalf("SNI=%v", got)
	}
}

func TestTCPConnectIncludesFailedAttempts(t *testing.T) {
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Addr().(*net.TCPAddr).AddrPort()
	_ = closed.Close()
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	port := server.Addr().Port()
	u, _ := url.Parse("http://race.test:" + strconv.Itoa(int(port)) + "/")
	spec := RunSpec{Target: u, Method: http.MethodGet, Timeout: time.Second, ConnectTimeout: time.Second, MaxBody: 1024}
	spec.resolveDNS = func(context.Context, *observe.Clock, *observe.IDGen, string, dnsprobe.Options) (*observe.DNSResult, *observe.ErrorInfo) {
		return &observe.DNSResult{Path: "system", Addrs: []netip.Addr{netip.MustParseAddr("::1"), server.Addr().Addr()}}, nil
	}
	run := Run(context.Background(), spec)
	if run.Status != "ok" {
		t.Fatalf("run=%#v", run)
	}
	hop := run.Samples[0].Hops[0]
	if len(hop.ConnectAttempts) < 2 {
		t.Fatalf("attempts=%#v", hop.ConnectAttempts)
	}
	phase := hop.Phases[observe.PhaseTCPConnect]
	if phase.StartNS == nil || *phase.StartNS != hop.ConnectAttempts[0].StartNS || phase.DurationNS == nil || *phase.DurationNS < hop.ConnectAttempts[1].EndNS-hop.ConnectAttempts[1].StartNS {
		t.Fatalf("phase=%#v attempts=%#v", phase, hop.ConnectAttempts)
	}
}

func testServerCert(t *testing.T) *tls.Certificate {
	t.Helper()
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "localhost")
	return &cert
}

func runLocal(ctx context.Context, spec RunSpec) *observe.Run {
	if spec.Proxy.Env == nil {
		spec.Proxy.Env = func(string) string { return "" }
	}
	return Run(ctx, spec)
}

func portOf(t *testing.T, addr string) string {
	t.Helper()
	_, p, e := net.SplitHostPort(addr)
	if e != nil {
		t.Fatal(e)
	}
	return p
}

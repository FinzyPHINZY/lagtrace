package httpprobe

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/tlsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func TestH1Timing(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: 200 * time.Millisecond, BodyBytes: 64 * 1024}, testfix.PlainHTTP)
	session, url := newH1(t, server)
	defer session.Close()
	exchanges := timedRoundTrips(t, session, url, 1<<20)
	assertTiming(t, exchanges, 200*time.Millisecond, 230*time.Millisecond)
	for _, e := range exchanges {
		if e.Info.Status != 200 || e.Info.ResponseBytes != 65536 || session.Protocol() != "HTTP/1.1" {
			t.Fatalf("exchange=%#v protocol=%q", e, session.Protocol())
		}
	}
}

func TestH2Timing(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "localhost")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: 200 * time.Millisecond, BodyBytes: 64 * 1024, Cert: &cert}, testfix.TLSH2)
	conn, err := tls.Dial("tcp", server.Addr().String(), &tls.Config{RootCAs: ca.Pool(), ServerName: "localhost", NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewSession(observe.NewClock(), conn, "h2", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	exchanges := timedRoundTrips(t, session, "https://localhost:"+strconv.Itoa(int(server.Addr().Port()))+"/", 1<<20)
	assertTiming(t, exchanges, 200*time.Millisecond, 230*time.Millisecond)
	for _, e := range exchanges {
		if e.Info.Status != 200 || e.Info.ResponseBytes != 65536 || session.Protocol() != "HTTP/2" {
			t.Fatalf("exchange=%#v protocol=%q", e, session.Protocol())
		}
	}
}

func TestReuseH1(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 16}, testfix.PlainHTTP)
	session, url := newH1(t, server)
	defer session.Close()
	first := roundTrip(t, session, url, 1024, 0)
	second := roundTrip(t, session, url, 1024, 0)
	if first.Err != nil || second.Err != nil || second.Reused != true {
		t.Fatalf("exchanges = %#v, %#v", first, second)
	}
	if server.Conns() != 1 {
		t.Fatalf("fixture opened %d connections, want 1", server.Conns())
	}
}

func TestServerClosesH1(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 16, CloseAfterResponse: true}, testfix.PlainHTTP)
	session, url := newH1(t, server)
	defer session.Close()
	first := roundTrip(t, session, url, 1024, 0)
	if first.Err != nil {
		t.Fatalf("first exchange error = %#v", first.Err)
	}
	if session.Alive() {
		t.Fatal("session remains alive after Connection: close")
	}
	second := roundTrip(t, session, url, 1024, 0)
	if second.Err == nil || second.Err.Category != observe.ErrorHTTPProtocol || second.Err.Message != ErrConnectionGone.Error() {
		t.Fatalf("second exchange error = %#v", second.Err)
	}
	if server.Conns() != 1 {
		t.Fatalf("fixture opened %d connections, want no hidden redial", server.Conns())
	}
}

func TestNoTransparentDecompression(t *testing.T) {
	const size = 8192
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: size, GzipBody: true}, testfix.PlainHTTP)
	session, url := newH1(t, server)
	defer session.Close()
	e := roundTrip(t, session, url, 1<<20, 0)
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = zw.Write(make([]byte, size))
	_ = zw.Close()
	if e.Err != nil || e.Info.ResponseBytes != int64(compressed.Len()) {
		t.Fatalf("response bytes = %d, compressed = %d, error=%#v", e.Info.ResponseBytes, compressed.Len(), e.Err)
	}
	requests := server.Requests()
	if len(requests) != 1 || requests[0].Header.Get("Accept-Encoding") != "" {
		t.Errorf("request headers = %#v", requests)
	}
}

func TestMaxBodyTruncates(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{InfiniteBody: true}, testfix.PlainHTTP)
	session, url := newH1(t, server)
	defer session.Close()
	start := time.Now()
	e := roundTrip(t, session, url, 1<<20, 0)
	if time.Since(start) > 2*time.Second {
		t.Errorf("exchange took %s", time.Since(start))
	}
	if e.Err != nil || !e.Info.Truncated || e.Info.ResponseBytes != 1<<20 {
		t.Fatalf("exchange=%#v", e)
	}
}

func TestInterim1xx(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Interim: []int{103}, HeaderDelay: 100 * time.Millisecond, BodyBytes: 1}, testfix.PlainHTTP)
	session, url := newH1(t, server)
	defer session.Close()
	exchanges := timedRoundTrips(t, session, url, 1024)
	assertTiming(t, exchanges, 0, 130*time.Millisecond)
	for _, e := range exchanges {
		if e.Info.Status != 200 || e.Info.InterimResponses != 1 || !e.FirstByteSeen {
			t.Fatalf("exchange=%#v", e)
		}
	}
}

func TestTTFBTimeout(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: time.Second, BodyBytes: 1}, testfix.PlainHTTP)
	session, url := newH1(t, server)
	defer session.Close()
	e := roundTrip(t, session, url, 1024, 200*time.Millisecond)
	if e.Err == nil || e.Err.Category != observe.ErrorHTTPTimeout || e.Err.Phase != observe.PhaseTTFBWait {
		t.Fatalf("error = %#v", e.Err)
	}
}

func TestHeaderAllowlist(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1, Headers: map[string]string{"Set-Cookie": "secret=1", "X-Cache": "HIT", "Server-Timing": "app;dur=2"}}, testfix.PlainHTTP)
	session, url := newH1(t, server)
	defer session.Close()
	e := roundTrip(t, session, url, 1024, 0)
	if e.Info.Headers["X-Cache"] != "HIT" || e.Info.Headers["Server-Timing"] != "app;dur=2" {
		t.Errorf("headers = %#v", e.Info.Headers)
	}
	if _, ok := e.Info.Headers["Set-Cookie"]; ok {
		t.Errorf("Set-Cookie leaked into report headers: %#v", e.Info.Headers)
	}
}

func TestMTLSFailureSurfacesAtHTTPExchange(t *testing.T) {
	ca := testfix.NewCA(t)
	serverCert := ca.Issue(testfix.CertValid, "localhost")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &serverCert, ClientCAs: ca.Pool()}, testfix.TLSH1)
	// The server closes right after its alert, so the OS may reset the connection and discard the alert.
	for attempt := 0; attempt < 10; attempt++ {
		got := mTLSRejection(t, ca, server)
		if got == nil {
			t.Fatal("request without a client certificate succeeded")
		}
		if got.Category == observe.ErrorTLSHandshake && got.Phase == observe.PhaseTLS {
			return
		}
		if got.Category != observe.ErrorHTTPProtocol || strings.Contains(got.Message, "tls:") {
			t.Fatalf("mTLS server rejection error = %#v", got)
		}
		t.Logf("attempt %d lost the alert: %s", attempt, got.Message)
	}
	t.Fatal("no attempt surfaced the server's TLS alert")
}

func mTLSRejection(t *testing.T, ca *testfix.CA, server *testfix.HTTPServer) *observe.ErrorInfo {
	t.Helper()
	conn, err := net.Dial("tcp", server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	clk := observe.NewClock()
	tlsConn, info, _, _, errInfo := tlsprobe.Handshake(context.Background(), clk, conn, tlsprobe.Options{ServerName: "localhost", RootCAs: ca.Pool()})
	if errInfo != nil || info == nil || !info.Verified {
		t.Fatalf("server certificate should verify before client-certificate rejection: info=%#v error=%#v", info, errInfo)
	}
	session, err := NewSession(clk, tlsConn, "http/1.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	request, err := http.NewRequest(http.MethodGet, "https://localhost:"+strconv.Itoa(int(server.Addr().Port()))+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	return session.RoundTrip(context.Background(), request, 1024, 0).Err
}

func newH1(t *testing.T, server *testfix.HTTPServer) (Session, string) {
	t.Helper()
	conn, err := net.Dial("tcp", server.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	session, err := NewSession(observe.NewClock(), conn, "", nil)
	if err != nil {
		_ = conn.Close()
		t.Fatal(err)
	}
	return session, "http://" + server.Addr().String() + "/"
}
func roundTrip(t *testing.T, session Session, target string, max int64, ttfb time.Duration) *Exchange {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	return session.RoundTrip(context.Background(), req, max, ttfb)
}

func timedRoundTrips(t *testing.T, session Session, target string, maxBody int64) []*Exchange {
	t.Helper()
	exchanges := make([]*Exchange, 5)
	for i := range exchanges {
		exchanges[i] = roundTrip(t, session, target, maxBody, 0)
	}
	return exchanges
}

func assertTiming(t *testing.T, exchanges []*Exchange, min, medianMax time.Duration) {
	t.Helper()
	var deltas []time.Duration
	for _, e := range exchanges {
		if e.Err != nil {
			t.Fatalf("exchange error = %#v", e.Err)
		}
		delta := time.Duration(e.FirstByte - e.WriteEnd)
		if delta < min {
			t.Errorf("first byte after write = %s, want at least %s", delta, min)
		}
		if !(e.WriteStart <= e.WriteEnd && e.WriteEnd <= e.FirstByte && e.FirstByte <= e.BodyEnd) {
			t.Errorf("invalid event order: start %d end %d first %d body %d", e.WriteStart, e.WriteEnd, e.FirstByte, e.BodyEnd)
		}
		deltas = append(deltas, delta)
	}
	slices.Sort(deltas)
	if median := deltas[len(deltas)/2]; median >= medianMax {
		t.Errorf("median first byte after write = %s, want under %s; all %v", median, medianMax, deltas)
	}
}

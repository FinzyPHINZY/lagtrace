package engine

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestRedirectChainRecorded(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/a": "/b"}, BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL() + "/a")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Timeout: 2 * time.Second, ConnectTimeout: time.Second, MaxBody: 1024, MaxRedirects: 5})
	hops := run.Samples[0].Hops
	if len(hops) != 2 || hops[0].HTTP.Status != 302 || hops[1].HTTP.Status != 200 {
		t.Fatalf("hops=%#v", hops)
	}
	if hops[1].RedirectParent == nil || *hops[1].RedirectParent != hops[0].ID || !hops[1].Reused || server.Conns() != 1 {
		t.Fatalf("redirect reuse hops=%#v conns=%d", hops, server.Conns())
	}
	for _, p := range []observe.Phase{observe.PhaseDNS, observe.PhaseTCPConnect, observe.PhaseTLS} {
		if got := hops[1].Phases[p]; got.UnavailableReason != "reused_connection" {
			t.Errorf("%s=%#v", p, got)
		}
	}
}

func TestRelativeLocation(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/a/c": "../b?x=1&token=secret"}}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL() + "/a/c")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Timeout: 2 * time.Second, MaxBody: 1024, MaxRedirects: 1})
	gotURL, err := url.Parse(run.Samples[0].Hops[1].URL)
	if err != nil || gotURL.Path != "/b" || gotURL.Query().Get("x") != "1" || gotURL.Query().Get("token") != security.Mask {
		t.Fatalf("second URL=%q", run.Samples[0].Hops[1].URL)
	}
	first := run.Samples[0].Hops[0].HTTP
	if strings.Contains(first.Location, "secret") || strings.Contains(first.Headers["Location"], "secret") {
		t.Fatalf("redirect secret leaked: info=%q header=%q", first.Location, first.Headers["Location"])
	}
}

func TestRedirectLoop(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/a": "/a"}}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL() + "/a")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Timeout: 2 * time.Second, MaxBody: 1024, MaxRedirects: 3})
	if len(run.Samples[0].Hops) != 4 || run.Status != "failed" {
		t.Fatalf("run=%#v", run)
	}
	last := run.Samples[0].Hops[3]
	if last.Error == nil || last.Error.Category != observe.ErrorRedirectLimit {
		t.Fatalf("last hop=%#v", last)
	}
}

func TestMaxRedirectsZero(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/a": "/b"}}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL() + "/a")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Timeout: 2 * time.Second, MaxBody: 1024, MaxRedirects: 0})
	if len(run.Samples[0].Hops) != 1 || run.Samples[0].Hops[0].HTTP.Status != 302 || run.Status != "ok" {
		t.Fatalf("run=%#v", run)
	}
}

func TestAuthStrippedCrossOrigin(t *testing.T) {
	for _, mode := range []string{"host", "port", "downgrade"} {
		t.Run(mode, func(t *testing.T) {
			dest := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
			location := dest.URL() + "/end"
			var source *testfix.HTTPServer
			spec := RunSpec{Method: http.MethodGet, Timeout: 2 * time.Second, MaxBody: 1024, MaxRedirects: 1, Headers: http.Header{"Authorization": {"Bearer abc"}, "Cookie": {"sid=abc"}, "X-Api-Key": {"secret"}}}
			switch mode {
			case "host":
				u, _ := url.Parse(dest.URL())
				location = "http://other.test:" + u.Port() + "/end"
				source = testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/": location}}, testfix.PlainHTTP)
				spec.resolveDNS = resolvedLoopback
			case "port":
				source = testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/": location}}, testfix.PlainHTTP)
			case "downgrade":
				ca := testfix.NewCA(t)
				cert := ca.Issue(testfix.CertValid, "localhost")
				source = testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert, Redirects: map[string]string{"/": location}}, testfix.TLSH1)
				spec.RootCAs = ca.Pool()
				sourceURL, _ := url.Parse(source.URL())
				spec.Target, _ = url.Parse("https://localhost:" + sourceURL.Port() + "/")
			}
			if spec.Target == nil {
				spec.Target, _ = url.Parse(source.URL() + "/")
			}
			run := runLocal(context.Background(), spec)
			if run.Status != "ok" || len(dest.Requests()) != 1 {
				t.Fatalf("run=%#v destination requests=%v", run, dest.Requests())
			}
			got := dest.Requests()[0].Header
			for _, key := range []string{"Authorization", "Cookie", "X-Api-Key"} {
				if got.Get(key) != "" {
					t.Errorf("cross-origin request retained %s", key)
				}
			}
		})
	}
}

func TestAuthKeptWhenRequestedOrSameOrigin(t *testing.T) {
	for _, keep := range []bool{false, true} {
		server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/": "/end"}}, testfix.PlainHTTP)
		u, _ := url.Parse(server.URL() + "/")
		spec := RunSpec{Target: u, Method: http.MethodGet, Timeout: 2 * time.Second, MaxBody: 1024, MaxRedirects: 1, KeepAuthOnRedirect: keep, Headers: http.Header{"Authorization": {"Bearer abc"}, "Cookie": {"sid=abc"}}}
		run := runLocal(context.Background(), spec)
		if run.Status != "ok" {
			t.Fatalf("run=%#v", run)
		}
		got := server.Requests()[1].Header
		if got.Get("Authorization") != "Bearer abc" || got.Get("Cookie") != "sid=abc" {
			t.Errorf("same-origin auth stripped: %v", got)
		}
	}
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/": "/end"}}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL() + "/")
	spec := RunSpec{Target: u, Method: http.MethodGet, Timeout: 2 * time.Second, MaxBody: 1024, MaxRedirects: 1, Headers: http.Header{"Authorization": {"Bearer abc"}, "Cookie": {"sid=abc"}}}
	run := runLocal(context.Background(), spec)
	if run.Status != "ok" {
		t.Fatalf("run=%#v", run)
	}
	t.Run("explicit_cross_origin", func(t *testing.T) {
		dest := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
		source := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/": dest.URL() + "/end"}}, testfix.PlainHTTP)
		u, _ := url.Parse(source.URL() + "/")
		spec := RunSpec{Target: u, Method: http.MethodGet, Timeout: 2 * time.Second, MaxBody: 1024, MaxRedirects: 1, KeepAuthOnRedirect: true, Headers: http.Header{"Authorization": {"Bearer abc"}, "Cookie": {"sid=abc"}}}
		run := runLocal(context.Background(), spec)
		if run.Status != "ok" || dest.Requests()[0].Header.Get("Authorization") != "Bearer abc" || dest.Requests()[0].Header.Get("Cookie") != "sid=abc" {
			t.Fatalf("run=%#v request=%v", run, dest.Requests())
		}
	})
}

func TestRedirectMethodSemantics(t *testing.T) {
	for _, test := range []struct {
		status int
		want   string
		body   bool
	}{{301, http.MethodGet, false}, {302, http.MethodGet, false}, {303, http.MethodGet, false}, {307, http.MethodPost, true}, {308, http.MethodPost, true}} {
		t.Run(http.StatusText(test.status), func(t *testing.T) {
			server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/": "/end"}, RedirectStatus: test.status}, testfix.PlainHTTP)
			u, _ := url.Parse(server.URL() + "/")
			spec := RunSpec{Target: u, Method: http.MethodPost, Body: []byte("payload"), AllowUnsafe: true, Timeout: 2 * time.Second, MaxBody: 1024, MaxRedirects: 1}
			run := runLocal(context.Background(), spec)
			if run.Status != "ok" {
				t.Fatalf("run=%#v", run)
			}
			requests := server.Requests()
			if requests[1].Method != test.want {
				t.Errorf("method=%s want=%s", requests[1].Method, test.want)
			}
			if test.body && requests[1].ContentLength != 7 {
				t.Errorf("content length=%d", requests[1].ContentLength)
			}
			if !test.body && requests[1].ContentLength > 0 {
				t.Errorf("redirect request kept body length=%d", requests[1].ContentLength)
			}
		})
	}
}

func TestSameOrigin(t *testing.T) {
	a, _ := url.Parse("http://example.test/a")
	b, _ := url.Parse("http://EXAMPLE.test:80/b")
	c, _ := url.Parse("https://example.test/b")
	if !sameOrigin(a, b) || sameOrigin(a, c) {
		t.Fatalf("origin comparison failed")
	}
}

func resolvedLoopback(_ context.Context, _ *observe.Clock, _ *observe.IDGen, _ string, _ dnsprobe.Options) (*observe.DNSResult, *observe.ErrorInfo) {
	return &observe.DNSResult{Path: "system", Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}, nil
}

package engine

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/diagnose"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestH2RequestWriteExcludesConnectionSetup(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid, "localhost")
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1, Cert: &cert, TLSHandshakeDelay: 100 * time.Millisecond}, testfix.TLSH2)
	u, _ := url.Parse("https://localhost/")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Samples: 2, ConnectTo: server.Addr().String(), RootCAs: ca.Pool(), Timeout: 5 * time.Second, ConnectTimeout: time.Second, TLSTimeout: 2 * time.Second, MaxBody: 1024})
	if run.Status != "ok" || len(run.Samples) != 2 {
		t.Fatalf("status %s samples %d", run.Status, len(run.Samples))
	}
	cold := run.Samples[0].Hops[0]
	tls, write := cold.Phases[observe.PhaseTLS], cold.Phases[observe.PhaseRequestWrite]
	if tlsEnd := *tls.StartNS + *tls.DurationNS; *write.StartNS < tlsEnd {
		t.Fatalf("request write starts at %d, before TLS ends at %d", *write.StartNS, tlsEnd)
	}
	warm := run.Samples[1].Hops[0]
	firstBody := cold.Phases[observe.PhaseBodyDownload]
	if end := *firstBody.StartNS + *firstBody.DurationNS; !warm.Reused || *warm.Phases[observe.PhaseRequestWrite].StartNS < end {
		t.Fatalf("reused=%v write starts at %d, before sample 1 ends at %d", warm.Reused, *warm.Phases[observe.PhaseRequestWrite].StartNS, end)
	}
}

func TestNoResponseHasNoHTTPInfo(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: 2 * time.Second, BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Timeout: 5 * time.Second, TTFBTimeout: 50 * time.Millisecond, ConnectTimeout: time.Second, MaxBody: 1024})
	hop := run.Samples[0].Hops[0]
	if run.Status != "failed" || hop.Error == nil || hop.Error.Category != observe.ErrorHTTPTimeout {
		t.Fatalf("status %s error %#v", run.Status, hop.Error)
	}
	if hop.HTTP != nil {
		t.Fatalf("HTTP info without a response: %#v", hop.HTTP)
	}
	for _, f := range diagnose.Evaluate(run, run.Target) {
		if f.RuleID == "http.status" {
			t.Fatalf("status finding without a response: %q", f.Summary)
		}
	}
}

func TestNoResponseKeepsErrorWithExpectStatus(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: 2 * time.Second, BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	matcher, err := ParseStatusMatcher("200")
	if err != nil {
		t.Fatal(err)
	}
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, ExpectStatus: matcher, Timeout: 5 * time.Second, TTFBTimeout: 50 * time.Millisecond, ConnectTimeout: time.Second, MaxBody: 1024})
	sample := run.Samples[0]
	if sample.Hops[0].Error == nil || sample.Hops[0].Error.Category != observe.ErrorHTTPTimeout || sample.ExpectStatusMatched != nil {
		t.Fatalf("error %#v matched %v", sample.Hops[0].Error, sample.ExpectStatusMatched)
	}
}

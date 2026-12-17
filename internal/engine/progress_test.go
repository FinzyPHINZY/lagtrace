package engine

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

type recorder struct {
	mu     sync.Mutex
	events []observe.ProgressEvent
}

func (r *recorder) add(e observe.ProgressEvent) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}

func (r *recorder) kinds() []observe.ProgressKind {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]observe.ProgressKind, len(r.events))
	for i, e := range r.events {
		out[i] = e.Kind
	}
	return out
}

func (r *recorder) find(kind observe.ProgressKind, phase observe.Phase) []int {
	r.mu.Lock()
	defer r.mu.Unlock()
	var idx []int
	for i, e := range r.events {
		if e.Kind == kind && (phase == "" || e.Phase == phase) {
			idx = append(idx, i)
		}
	}
	return idx
}

func progressSpec(u *url.URL, rec *recorder) RunSpec {
	spec := RunSpec{Target: u, Method: http.MethodGet, Timeout: 2 * time.Second, ConnectTimeout: time.Second, DNSTimeout: time.Second, MaxBody: 1024}
	if rec != nil {
		spec.Progress = rec.add
	}
	return spec
}

func TestProgressEventOrderSuccess(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	rec := &recorder{}
	run := runLocal(context.Background(), progressSpec(u, rec))
	if run.Status != "ok" {
		t.Fatalf("status %s", run.Status)
	}
	k := rec.kinds()
	if len(k) < 6 || k[0] != observe.ProgressRunStarted || k[1] != observe.ProgressSampleStarted || k[2] != observe.ProgressHopStarted {
		t.Fatalf("kinds %v", k)
	}
	if k[len(k)-3] != observe.ProgressHopFinished || k[len(k)-2] != observe.ProgressSampleFinished || k[len(k)-1] != observe.ProgressRunFinished {
		t.Fatalf("kinds %v", k)
	}
	if n := len(rec.find(observe.ProgressRunFinished, "")); n != 1 {
		t.Fatalf("run_finished %d times", n)
	}
	starts := rec.find(observe.ProgressPhaseStarted, observe.PhaseTCPConnect)
	ends := rec.find(observe.ProgressPhaseFinished, observe.PhaseTCPConnect)
	if len(starts) != 1 || len(ends) != 1 || starts[0] > ends[0] {
		t.Fatalf("tcp start %v end %v", starts, ends)
	}
	for _, p := range observe.PhaseOrder {
		if n := len(rec.find(observe.ProgressPhaseFinished, p)); n != 1 {
			t.Errorf("%s finished %d times", p, n)
		}
	}
}

func TestProgressDurationsMatchRun(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	rec := &recorder{}
	run := runLocal(context.Background(), progressSpec(u, rec))
	hop := run.Samples[0].Hops[0]
	for _, i := range rec.find(observe.ProgressPhaseFinished, "") {
		e := rec.events[i]
		if e.HopID != hop.ID {
			t.Fatalf("hop id %q want %q", e.HopID, hop.ID)
		}
		obs := hop.Phases[e.Phase]
		switch {
		case obs.DurationNS == nil && e.DurationNS != nil, obs.DurationNS != nil && e.DurationNS == nil:
			t.Errorf("%s availability differs: event %v run %v", e.Phase, e.DurationNS, obs.DurationNS)
		case obs.DurationNS != nil && *obs.DurationNS != *e.DurationNS:
			t.Errorf("%s duration event %d run %d", e.Phase, *e.DurationNS, *obs.DurationNS)
		case obs.DurationNS == nil && e.Unavailable != obs.UnavailableReason:
			t.Errorf("%s unavailable event %q run %q", e.Phase, e.Unavailable, obs.UnavailableReason)
		}
	}
}

func TestProgressNilCallbackSameRun(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	a := runLocal(context.Background(), progressSpec(u, nil))
	b := runLocal(context.Background(), progressSpec(u, &recorder{}))
	if a.Status != b.Status || len(a.Samples) != len(b.Samples) {
		t.Fatalf("status %s/%s", a.Status, b.Status)
	}
	ha, hb := a.Samples[0].Hops[0], b.Samples[0].Hops[0]
	for p, oa := range ha.Phases {
		ob := hb.Phases[p]
		if ob == nil || (oa.DurationNS == nil) != (ob.DurationNS == nil) || oa.UnavailableReason != ob.UnavailableReason {
			t.Errorf("%s differs: %#v vs %#v", p, oa, ob)
		}
	}
}

func TestProgressRedirectAndRetry(t *testing.T) {
	t.Run("redirect", func(t *testing.T) {
		server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/a": "/b"}, BodyBytes: 1}, testfix.PlainHTTP)
		u, _ := url.Parse(server.URL() + "/a")
		rec := &recorder{}
		spec := progressSpec(u, rec)
		spec.MaxRedirects = 5
		runLocal(context.Background(), spec)
		hops := rec.find(observe.ProgressHopStarted, "")
		if len(hops) != 2 || rec.events[hops[0]].HopID == rec.events[hops[1]].HopID {
			t.Fatalf("hop_started %v", hops)
		}
		if !strings.HasSuffix(rec.events[hops[1]].URL, "/b") {
			t.Fatalf("second hop url %q", rec.events[hops[1]].URL)
		}
	})
	t.Run("retry", func(t *testing.T) {
		server := testfix.NewHTTPServer(t, testfix.HTTPOptions{ResetFirstN: 1, BodyBytes: 1}, testfix.PlainHTTP)
		u, _ := url.Parse(server.URL())
		rec := &recorder{}
		spec := progressSpec(u, rec)
		spec.Retries = 2
		runLocal(context.Background(), spec)
		hops := rec.find(observe.ProgressHopStarted, "")
		if len(hops) != 2 || rec.events[hops[1]].RetryIndex != 1 {
			t.Fatalf("hop_started %v events %#v", hops, rec.events)
		}
	})
}

func TestProgressFailureCarriesError(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	u, _ := url.Parse("http://" + addr + "/")
	rec := &recorder{}
	run := runLocal(context.Background(), progressSpec(u, rec))
	if run.Status != "failed" {
		t.Fatalf("status %s", run.Status)
	}
	ends := rec.find(observe.ProgressPhaseFinished, observe.PhaseTCPConnect)
	if len(ends) != 1 || rec.events[ends[0]].Error == nil || rec.events[ends[0]].Error.Category != observe.ErrorConnectRefused {
		t.Fatalf("tcp finished %#v", rec.events)
	}
	for _, p := range []observe.Phase{observe.PhaseRequestWrite, observe.PhaseTTFBWait, observe.PhaseBodyDownload} {
		ends := rec.find(observe.ProgressPhaseFinished, p)
		if len(ends) != 1 || rec.events[ends[0]].Unavailable != "not_reached" {
			t.Errorf("%s %v", p, ends)
		}
	}
}

func TestProgressMultiSample(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	rec := &recorder{}
	spec := progressSpec(u, rec)
	spec.Samples = 3
	runLocal(context.Background(), spec)
	starts := rec.find(observe.ProgressSampleStarted, "")
	if len(starts) != 3 {
		t.Fatalf("sample_started %d", len(starts))
	}
	for i, idx := range starts {
		if e := rec.events[idx]; e.Sample != i+1 || e.Samples != 3 {
			t.Errorf("sample event %#v", e)
		}
	}
}

func TestProgressEventURLsAreRedacted(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/a": "/next?token=secret-canary"}, BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(strings.Replace(server.URL(), "http://", "http://user:pass-canary@", 1) + "/a")
	rec := &recorder{}
	spec := progressSpec(u, rec)
	spec.MaxRedirects = 5
	runLocal(context.Background(), spec)
	if len(rec.find(observe.ProgressHopStarted, "")) != 2 {
		t.Fatalf("events %#v", rec.events)
	}
	for _, e := range rec.events {
		if strings.Contains(e.URL, "secret-canary") || strings.Contains(e.URL, "pass-canary") {
			t.Fatalf("leaked URL %q", e.URL)
		}
	}
}

func TestProgressIncludesHTTPPhases(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	rec := &recorder{}
	runLocal(context.Background(), progressSpec(u, rec))
	starts := rec.find(observe.ProgressPhaseStarted, observe.PhaseTTFBWait)
	ends := rec.find(observe.ProgressPhaseFinished, observe.PhaseTTFBWait)
	hopEnd := rec.find(observe.ProgressHopFinished, "")
	if len(starts) != 1 || len(ends) != 1 || len(hopEnd) != 1 || starts[0] > ends[0] || ends[0] > hopEnd[0] {
		t.Fatalf("ttfb start %v end %v hop end %v", starts, ends, hopEnd)
	}
	if len(rec.find(observe.ProgressPhaseStarted, observe.PhaseBodyDownload)) != 1 {
		t.Fatalf("no body_download start: %v", rec.kinds())
	}
}

func TestFrozenClockKeepsHTTPPhases(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	spec := progressSpec(u, nil)
	at := time.Now()
	spec.clock = observe.NewClockWith(at, func() time.Time { return at })
	run := runLocal(context.Background(), spec)
	hop := run.Samples[0].Hops[0]
	if run.Status != "ok" {
		t.Fatalf("status %s error %#v", run.Status, hop.Error)
	}
	for _, p := range []observe.Phase{observe.PhaseRequestWrite, observe.PhaseTTFBWait, observe.PhaseBodyDownload} {
		if hop.Phases[p].DurationNS == nil {
			t.Errorf("%s unavailable: %q", p, hop.Phases[p].UnavailableReason)
		}
	}
}

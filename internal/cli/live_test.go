package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/diagnose"
	"github.com/FinzyPHINZY/lagtrace/internal/engine"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/proxyprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/report"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
	"github.com/FinzyPHINZY/lagtrace/internal/ui"
)

func liveSpec(u *url.URL, redactor *security.Redactor) engine.RunSpec {
	return engine.RunSpec{Target: u, Method: http.MethodGet, Timeout: 5 * time.Second, ConnectTimeout: time.Second, DNSTimeout: time.Second, MaxBody: 1024, Redactor: redactor,
		Proxy: proxyNone()}
}

func proxyNone() proxyprobe.Config {
	return proxyprobe.Config{Env: func(string) string { return "" }}
}

func evaluate(run *observe.Run) { run.Findings = diagnose.Evaluate(run, run.Target) }

func startLive(t *testing.T, spec engine.RunSpec, in io.Reader) (*observe.Run, bool, string, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out bytes.Buffer
	start := time.Now()
	run, interrupted, err := runLive(ctx, cancel, spec, &out, in, ui.Options{Width: 100}, spec.Redactor, evaluate)
	if err != nil {
		t.Fatalf("runLive: %v", err)
	}
	return run, interrupted, out.String(), time.Since(start)
}

func idleInput(t *testing.T) io.Reader {
	r, w := io.Pipe()
	t.Cleanup(func() { _ = w.Close() })
	return r
}

func TestLiveSuccessPrintsStyledReport(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	redactor := security.NewRedactor(nil, nil)
	run, interrupted, out, _ := startLive(t, liveSpec(u, redactor), idleInput(t))
	if interrupted || run.Status != "ok" {
		t.Fatalf("interrupted=%v status=%s", interrupted, run.Status)
	}
	want, err := report.RenderStyled(run, redactor, report.StyledOptions{Width: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out, want) {
		t.Fatalf("output tail mismatch\n got %q\nwant suffix %q", out, want)
	}
}

func TestLiveFinishesWithoutPhaseEvents(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	u, _ := url.Parse("http://" + addr + "/")
	run, _, out, took := startLive(t, liveSpec(u, security.NewRedactor(nil, nil)), idleInput(t))
	if took > 2*time.Second || run.Status != "failed" {
		t.Fatalf("took %s status %s", took, run.Status)
	}
	if !strings.Contains(out, "TCP connect") || !strings.Contains(out, "✗") {
		t.Fatalf("output %q", out)
	}
}

func TestLiveCtrlCCancelsAndPrintsPartialReport(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: 2 * time.Second, BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	r, w := io.Pipe()
	t.Cleanup(func() { _ = w.Close() })
	var pressed atomic.Int64
	go func() {
		time.Sleep(200 * time.Millisecond)
		pressed.Store(time.Now().UnixNano())
		_, _ = w.Write([]byte{0x03})
	}()
	run, interrupted, out, _ := startLive(t, liveSpec(u, security.NewRedactor(nil, nil)), r)
	since := time.Since(time.Unix(0, pressed.Load()))
	if !interrupted || run.Status != "interrupted" || since > time.Second {
		t.Fatalf("interrupted=%v status=%s since=%s", interrupted, run.Status, since)
	}
	if !strings.Contains(out, "interrupted") {
		t.Fatalf("output %q", out)
	}
}

func TestLiveEngineNeverBlocksOnSlowUI(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: 150 * time.Millisecond, BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	ttfb := func(run *observe.Run) time.Duration {
		t.Helper()
		if run.Status != "ok" || len(run.Samples) != 5 {
			t.Fatalf("status %s samples %d", run.Status, len(run.Samples))
		}
		var values []int64
		for _, sample := range run.Samples {
			values = append(values, *sample.Hops[0].Phases[observe.PhaseTTFBWait].DurationNS)
		}
		slices.Sort(values)
		return time.Duration(values[len(values)/2])
	}
	baseSpec := liveSpec(u, nil)
	baseSpec.Samples = 5
	base := engine.Run(context.Background(), baseSpec)
	send, _ := ui.NewSink(1)
	var sends atomic.Int64
	spec := baseSpec
	spec.Progress = func(e observe.ProgressEvent) { sends.Add(1); send(e) }
	finished := make(chan *observe.Run, 1)
	go func() { finished <- engine.Run(context.Background(), spec) }()
	var slow *observe.Run
	select {
	case slow = <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("engine blocked on a full sink")
	}
	if sends.Load() < 10 {
		t.Fatalf("sends %d", sends.Load())
	}
	if d := ttfb(slow) - ttfb(base); d > 30*time.Millisecond || d < -30*time.Millisecond {
		t.Fatalf("median ttfb base %s with progress %s", ttfb(base), ttfb(slow))
	}
}

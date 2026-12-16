package engine

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestSamplesWarmReuse(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: 10 * time.Millisecond, BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Samples: 3, Timeout: 2 * time.Second, MaxBody: 1024})
	if len(run.Samples) != 3 || run.Samples[0].Hops[0].Reused || !run.Samples[1].Hops[0].Reused || !run.Samples[2].Hops[0].Reused {
		t.Fatalf("samples=%#v", run.Samples)
	}
	if run.Aggregates[observe.PhaseTTFBWait].Count != 3 {
		t.Fatalf("aggregates=%#v", run.Aggregates)
	}
}

func TestSampleNewPipelineWhenClosed(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{CloseAfterResponse: true, BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Samples: 3, Timeout: 2 * time.Second, MaxBody: 1024})
	if run.Status != "ok" || server.Conns() != 3 {
		t.Fatalf("run=%#v conns=%d", run, server.Conns())
	}
	for i := 1; i < 3; i++ {
		hop := run.Samples[i].Hops[0]
		if hop.Reused || hop.ReuseUnavailableReason != "server_closed_connection" {
			t.Errorf("sample %d hop=%#v", i+1, hop)
		}
	}
}

func TestAnySampleFailureFailsRun(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{ResetRequests: []int{2}, BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Samples: 3, Timeout: 2 * time.Second, MaxBody: 1024})
	if run.Status != "failed" || run.Samples[0].Status != "ok" || run.Samples[1].Status != "failed" || run.Samples[2].Status != "ok" {
		t.Fatalf("run=%#v", run)
	}
}

func TestRetriesSafeOnly(t *testing.T) {
	t.Run("safe", func(t *testing.T) {
		server := testfix.NewHTTPServer(t, testfix.HTTPOptions{ResetFirstN: 2, BodyBytes: 1}, testfix.PlainHTTP)
		u, _ := url.Parse(server.URL())
		run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Retries: 2, Timeout: 2 * time.Second, ConnectTimeout: time.Second, MaxBody: 1024})
		hops := run.Samples[0].Hops
		if run.Status != "ok" || len(hops) != 3 {
			t.Fatalf("run=%#v", run)
		}
		for i, h := range hops {
			if h.RetryIndex != i || i > 0 && h.RetryReason == "" {
				t.Errorf("retry hop %d=%#v", i, h)
			}
		}
	})
	t.Run("unsafe", func(t *testing.T) {
		server := testfix.NewHTTPServer(t, testfix.HTTPOptions{ResetFirstN: 2}, testfix.PlainHTTP)
		u, _ := url.Parse(server.URL())
		run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodPost, AllowUnsafe: true, Retries: 2, Timeout: 2 * time.Second, MaxBody: 1024})
		if run.Status != "failed" || len(run.Samples[0].Hops) != 1 {
			t.Fatalf("run=%#v", run)
		}
	})
}

func TestExpectStatusEveryFinalHop(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{StatusSequence: []int{200, 503}}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	matcher, err := ParseStatusMatcher("2xx")
	if err != nil {
		t.Fatal(err)
	}
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Samples: 2, Timeout: 2 * time.Second, MaxBody: 1024, ExpectStatus: matcher})
	if run.Status != "failed" || run.Samples[0].ExpectStatusMatched == nil || !*run.Samples[0].ExpectStatusMatched || run.Samples[1].ExpectStatusMatched == nil || *run.Samples[1].ExpectStatusMatched {
		t.Fatalf("run=%#v", run)
	}
}

func TestTruncationIsNotFailure(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{InfiniteBody: true}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Timeout: 2 * time.Second, MaxBody: 1 << 20})
	hop := run.Samples[0].Hops[0]
	if run.Status != "ok" || hop.HTTP == nil || !hop.HTTP.Truncated || hop.HTTP.ResponseBytes != 1<<20 {
		t.Fatalf("run=%#v", run)
	}
}

func TestIntervalRespected(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Samples: 3, Interval: 100 * time.Millisecond, Timeout: 2 * time.Second, MaxBody: 1024})
	if len(run.Samples) != 3 {
		t.Fatalf("samples=%d", len(run.Samples))
	}
	for i := 1; i < len(run.Samples); i++ {
		a := run.Samples[i-1].Hops[0].Phases[observe.PhaseTotal]
		b := run.Samples[i].Hops[0].Phases[observe.PhaseTotal]
		if a.StartNS == nil || b.StartNS == nil || *b.StartNS-*a.StartNS < 100_000_000 {
			t.Fatalf("sample starts %d and %d", *a.StartNS, *b.StartNS)
		}
	}
}

func TestRunDeadlineDuringIntervalFails(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL())
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Samples: 2, Interval: 500 * time.Millisecond, Timeout: 200 * time.Millisecond, MaxBody: 1024})
	if run.Status != "failed" || len(run.Samples) != 1 {
		t.Fatalf("run status=%s samples=%d", run.Status, len(run.Samples))
	}
}

func TestRedirectsFollowedEverySample(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/": "/end"}, BodyBytes: 1}, testfix.PlainHTTP)
	u, _ := url.Parse(server.URL() + "/")
	run := runLocal(context.Background(), RunSpec{Target: u, Method: http.MethodGet, Samples: 2, Timeout: 2 * time.Second, MaxBody: 1024, MaxRedirects: 2})
	for _, sample := range run.Samples {
		if len(sample.Hops) != 2 || sample.Hops[1].HTTP.Status != 200 {
			t.Errorf("sample=%#v", sample)
		}
	}
}

func TestAggregateMedian(t *testing.T) {
	for _, test := range []struct {
		values []int64
		want   int64
	}{{[]int64{30, 10, 20}, 20}, {[]int64{10, 20, 30, 40}, 20}} {
		samples := make([]observe.Sample, len(test.values))
		for i, v := range test.values {
			start := int64(0)
			duration := v
			samples[i] = observe.Sample{Status: "ok", Hops: []observe.Hop{{Phases: map[observe.Phase]*observe.Observation{observe.PhaseTTFBWait: {StartNS: &start, DurationNS: &duration}}}}}
		}
		got := aggregate(samples)[observe.PhaseTTFBWait]
		if got.Count != len(test.values) || got.MedianNS == nil || *got.MedianNS != test.want {
			t.Errorf("aggregate=%#v want median %d", got, test.want)
		}
	}
}

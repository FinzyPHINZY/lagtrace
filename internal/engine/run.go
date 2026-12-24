package engine

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"runtime"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

func Run(ctx context.Context, spec RunSpec) *observe.Run {
	if ctx == nil {
		ctx = context.Background()
	}
	spec.preloadRoots(spec.Target)
	clk := spec.clock
	if clk == nil {
		clk = observe.NewClock()
	}
	ids := &observe.IDGen{}
	result := &observe.Run{SchemaVersion: "1", Tool: spec.Tool, ID: ids.Next("run"), StartedAt: clk.Start(), Target: "", Status: "ok", Insecure: spec.Insecure, Vantage: observe.Vantage{OS: runtime.GOOS, Arch: runtime.GOARCH}, Samples: []observe.Sample{}, Aggregates: map[observe.Phase]observe.Aggregate{}, Findings: []observe.Finding{}}
	result.Environment = spec.Environment
	redactor := spec.Redactor
	if redactor == nil {
		redactor = security.NewRedactor(nil, nil)
	}
	if spec.Target != nil {
		result.Target = redactor.URL(spec.Target)
	}
	if spec.Target == nil || (spec.Target.Scheme != "http" && spec.Target.Scheme != "https") {
		return failedRun(result, clk, "invalid target")
	}
	method := spec.Method
	if method == "" {
		method = http.MethodGet
	}
	result.Method = method
	if !safeMethod(method) && !spec.AllowUnsafe {
		return failedRun(result, clk, "unsafe method without AllowUnsafe")
	}
	if spec.Timeout <= 0 {
		spec.Timeout = 30 * time.Second
	}
	if spec.ConnectTimeout <= 0 {
		spec.ConnectTimeout = 10 * time.Second
	}
	if spec.TLSTimeout <= 0 {
		spec.TLSTimeout = 10 * time.Second
	}
	if spec.DNSTimeout <= 0 {
		spec.DNSTimeout = 5 * time.Second
	}
	if spec.MaxBody <= 0 {
		spec.MaxBody = 100 << 20
	}
	if spec.Samples <= 0 {
		spec.Samples = 1
	}
	totalCtx, totalCancel := context.WithTimeout(ctx, spec.Timeout)
	defer totalCancel()
	spec.Redactor = redactor
	spec.emit(observe.ProgressEvent{Kind: observe.ProgressRunStarted, Samples: spec.Samples, URL: result.Target})
	session := runSamples(totalCtx, clk, ids, spec, result)
	if session != nil {
		defer session.Close()
	}
	result.DurationNS = clk.Now()
	result.Status = runStatus(ctx, totalCtx, result.Samples)
	spec.emit(observe.ProgressEvent{Kind: observe.ProgressRunFinished, Samples: spec.Samples, AtNS: result.DurationNS})
	return result
}

func failedRun(run *observe.Run, clk *observe.Clock, message string) *observe.Run {
	phaseMap := emptyPhases(&observe.IDGen{})
	h := observe.Hop{ID: "hop_1", URL: run.Target, ConnectAttempts: []observe.ConnectAttempt{}, Phases: phaseMap, Error: &observe.ErrorInfo{Category: observe.ErrorInternal, Phase: observe.PhaseTotal, Message: message}}
	phaseMap[observe.PhaseTotal] = observe.Measured("obs_total", observe.PhaseTotal, 0, clk.Now())
	run.Samples = []observe.Sample{{Index: 1, Status: "failed", Hops: []observe.Hop{h}}}
	run.Status = "failed"
	run.DurationNS = clk.Now()
	return run
}

func safeMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}
func sampleStatus(h observe.Hop) string {
	if h.Error != nil {
		return "failed"
	}
	return "ok"
}
func runStatus(ctx, totalCtx context.Context, samples []observe.Sample) string {
	if errorsIsCancel(ctx.Err()) {
		return "interrupted"
	}
	if errors.Is(totalCtx.Err(), context.DeadlineExceeded) {
		return "failed"
	}
	for _, sample := range samples {
		if sample.Status == "failed" {
			return "failed"
		}
	}
	return "ok"
}
func errorsIsCancel(err error) bool { return err == context.Canceled }

func parseConnectTo(value string) (netip.AddrPort, error) { return netip.ParseAddrPort(value) }

package engine

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/httpprobe"
)

type reusableSession struct {
	session      httpprobe.Session
	connectionID string
	proxy        *observe.ProxyInfo
	origin       *url.URL
}

func runSamples(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, spec RunSpec, result *observe.Run) httpprobe.Session {
	var reusable reusableSession
	var previousStart int64
sampleLoop:
	for index := 1; index <= spec.Samples; index++ {
		if ctx.Err() != nil {
			break
		}
		if index > 1 && spec.Interval > 0 {
			delay := time.Duration(previousStart + int64(spec.Interval) - clk.Now())
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-ctx.Done():
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					break sampleLoop
				}
			}
		}
		previousStart = clk.Now()
		spec.emit(observe.ProgressEvent{Kind: observe.ProgressSampleStarted, Sample: index, Samples: spec.Samples, AtNS: previousStart})
		sample, next := runSample(ctx, clk, ids, spec, index, reusable)
		spec.emit(observe.ProgressEvent{Kind: observe.ProgressSampleFinished, Sample: index, Samples: spec.Samples, AtNS: clk.Now()})
		result.Samples = append(result.Samples, sample)
		reusable = next
		if ctx.Err() != nil {
			break
		}
	}
	result.Aggregates = aggregate(result.Samples)
	return reusable.session
}

func runSample(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, spec RunSpec, index int, reusable reusableSession) (observe.Sample, reusableSession) {
	hops := []observe.Hop{}
	u := cloneURL(spec.Target)
	method := spec.Method
	if method == "" {
		method = http.MethodGet
	}
	body := append([]byte(nil), spec.Body...)
	headers := spec.Headers.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	reuseUnavailableReason := ""
	if reusable.session != nil {
		switch {
		case !reusable.session.Alive():
			_ = reusable.session.Close()
			reusable = reusableSession{}
			reuseUnavailableReason = "server_closed_connection"
		case !sameOrigin(reusable.origin, u):
			_ = reusable.session.Close()
			reusable = reusableSession{}
			reuseUnavailableReason = "origin_changed"
		}
	}

	var parent *string
	redirects := 0
	for {
		var priorErr *observe.ErrorInfo
		controlLocation := ""
		for retry := 0; retry <= spec.Retries; retry++ {
			hopSpec := spec
			hopSpec.Method = method
			hopSpec.Body = body
			hopSpec.Headers = headers
			hopSpec.currentConnectionID = reusable.connectionID
			hopSpec.currentProxyInfo = reusable.proxy
			hopSpec.reuseUnavailableReason = reuseUnavailableReason
			spec.preloadRoots(u)
			hopStart := clk.Now()
			if index == 1 && len(hops) == 0 && retry == 0 {
				hopStart = 0
			}
			hopSpec.hopStartNS = &hopStart
			hopSpec.sampleIndex = index
			hopSpec.retryIndex = retry
			if spec.Progress != nil {
				hopSpec.emitted = &phaseTracker{done: map[observe.Phase]bool{}, started: map[observe.Phase]int64{}}
			}
			hop, nextSession := runHop(ctx, clk, ids, hopSpec, u, reusable.session)
			controlLocation = ""
			if hop.HTTP != nil {
				controlLocation = hop.HTTP.Location
			}
			if parent != nil {
				p := *parent
				hop.RedirectParent = &p
			}
			hop.RetryIndex = retry
			if retry > 0 && priorErr != nil {
				hop.RetryReason = string(priorErr.Category)
			}
			sanitizeHop(&hop, u, spec.Redactor)
			hopSpec.finishHop(&hop, clk.Now())
			hops = append(hops, hop)
			reusable.session = nextSession
			if nextSession != nil && nextSession.Alive() {
				reusable.connectionID = hop.ConnectionID
				reusable.proxy = hop.Proxy
				reusable.origin = cloneURL(u)
			}
			if hop.Error == nil {
				break
			}
			priorErr = hop.Error
			if !safeMethod(method) || retry >= spec.Retries || ctx.Err() != nil || hop.Error.Category == observe.ErrorCancelled || hop.Error.Category == observe.ErrorTimeoutTotal || hop.Error.Category == observe.ErrorInternal {
				break
			}
			if reusable.session != nil {
				_ = reusable.session.Close()
			}
			reusable = reusableSession{}
			reuseUnavailableReason = ""
		}

		last := &hops[len(hops)-1]
		if last.Error != nil || last.HTTP == nil || !redirectStatus(last.HTTP.Status) || controlLocation == "" {
			break
		}
		if spec.MaxRedirects <= 0 {
			break
		}
		if redirects >= spec.MaxRedirects {
			last.Error = &observe.ErrorInfo{Category: observe.ErrorRedirectLimit, Phase: observe.PhaseTTFBWait, Message: "maximum redirect count exceeded"}
			break
		}
		next, err := u.Parse(controlLocation)
		if err != nil {
			last.Error = &observe.ErrorInfo{Category: observe.ErrorHTTPProtocol, Phase: observe.PhaseTTFBWait, Message: "invalid redirect location"}
			break
		}
		next = u.ResolveReference(next)
		if next.Scheme != "http" && next.Scheme != "https" {
			last.Error = &observe.ErrorInfo{Category: observe.ErrorHTTPProtocol, Phase: observe.PhaseTTFBWait, Message: "invalid redirect location"}
			break
		}
		if !sameOrigin(u, next) && !spec.KeepAuthOnRedirect {
			stripSensitiveHeaders(headers, spec.Redactor)
		}
		var dropBody bool
		method, dropBody = redirectMethod(last.HTTP.Status, method)
		if dropBody {
			body = nil
			headers.Del("Content-Length")
			headers.Del("Content-Type")
			headers.Del("Transfer-Encoding")
		}
		redirects++
		p := last.ID
		parent = &p
		if sameOrigin(u, next) && reusable.session != nil && reusable.session.Alive() {
			reuseUnavailableReason = ""
		} else {
			if reusable.session != nil {
				if !reusable.session.Alive() {
					reuseUnavailableReason = "server_closed_connection"
				} else {
					reuseUnavailableReason = "origin_changed"
				}
				_ = reusable.session.Close()
			}
			reusable = reusableSession{}
		}
		u = next
	}

	if len(hops) == 0 {
		return observe.Sample{Index: index, Status: "failed", Hops: hops}, reusable
	}
	last := &hops[len(hops)-1]
	sample := observe.Sample{Index: index, Status: sampleStatus(*last), Hops: hops}
	if spec.ExpectStatus != nil && last.HTTP != nil {
		matched := spec.ExpectStatus.Match(last.HTTP.Status)
		sample.ExpectStatusMatched = &matched
		if !matched {
			last.Error = &observe.ErrorInfo{Category: observe.ErrorHTTPProtocol, Phase: observe.PhaseTTFBWait, Message: "response status did not match expectation"}
			sample.Status = "failed"
		}
	}
	return sample, reusable
}

func stripSensitiveHeaders(headers http.Header, redactor interface{ Header(string, string) string }) {
	if headers == nil {
		return
	}
	for name, values := range headers {
		for _, value := range values {
			if redactor.Header(name, value) != value {
				headers.Del(name)
				break
			}
		}
	}
}

func cloneURL(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	copy := *u
	return &copy
}

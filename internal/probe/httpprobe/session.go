// Package httpprobe performs HTTP exchanges over a connection established by
// the lower-level probes and records request, response, and body timings.
package httpprobe

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

var ErrConnectionGone = errors.New("connection closed by server")

const AllowedHeaders = "Server-Timing, Via, X-Cache, CF-Ray, Age, Content-Type, Content-Length, Server, Location, Alt-Svc, Content-Encoding"

type Exchange struct {
	Info       observe.HTTPInfo
	Reused     bool
	WriteStart int64
	WriteEnd   int64
	FirstByte  int64
	BodyEnd    int64
	Location   string
	Err        *observe.ErrorInfo
}

type Session interface {
	RoundTrip(ctx context.Context, req *http.Request, maxBody int64, ttfbTimeout time.Duration) *Exchange
	Alive() bool
	Protocol() string
	Close() error
}

func NewSession(clk *observe.Clock, conn net.Conn, alpn string, viaProxyAbsoluteForm *url.URL) (Session, error) {
	if clk == nil {
		clk = observe.NewClock()
	}
	if conn == nil {
		return nil, errors.New("HTTP connection is nil")
	}
	if alpn == "h2" {
		if viaProxyAbsoluteForm != nil {
			return nil, errors.New("HTTP/2 cannot use absolute-form proxy requests")
		}
		return newH2Session(clk, conn)
	}
	return newH1Session(clk, conn, viaProxyAbsoluteForm), nil
}

type timingEvents struct {
	mu         sync.Mutex
	writeStart int64
	writeEnd   int64
	firstByte  int64
	interim    int
	reused     bool
}

func (e *timingEvents) snapshot() (int64, int64, int64, int, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.writeStart, e.writeEnd, e.firstByte, e.interim, e.reused
}

func requestContext(ctx context.Context, req *http.Request) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = req.Context()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithCancel(ctx)
}

func makeTrace(clk *observe.Clock, events *timingEvents, timeout time.Duration, cancel context.CancelFunc, firstByteSeen, timedOut *atomic.Bool, hook PhaseHook) (*httptrace.ClientTrace, func()) {
	notify := func(calls ...func()) {
		if hook != nil {
			for _, c := range calls {
				c()
			}
		}
	}
	var timerMu sync.Mutex
	var timer *time.Timer
	stopTimer := func() {
		timerMu.Lock()
		if timer != nil {
			timer.Stop()
		}
		timerMu.Unlock()
	}
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			events.mu.Lock()
			first := events.writeStart == 0
			if first {
				events.writeStart = clk.Now()
			}
			at := events.writeStart
			events.reused = info.Reused
			events.mu.Unlock()
			if first {
				notify(func() { hook(observe.PhaseRequestWrite, true, at) })
			}
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			events.mu.Lock()
			first := events.writeEnd == 0
			events.writeEnd = clk.Now()
			at := events.writeEnd
			events.mu.Unlock()
			if first {
				notify(func() { hook(observe.PhaseRequestWrite, false, at) }, func() { hook(observe.PhaseTTFBWait, true, at) })
			}
			if timeout > 0 && info.Err == nil {
				timerMu.Lock()
				timer = time.AfterFunc(timeout, func() {
					if !firstByteSeen.Load() {
						timedOut.Store(true)
						cancel()
					}
				})
				timerMu.Unlock()
			}
		},
		GotFirstResponseByte: func() {
			firstByteSeen.Store(true)
			events.mu.Lock()
			first := events.firstByte == 0
			if first {
				events.firstByte = clk.Now()
			}
			at := events.firstByte
			events.mu.Unlock()
			stopTimer()
			if first {
				notify(func() { hook(observe.PhaseTTFBWait, false, at) }, func() { hook(observe.PhaseBodyDownload, true, at) })
			}
		},
		Got1xxResponse: func(int, textproto.MIMEHeader) error {
			events.mu.Lock()
			events.interim++
			events.mu.Unlock()
			return nil
		},
	}
	return trace, stopTimer
}

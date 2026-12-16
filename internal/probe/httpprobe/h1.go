package httpprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

type h1Session struct {
	clk       *observe.Clock
	conn      net.Conn
	transport *http.Transport
	dial      *oneShotDialer
	mu        sync.RWMutex
	alive     bool
	closed    bool
}

type oneShotDialer struct {
	mu   sync.Mutex
	conn net.Conn
	used bool
}

func newH1Session(clk *observe.Clock, conn net.Conn, proxy *url.URL) *h1Session {
	dial := &oneShotDialer{conn: conn}
	transport := &http.Transport{
		DisableCompression:  true,
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
		DialContext:         dial.DialContext,
		DialTLSContext:      dial.DialContext,
	}
	if proxy != nil {
		transport.Proxy = func(*http.Request) (*url.URL, error) { return proxy, nil }
	}
	return &h1Session{clk: clk, conn: conn, transport: transport, dial: dial, alive: true}
}

func (d *oneShotDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.used {
		return nil, ErrConnectionGone
	}
	d.used = true
	return d.conn, nil
}

func (s *h1Session) RoundTrip(ctx context.Context, req *http.Request, maxBody int64, ttfbTimeout time.Duration) *Exchange {
	ex := newExchange()
	if req == nil {
		ex.Err = &observe.ErrorInfo{Category: observe.ErrorHTTPProtocol, Phase: observe.PhaseRequestWrite, Message: "HTTP request is nil"}
		return ex
	}
	if !s.Alive() {
		ex.Err = connectionGoneError()
		return ex
	}
	requestCtx, cancel := requestContext(ctx, req)
	defer cancel()
	events := &timingEvents{}
	var firstByteSeen atomic.Bool
	var timedOut atomic.Bool
	trace, stopTimer := makeTrace(s.clk, events, ttfbTimeout, cancel, &firstByteSeen, &timedOut, hookFrom(ctx))
	defer stopTimer()
	request := req.WithContext(httptrace.WithClientTrace(requestCtx, trace))
	response, err := s.transport.RoundTrip(request)
	stopTimer()
	ex.WriteStart, ex.WriteEnd, ex.FirstByte, ex.Info.InterimResponses, ex.Reused = events.snapshot()
	if err != nil {
		if errors.Is(err, ErrConnectionGone) || !isTimeoutError(err) {
			s.setDead()
		}
		ex.Err = exchangeError(err, timedOut.Load(), requestCtx, ttfbPhase(ex.WriteEnd))
		return ex
	}
	defer response.Body.Close()
	ex.Info.Status = response.StatusCode
	ex.Info.StatusText = response.Status
	ex.Info.Protocol = response.Proto
	ex.Info.Headers = allowedResponseHeaders(response.Header)
	ex.Info.Location = response.Header.Get("Location")
	ex.Location = ex.Info.Location
	if response.Close {
		s.setDead()
	}
	ex.Info.ResponseBytes, ex.Info.Truncated, ex.BodyEnd, err = consumeBody(response, maxBody, s.clk)
	if err != nil {
		ex.Err = exchangeError(err, false, requestCtx, observe.PhaseBodyDownload)
		if !isTimeoutError(err) {
			s.setDead()
		}
	}
	return ex
}

func (s *h1Session) Alive() bool      { s.mu.RLock(); defer s.mu.RUnlock(); return s.alive && !s.closed }
func (s *h1Session) Protocol() string { return "HTTP/1.1" }
func (s *h1Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.alive = false
	s.mu.Unlock()
	s.transport.CloseIdleConnections()
	return s.conn.Close()
}
func (s *h1Session) setDead() { s.mu.Lock(); s.alive = false; s.mu.Unlock() }

func newExchange() *Exchange { return &Exchange{Info: observe.HTTPInfo{Headers: map[string]string{}}} }
func connectionGoneError() *observe.ErrorInfo {
	return &observe.ErrorInfo{Category: observe.ErrorHTTPProtocol, Phase: observe.PhaseRequestWrite, Message: ErrConnectionGone.Error()}
}
func exchangeError(err error, ttfbExpired bool, ctx context.Context, phase observe.Phase) *observe.ErrorInfo {
	category := observe.ErrorHTTPProtocol
	message := err.Error()
	var alert tls.AlertError
	if errors.As(err, &alert) || strings.Contains(message, "remote error: tls:") {
		category = observe.ErrorTLSHandshake
		phase = observe.PhaseTLS
	}
	if errors.Is(err, ErrConnectionGone) {
		message = ErrConnectionGone.Error()
	}
	if ttfbExpired {
		category = observe.ErrorHTTPTimeout
		phase = observe.PhaseTTFBWait
		message = "HTTP first-byte timeout"
	} else if isTimeoutError(err) {
		category = observe.ErrorHTTPTimeout
	} else if ctx != nil && ctx.Err() != nil {
		category = observe.ErrorCancelled
	}
	return &observe.ErrorInfo{Category: category, Phase: phase, Message: message}
}
func ttfbPhase(writeEnd int64) observe.Phase {
	if writeEnd == 0 {
		return observe.PhaseRequestWrite
	}
	return observe.PhaseTTFBWait
}
func isTimeoutError(err error) bool { var n net.Error; return errors.As(err, &n) && n.Timeout() }
func allowedResponseHeaders(headers http.Header) map[string]string {
	allowed := make(map[string]struct{})
	for _, name := range strings.Split(AllowedHeaders, ",") {
		allowed[http.CanonicalHeaderKey(strings.TrimSpace(name))] = struct{}{}
	}
	result := make(map[string]string)
	for key, values := range headers {
		canonical := http.CanonicalHeaderKey(key)
		if _, ok := allowed[canonical]; ok {
			result[canonical] = strings.Join(values, ", ")
		}
	}
	return result
}

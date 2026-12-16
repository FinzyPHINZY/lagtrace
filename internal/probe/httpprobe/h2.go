package httpprobe

import (
	"context"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"golang.org/x/net/http2"
)

type h2Session struct {
	clk      *observe.Clock
	conn     net.Conn
	client   *http2.ClientConn
	mu       sync.RWMutex
	closed   bool
	requests atomic.Uint64
}

func newH2Session(clk *observe.Clock, conn net.Conn) (Session, error) {
	transport := &http2.Transport{DisableCompression: true}
	client, err := transport.NewClientConn(conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &h2Session{clk: clk, conn: conn, client: client}, nil
}

func (s *h2Session) RoundTrip(ctx context.Context, req *http.Request, maxBody int64, ttfbTimeout time.Duration) *Exchange {
	ex := newExchange()
	if req == nil {
		ex.Err = &observe.ErrorInfo{Category: observe.ErrorHTTPProtocol, Phase: observe.PhaseRequestWrite, Message: "HTTP request is nil"}
		return ex
	}
	if !s.Alive() {
		ex.Err = &observe.ErrorInfo{Category: observe.ErrorHTTPProtocol, Phase: observe.PhaseRequestWrite, Message: "HTTP/2 connection is not available"}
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
	ex.Reused = s.requests.Add(1) > 1
	response, err := s.client.RoundTrip(request)
	stopTimer()
	writeStart, writeEnd, firstByte, interim, traceReused := events.snapshot()
	ex.WriteStart, ex.WriteEnd, ex.FirstByte, ex.Info.InterimResponses = writeStart, writeEnd, firstByte, interim
	ex.Reused = ex.Reused || traceReused
	if err != nil {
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
	ex.Info.ResponseBytes, ex.Info.Truncated, ex.BodyEnd, err = consumeBody(response, maxBody, s.clk)
	if err != nil {
		ex.Err = exchangeError(err, false, requestCtx, observe.PhaseBodyDownload)
	}
	return ex
}

func (s *h2Session) Alive() bool {
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	return !closed && s.client.CanTakeNewRequest()
}
func (s *h2Session) Protocol() string { return "HTTP/2" }
func (s *h2Session) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	return s.client.Close()
}

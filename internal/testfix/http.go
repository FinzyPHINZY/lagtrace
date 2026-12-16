package testfix

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

type TLSMode int

const (
	PlainHTTP TLSMode = iota
	TLSH1
	TLSH2
)

type HTTPOptions struct {
	HeaderDelay, BodyDripInterval                        time.Duration
	BodyBytes, Status                                    int
	Headers                                              map[string]string
	Interim                                              []int
	CloseAfterResponse, ResetBeforeHeaders, InfiniteBody bool
	Redirects                                            map[string]string
	RedirectStatus                                       int
	StatusSequence, ResetRequests                        []int
	ResetFirstN                                          int
	TLSHandshakeDelay                                    time.Duration
	GzipBody                                             bool
	Cert                                                 *tls.Certificate
	ClientCAs                                            *x509.CertPool
}

type RecordedRequest struct {
	Method, Path         string
	Header               http.Header
	Proto, ConnLocalAddr string
	ContentLength        int64
}

type HTTPServer struct {
	server   *httptest.Server
	mu       sync.Mutex
	requests []RecordedRequest
	snis     []string
	conns    int
}

type connKey struct{}

func NewHTTPServer(t *testing.T, opts HTTPOptions, mode TLSMode) *HTTPServer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := new(HTTPServer)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, opts) }))
	s.server = ts
	t.Cleanup(func() {
		cancel()
		ts.CloseClientConnections()
		ts.Close()
	})
	ts.Config.BaseContext = func(net.Listener) context.Context { return ctx }
	ts.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		s.mu.Lock()
		s.conns++
		s.mu.Unlock()
		return context.WithValue(ctx, connKey{}, c)
	}
	switch mode {
	case PlainHTTP:
		ts.Start()
	case TLSH1, TLSH2:
		ts.EnableHTTP2 = mode == TLSH2
		ts.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			s.mu.Lock()
			s.snis = append(s.snis, hello.ServerName)
			s.mu.Unlock()
			if !wait(hello.Context(), opts.TLSHandshakeDelay) {
				return nil, hello.Context().Err()
			}
			return nil, nil
		}}
		if opts.Cert != nil {
			ts.TLS.Certificates = []tls.Certificate{*opts.Cert}
		} else {
			ts.TLS.Certificates = []tls.Certificate{NewCA(t).Issue(CertValid)}
		}
		if opts.ClientCAs != nil {
			ts.TLS.ClientAuth = tls.RequireAndVerifyClientCert
			ts.TLS.ClientCAs = opts.ClientCAs
		}
		ts.StartTLS()
	default:
		t.Fatalf("unknown TLS mode %d", mode)
	}
	return s
}

func wait(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *HTTPServer) URL() string          { return s.server.URL }
func (s *HTTPServer) Addr() netip.AddrPort { return s.server.Listener.Addr().(*net.TCPAddr).AddrPort() }
func (s *HTTPServer) Conns() int           { s.mu.Lock(); defer s.mu.Unlock(); return s.conns }
func (s *HTTPServer) SNIs() []string       { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.snis) }
func (s *HTTPServer) Requests() []RecordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	got := slices.Clone(s.requests)
	for i := range got {
		got[i].Header = got[i].Header.Clone()
	}
	return got
}

func (s *HTTPServer) serve(w http.ResponseWriter, r *http.Request, opts HTTPOptions) {
	conn := r.Context().Value(connKey{}).(net.Conn)
	headers := r.Header.Clone()
	headers.Set("Host", r.Host)
	s.mu.Lock()
	s.requests = append(s.requests, RecordedRequest{Method: r.Method, Path: r.URL.Path, Header: headers, Proto: r.Proto, ConnLocalAddr: conn.LocalAddr().String(), ContentLength: r.ContentLength})
	index := len(s.requests)
	s.mu.Unlock()
	if opts.ResetBeforeHeaders || index <= opts.ResetFirstN || slices.Contains(opts.ResetRequests, index) {
		raw := conn
		if c, ok := conn.(*tls.Conn); ok {
			raw = c.NetConn()
		}
		if c, ok := raw.(*net.TCPConn); ok {
			_ = c.SetLinger(0)
		}
		_ = raw.Close()
		return
	}
	if !wait(r.Context(), opts.HeaderDelay) {
		return
	}
	for key, value := range opts.Headers {
		w.Header().Set(key, value)
	}
	for _, code := range opts.Interim {
		w.WriteHeader(code)
	}
	if opts.CloseAfterResponse {
		w.Header().Set("Connection", "close")
	}
	status := opts.Status
	if index <= len(opts.StatusSequence) {
		status = opts.StatusSequence[index-1]
	}
	if loc, ok := opts.Redirects[r.URL.Path]; ok {
		w.Header().Set("Location", loc)
		status = opts.RedirectStatus
		if status == 0 {
			status = http.StatusFound
		}
	}
	if status == 0 {
		status = http.StatusOK
	}
	if opts.GzipBody {
		w.Header().Set("Content-Encoding", "gzip")
	}
	w.WriteHeader(status)
	if r.Method == http.MethodHead || status == http.StatusNoContent || status == http.StatusNotModified {
		return
	}
	var out io.Writer = w
	var gz *gzip.Writer
	if opts.GzipBody {
		gz = gzip.NewWriter(w)
		defer gz.Close()
		out = gz
	}
	var chunk [4096]byte
	for left := opts.BodyBytes; (left > 0 || opts.InfiniteBody) && r.Context().Err() == nil; {
		n := len(chunk)
		if opts.BodyDripInterval > 0 {
			n = 1
		}
		if !opts.InfiniteBody {
			n = min(left, n)
			left -= n
		}
		if _, err := out.Write(chunk[:n]); err != nil {
			return
		}
		if opts.BodyDripInterval > 0 || opts.InfiniteBody {
			if gz != nil && gz.Flush() != nil {
				return
			}
			if http.NewResponseController(w).Flush() != nil {
				return
			}
			if (left > 0 || opts.InfiniteBody) && !wait(r.Context(), opts.BodyDripInterval) {
				return
			}
		}
	}
}

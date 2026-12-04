package testfix

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type Proxy struct {
	url      string
	mu       sync.Mutex
	connects []string
}

func NewConnectProxy(t *testing.T, requireAuth string) *Proxy {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Proxy{url: "http://" + listener.Addr().String()}
	done := make(chan struct{})
	go func() {
		var clients sync.WaitGroup
		defer close(done)
		defer clients.Wait()
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			clients.Add(1)
			go func() {
				defer clients.Done()
				defer client.Close()
				stop := context.AfterFunc(ctx, func() { _ = client.Close() })
				defer stop()
				p.handle(ctx, client, requireAuth)
			}()
		}
	}()
	t.Cleanup(func() { cancel(); _ = listener.Close(); <-done })
	return p
}

func (p *Proxy) URL() string { return p.url }
func (p *Proxy) Connects() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.connects...)
}

func (p *Proxy) handle(ctx context.Context, client net.Conn, auth string) {
	reader := bufio.NewReader(client)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}
	defer req.Body.Close()
	if req.Method != http.MethodConnect {
		io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
		return
	}
	p.mu.Lock()
	p.connects = append(p.connects, req.Host)
	p.mu.Unlock()
	if auth != "" && req.Header.Get("Proxy-Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)) {
		io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"fixture\"\r\nContent-Length: 0\r\n\r\n")
		return
	}
	host, port, err := net.SplitHostPort(req.Host)
	if err != nil {
		io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if _, err = strconv.ParseUint(port, 10, 16); err != nil {
		io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	const connected = "HTTP/1.1 200 Connection Established\r\n\r\n"
	// Reserved test names exercise just the CONNECT exchange, without DNS.
	if strings.HasSuffix(strings.ToLower(strings.TrimSuffix(host, ".")), ".test") {
		io.WriteString(client, connected)
		return
	}
	if strings.EqualFold(host, "localhost") {
		host = "127.0.0.1"
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		return
	}
	d := net.Dialer{Timeout: 2 * time.Second}
	upstream, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer upstream.Close()
	stop := context.AfterFunc(ctx, func() { _ = upstream.Close() })
	defer stop()
	if _, err = io.WriteString(client, connected); err != nil {
		return
	}
	uploaded := make(chan struct{})
	go func() {
		defer close(uploaded)
		_, _ = io.Copy(upstream, reader)
		_ = upstream.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(client, upstream)
	_ = client.Close()
	_ = upstream.Close()
	<-uploaded
}

package proxyprobe

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func Connect(ctx context.Context, conn net.Conn, proxy *url.URL, hostport string) (net.Conn, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if conn == nil {
		return nil, 0, fmt.Errorf("proxy connection is nil")
	}
	if proxy == nil {
		return nil, 0, fmt.Errorf("proxy URL is nil")
	}
	if !strings.EqualFold(proxy.Scheme, "http") {
		return nil, 0, fmt.Errorf("only http:// proxy URLs are supported in this release")
	}
	if strings.ContainsAny(hostport, "\r\n") {
		return nil, 0, fmt.Errorf("invalid CONNECT destination")
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil || host == "" || strings.ContainsAny(hostport, " \t") {
		return nil, 0, fmt.Errorf("invalid CONNECT destination")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 {
		return nil, 0, fmt.Errorf("invalid CONNECT destination")
	}
	if ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}

	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()); close(finished) })
	defer func() {
		if !stop() {
			<-finished
		}
		_ = conn.SetDeadline(time.Time{})
	}()
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", hostport, hostport); err != nil {
		return nil, 0, err
	}
	if proxy.User != nil {
		password, _ := proxy.User.Password()
		credentials := proxy.User.Username() + ":" + password
		if _, err := fmt.Fprintf(conn, "Proxy-Authorization: Basic %s\r\n", base64.StdEncoding.EncodeToString([]byte(credentials))); err != nil {
			return nil, 0, err
		}
	}
	if _, err := fmt.Fprint(conn, "\r\n"); err != nil {
		return nil, 0, err
	}
	// A one-byte buffer prevents read-ahead past the CONNECT headers, so bytes
	// belonging to the tunneled TLS stream remain available on conn.
	reader := bufio.NewReaderSize(conn, 1)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, response.StatusCode, fmt.Errorf("proxy CONNECT failed: %d", response.StatusCode)
	}
	if reader.Buffered() != 0 {
		return &bufferedConn{Conn: conn, reader: reader}, response.StatusCode, nil
	}
	return conn, response.StatusCode, nil
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.reader.Buffered() > 0 {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

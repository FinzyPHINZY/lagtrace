package testfix

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func TestHTTP(t *testing.T) {
	const delay = 200 * time.Millisecond
	s := NewHTTPServer(t, HTTPOptions{
		HeaderDelay: delay, StatusSequence: []int{201}, BodyBytes: 32768, GzipBody: true,
		Interim: []int{103}, Headers: map[string]string{"X-Result": "yes"}, CloseAfterResponse: true,
	}, PlainHTTP)
	req, err := http.NewRequest(http.MethodGet, s.URL()+"/one?a=b", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Input", "hello")
	var interim []int
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error {
		interim = append(interim, code)
		return nil
	}}
	client := &http.Client{Transport: &http.Transport{}, Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	start := time.Now()
	resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if elapsed := time.Since(start); elapsed < delay {
		t.Fatalf("headers after %s, want >= %s", elapsed, delay)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(interim, []int{103}) || resp.StatusCode != 201 || resp.Header.Get("X-Result") != "yes" || !resp.Close || !resp.Uncompressed || len(body) != 32768 {
		t.Fatalf("interim %v, final %d, headers %v, close %t, uncompressed %t, body %d", interim, resp.StatusCode, resp.Header, resp.Close, resp.Uncompressed, len(body))
	}
	got := s.Requests()
	if len(got) != 1 || got[0].Method != "GET" || got[0].Path != "/one" || got[0].Proto != "HTTP/1.1" || got[0].Header.Get("X-Input") != "hello" || got[0].Header.Get("Host") != req.Host || got[0].ConnLocalAddr != s.Addr().String() || s.Conns() != 1 {
		t.Fatalf("requests %+v, connections %d", got, s.Conns())
	}
}

func TestCertificateKinds(t *testing.T) {
	ca := NewCA(t)
	for _, kind := range []CertKind{CertValid, CertExpired, CertNotYetValid, CertWrongHost, CertSelfSigned, CertUntrustedChain} {
		cert := ca.Issue(kind, "localhost")
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		_, err = leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: "localhost"})
		switch kind {
		case CertValid:
			if err != nil {
				t.Error(err)
			}
		case CertExpired:
			var invalid x509.CertificateInvalidError
			if !errors.As(err, &invalid) || invalid.Reason != x509.Expired || !leaf.NotAfter.Before(time.Now()) {
				t.Errorf("kind %d validity %s..%s, verify error %v", kind, leaf.NotBefore, leaf.NotAfter, err)
			}
		case CertNotYetValid:
			if err == nil || !leaf.NotBefore.After(time.Now()) {
				t.Errorf("future certificate valid from %s, verify error %v", leaf.NotBefore, err)
			}
		case CertWrongHost:
			var wrong x509.HostnameError
			if !errors.As(err, &wrong) || !slices.Contains(leaf.DNSNames, "other.test") {
				t.Errorf("wrong-host result %v", err)
			}
		case CertSelfSigned, CertUntrustedChain:
			var unknown x509.UnknownAuthorityError
			if !errors.As(err, &unknown) || (kind == CertSelfSigned) != (len(cert.Certificate) == 1) {
				t.Errorf("kind %d chain length %d, error %v", kind, len(cert.Certificate), err)
			}
		}
	}
}

func TestTLSAndClientCertificate(t *testing.T) {
	ca := NewCA(t)
	cert := ca.Issue(CertValid, "api.test")
	s := NewHTTPServer(t, HTTPOptions{Cert: &cert, ClientCAs: ca.Pool(), TLSHandshakeDelay: 20 * time.Millisecond}, TLSH2)
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{
		RootCAs: ca.Pool(), ServerName: "api.test", Certificates: []tls.Certificate{ca.ClientCert()},
	}}
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	start := time.Now()
	resp, err := client.Get(s.URL())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 2 || time.Since(start) < 20*time.Millisecond || !slices.Equal(s.SNIs(), []string{"api.test"}) {
		t.Fatalf("protocol %s, SNI %v", resp.Proto, s.SNIs())
	}
}

func TestDNS(t *testing.T) {
	s := NewDNSServer(t, map[string]DNSAnswer{"host.test": {A: []string{"127.0.0.7"}, Truncate: true}})
	c, err := net.DialTimeout("udp4", s.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	// One IN A question for host.test, transaction ID 0x1234.
	query := []byte("\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04host\x04test\x00\x00\x01\x00\x01")
	if _, err = c.Write(query); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 512)
	n, err := c.Read(reply)
	if err != nil {
		t.Fatal(err)
	}
	if n < 12 || binary.BigEndian.Uint16(reply) != 0x1234 || reply[2]&0x02 == 0 {
		t.Fatalf("want truncated DNS reply, got %x", reply[:n])
	}
	// Go's resolver must retry the truncated answer over TCP to find the address.
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, s.Addr())
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := resolver.LookupIP(ctx, "ip4", "host.test.")
	if err != nil || len(got) != 1 || got[0].String() != "127.0.0.7" {
		t.Fatalf("lookup %v, %v", got, err)
	}
}

func TestConnectProxy(t *testing.T) {
	proxy := NewConnectProxy(t, "user:pw")
	for _, tc := range []struct {
		auth string
		code int
	}{{"", 407}, {"Proxy-Authorization: Basic dXNlcjpwdw==\r\n", 200}} {
		c, err := net.DialTimeout("tcp", strings.TrimPrefix(proxy.URL(), "http://"), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err = c.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err = fmt.Fprintf(c, "CONNECT h.test:443 HTTP/1.1\r\nHost: h.test:443\r\n%s\r\n", tc.auth); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		_ = resp.Body.Close()
		if resp.StatusCode != tc.code {
			t.Errorf("CONNECT status %d, want %d", resp.StatusCode, tc.code)
		}
	}
	if got := proxy.Connects(); !slices.Contains(got, "h.test:443") {
		t.Fatalf("CONNECT targets %v", got)
	}
}

func TestConnectProxyTunnel(t *testing.T) {
	ca := NewCA(t)
	cert := ca.Issue(CertValid, "127.0.0.1")
	target := NewHTTPServer(t, HTTPOptions{Cert: &cert, Status: 202}, TLSH1)
	p := NewConnectProxy(t, "")
	proxyURL, err := url.Parse(p.URL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: ca.Pool()}}, Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Get(target.URL())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 202 || resp.ProtoMajor != 1 || !slices.Equal(p.Connects(), []string{target.Addr().String()}) {
		t.Fatalf("proxy result %s %d, CONNECTs %v", resp.Proto, resp.StatusCode, p.Connects())
	}
}

func TestBlackhole(t *testing.T) {
	addr := BlackholeAddr(t)
	c, err := net.DialTimeout("tcp", addr.String(), 150*time.Millisecond)
	if c != nil {
		c.Close()
	}
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("dial %s: %v", addr, err)
	}
}

func TestRefusedAddr(t *testing.T) {
	addr := RefusedAddr(t)
	c, err := net.DialTimeout("tcp4", addr.String(), 5*time.Second)
	if c != nil {
		_ = c.Close()
	}
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "refused") {
		t.Fatalf("dial %s: %v, want connection refused", addr, err)
	}
	for range 200 {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		if l.Addr().String() == addr.String() {
			t.Fatalf("a new listener was given the held port %s", addr)
		}
	}
}

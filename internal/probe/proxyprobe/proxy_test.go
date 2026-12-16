package proxyprobe

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func TestSelectFromEnv(t *testing.T) {
	config := Config{Env: mapEnv(map[string]string{"HTTPS_PROXY": "http://p:3128"})}
	httpsTarget := mustURL(t, "https://api.test/")
	got, err := Select(config, httpsTarget)
	if err != nil || got == nil || got.Host != "p:3128" {
		t.Fatalf("https proxy = %v, %v", got, err)
	}
	httpTarget := mustURL(t, "http://api.test/")
	got, err = Select(config, httpTarget)
	if err != nil || got != nil {
		t.Fatalf("http target proxy = %v, %v, want direct", got, err)
	}
}

func TestNoProxyBypass(t *testing.T) {
	config := Config{Env: mapEnv(map[string]string{"HTTPS_PROXY": "http://p:3128", "NO_PROXY": ".internal"})}
	got, err := Select(config, mustURL(t, "https://api.internal/"))
	if err != nil || got != nil {
		t.Fatalf("proxy = %v, %v, want direct", got, err)
	}
}

func TestFlagOverridesEnv(t *testing.T) {
	config := Config{Proxy: "http://flag-proxy:8080", Env: mapEnv(map[string]string{"HTTPS_PROXY": "http://env-proxy:3128"})}
	got, err := Select(config, mustURL(t, "https://api.test/"))
	if err != nil || got == nil || got.Host != "flag-proxy:8080" {
		t.Fatalf("proxy = %v, %v", got, err)
	}
}

func TestSocksRejected(t *testing.T) {
	for _, proxy := range []string{"socks5://127.0.0.1:1080"} {
		if _, err := Select(Config{Proxy: proxy}, mustURL(t, "https://api.test/")); err == nil || err.Error() != "SOCKS proxies are not supported in this release" {
			t.Errorf("Select(%q) error = %v", proxy, err)
		}
	}
}

func TestConnectOK(t *testing.T) {
	proxy := testfix.NewConnectProxy(t, "")
	conn := dialProxy(t, proxy.URL())
	proxyURL := mustURL(t, proxy.URL())
	tunnel, status, err := Connect(context.Background(), conn, proxyURL, "h.test:443")
	if err != nil || status != 200 {
		t.Fatalf("Connect = %d, %v", status, err)
	}
	_ = tunnel.Close()
	if got := proxy.Connects(); len(got) != 1 || got[0] != "h.test:443" {
		t.Fatalf("CONNECT destinations = %v", got)
	}
}

func TestConnectAuth(t *testing.T) {
	proxy := testfix.NewConnectProxy(t, "user:pw")
	proxyURL := mustURL(t, proxy.URL())
	proxyURL.User = url.UserPassword("user", "pw")
	conn := dialProxy(t, proxy.URL())
	tunnel, status, err := Connect(context.Background(), conn, proxyURL, "h.test:443")
	if err != nil || status != 200 {
		t.Fatalf("authenticated Connect = %d, %v", status, err)
	}
	_ = tunnel.Close()
	conn = dialProxy(t, proxy.URL())
	tunnel, status, err = Connect(context.Background(), conn, mustURL(t, proxy.URL()), "h.test:443")
	if status != 407 || err == nil || err.Error() != "proxy CONNECT failed: 407" {
		t.Fatalf("unauthenticated Connect = %d, %v", status, err)
	}
	if tunnel != nil {
		t.Error("unauthenticated CONNECT returned a tunnel")
	}
}

func TestConnectPreservesTunnelBytes(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		peer, err := listener.Accept()
		if err != nil {
			return
		}
		defer peer.Close()
		reader := bufio.NewReader(peer)
		request, err := http.ReadRequest(reader)
		if err != nil {
			return
		}
		_ = request.Body.Close()
		_, _ = io.WriteString(peer, "HTTP/1.1 200 Connection Established\r\n\r\nhello")
	}()
	proxyURL := mustURL(t, "http://"+listener.Addr().String())
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	tunnel, status, err := Connect(context.Background(), conn, proxyURL, "h.test:443")
	if err != nil || status != 200 {
		t.Fatalf("Connect = %d, %v", status, err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(tunnel, got); err != nil || string(got) != "hello" {
		t.Fatalf("tunnel bytes = %q, %v", got, err)
	}
}

func mapEnv(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}
func mustURL(t *testing.T, value string) *url.URL {
	t.Helper()
	u, err := url.Parse(value)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
func dialProxy(t *testing.T, proxyURL string) net.Conn {
	t.Helper()
	u := mustURL(t, proxyURL)
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

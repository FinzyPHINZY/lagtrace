package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func tlsTest(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	setDefaultFlagEnv(t)
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"} {
		t.Setenv(key, "")
	}
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("test", &out, &errOut)
	cmd.SetArgs(append([]string{"tls"}, args...))
	code := execute(cmd)
	return code, out.String(), errOut.String()
}

func tlsServer(t *testing.T, kind testfix.CertKind) (string, string) {
	t.Helper()
	ca := testfix.NewCA(t)
	cert := ca.Issue(kind)
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert}, testfix.TLSH2)
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, ca.PEM(), 0600); err != nil {
		t.Fatal(err)
	}
	return server.Addr().String(), path
}

func TestParseTLSTarget(t *testing.T) {
	for raw, want := range map[string]struct {
		host string
		port uint16
	}{
		"example.com": {"example.com", 443}, "example.com:8443": {"example.com", 8443}, "https://example.com/path?q=1": {"example.com", 443}, "https://example.com:8443": {"example.com", 8443},
		"192.0.2.1": {"192.0.2.1", 443}, "192.0.2.1:993": {"192.0.2.1", 993}, "[2001:db8::1]:8443": {"2001:db8::1", 8443}, "[2001:db8::1]": {"2001:db8::1", 443}, "2001:db8::1": {"2001:db8::1", 443},
		"bücher.example": {"xn--bcher-kva.example", 443}, "my_host.example": {"my_host.example", 443}, "HTTPS://example.com": {"example.com", 443},
	} {
		host, port, err := ParseTLSTarget(raw)
		if err != nil || host != want.host || port != want.port {
			t.Errorf("%q = %q %d %v, want %q %d", raw, host, port, err, want.host, want.port)
		}
	}
	for _, raw := range []string{"", ":443", "example.com:", "example.com:0", "example.com:70000", "example.com:https", "http://example.com", "ftp://example.com", "https://", "exa mple.com", "example.com/path", "[example.com]:443", "user:pw-canary@example.com", "a\x1b[2Jb"} {
		_, _, err := ParseTLSTarget(raw)
		if err == nil {
			t.Errorf("%q was accepted", raw)
		} else if strings.Contains(err.Error(), "pw-canary") || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%q: unsafe error %q", raw, err)
		}
	}
}

func TestTLSCommandExitCodes(t *testing.T) {
	good, goodCA := tlsServer(t, testfix.CertValid)
	bad, badCA := tlsServer(t, testfix.CertWrongHost)
	for _, tc := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"trusted", []string{"--cacert", goodCA, good}, 0, "→ trusted · TLS 1.3 · h2"},
		{"url", []string{"--cacert", goodCA, "https://" + good + "/x"}, 0, "→ trusted"},
		{"wrong host", []string{"--cacert", badCA, bad}, 1, "not trusted (hostname mismatch)"},
		{"wrong host insecure", []string{"--cacert", badCA, "--insecure", bad}, 0, "!! TLS verification disabled"},
		{"unknown authority", []string{good}, 1, "not trusted ("},
		{"sni", []string{"--cacert", badCA, "--sni", "other.test", bad}, 0, "→ trusted"},
		{"connect-to", []string{"--cacert", goodCA, "--connect-to", good, "localhost"}, 0, "localhost:443 → trusted"},
	} {
		code, out, stderr := tlsTest(t, tc.args...)
		if code != tc.code || !strings.Contains(out, tc.want) || stderr != "" {
			t.Errorf("%s: code %d stderr %q output\n%s", tc.name, code, stderr, out)
		}
	}
}

func TestTLSCommandInvalidInput(t *testing.T) {
	for _, args := range [][]string{{}, {"a", "b"}, {"--ipv4", "--ipv6", "example.com"}, {"--timeout", "0s", "example.com"}, {"--cert", "x", "example.com"}, {"--connect-to", "nope", "example.com"}, {"--cacert", "/missing", "example.com"}, {"http://example.com"}, {"--format", "xml", "example.com"}} {
		if code, out, stderr := tlsTest(t, args...); code != 2 || stderr == "" || out != "" {
			t.Errorf("args %v: code %d stderr %q output %q", args, code, stderr, out)
		}
	}
}

func TestTLSCommandOutputs(t *testing.T) {
	addr, ca := tlsServer(t, testfix.CertValid)
	code, out, _ := tlsTest(t, "--cacert", ca, "--format", "json", addr)
	var doc struct {
		Kind, Status, Target string
		Tool                 struct{ Version string }
		Findings             []any
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || code != 0 || doc.Kind != "tls" || doc.Status != "ok" || doc.Target != addr || doc.Tool.Version != "test" || doc.Findings == nil {
		t.Fatalf("code %d error %v doc %+v", code, err, doc)
	}
	path := filepath.Join(t.TempDir(), "report.txt")
	code, out, _ = tlsTest(t, "--cacert", ca, "-o", path, addr)
	contents, err := os.ReadFile(path)
	if code != 0 || out != "" || err != nil || !strings.Contains(string(contents), "Certificate") {
		t.Fatalf("code %d output %q error %v file %q", code, out, err, contents)
	}
	if _, out, _ = tlsTest(t, "--cacert", ca, "-q", addr); strings.Contains(out, "TCP connect") || !strings.Contains(out, "→ trusted") {
		t.Fatalf("quiet output %q", out)
	}
}

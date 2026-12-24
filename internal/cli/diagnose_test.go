package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func diagnoseTest(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	setDefaultFlagEnv(t)
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(key, "")
	}
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("test", &out, &errOut)
	cmd.SetArgs(append([]string{"diagnose"}, args...))
	code := execute(cmd)
	return code, out.String(), errOut.String()
}

func TestFlagDefaults(t *testing.T) {
	cmd := newDiagnoseCmd("test")
	for name, want := range map[string]string{"method": "GET", "timeout": "30s", "connect-timeout": "10s", "tls-timeout": "10s", "dns-timeout": "5s", "ttfb-timeout": "0s", "samples": "1", "interval": "0s", "max-redirects": "10", "retries": "0", "max-body": "100MB"} {
		flag := cmd.Flags().Lookup(name)
		if flag == nil || flag.DefValue != want {
			t.Errorf("--%s: got %v, want %s", name, flag, want)
		}
	}
	for _, name := range []string{"header", "data", "data-file", "ipv4", "ipv6", "resolver", "connect-to", "sni", "cacert", "cert", "key", "insecure", "http1.1", "http2", "proxy", "no-proxy", "expect-status", "allow-unsafe", "keep-auth-on-redirect", "redact-param"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Errorf("missing --%s", name)
		}
	}
	for short, long := range map[string]string{"X": "method", "H": "header", "d": "data"} {
		if f := cmd.Flags().ShorthandLookup(short); f == nil || f.Name != long {
			t.Errorf("-%s does not resolve to --%s", short, long)
		}
	}
}

func TestHeaderFromEnv(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	t.Setenv("API_TOKEN", "s3cr3t-canary")
	code, out, stderr := diagnoseTest(t, "--format", "json", "-H", "Authorization: $env:API_TOKEN", server.URL())
	if code != 0 || strings.Contains(out, "s3cr3t-canary") || stderr != "" {
		t.Fatalf("code=%d stderr=%q output=%s", code, stderr, out)
	}
	requests := server.Requests()
	if len(requests) != 1 || requests[0].Header.Get("Authorization") != "s3cr3t-canary" {
		t.Fatalf("requests: %+v", requests)
	}
	code, _, stderr = diagnoseTest(t, "-H", "Authorization: $env:MISSING_LAGTRACE_TEST_TOKEN", server.URL())
	if code != 2 || !strings.Contains(stderr, "environment variable MISSING_LAGTRACE_TEST_TOKEN is not set") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestUnsafeMethodRejected(t *testing.T) {
	for _, args := range [][]string{{"-X", "POST"}, {"-d", "x"}} {
		code, _, stderr := diagnoseTest(t, append(args, "http://127.0.0.1/")...)
		if code != 2 || !strings.Contains(stderr, "method POST may change server state; pass --allow-unsafe to send it") {
			t.Fatalf("args=%v code=%d stderr=%q", args, code, stderr)
		}
	}
}

func TestConflictingFlags(t *testing.T) {
	for _, args := range [][]string{{"--http1.1", "--http2"}, {"--ipv4", "--ipv6"}, {"--samples", "0"}, {"--samples", "51"}, {"--retries", "6"}, {"--cert", "x"}} {
		code, _, stderr := diagnoseTest(t, append(args, "http://127.0.0.1/")...)
		if code != 2 || stderr == "" {
			t.Fatalf("args=%v code=%d stderr=%q", args, code, stderr)
		}
	}
}

func TestDiagnoseExitCodes(t *testing.T) {
	okServer := testfix.NewHTTPServer(t, testfix.HTTPOptions{Status: http.StatusOK, BodyBytes: 1}, testfix.PlainHTTP)
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Status: http.StatusServiceUnavailable, BodyBytes: 1}, testfix.PlainHTTP)
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"--format", "json", okServer.URL()}, 0},
		{[]string{"--format", "json", server.URL()}, 0},
		{[]string{"--format", "json", "--expect-status", "2xx", server.URL()}, 1},
		{[]string{"--format", "json", "--expect-status", "503", server.URL()}, 0},
	} {
		code, out, _ := diagnoseTest(t, tc.args...)
		if code != tc.want || !json.Valid([]byte(out)) {
			t.Fatalf("args=%v code=%d output=%q", tc.args, code, out)
		}
	}
}

func TestInterruptedExitCode(t *testing.T) {
	setDefaultFlagEnv(t)
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("test", &out, &errOut)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cmd.SetContext(ctx)
	cmd.SetArgs([]string{"diagnose", "--format", "json", "http://127.0.0.1:1/"})
	if code := execute(cmd); code != 130 || !json.Valid(out.Bytes()) {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestAssumedSchemeNotice(t *testing.T) {
	code, _, stderr := diagnoseTest(t, "--timeout", "20ms", "localhost")
	if code == 2 || !strings.Contains(stderr, "note: no scheme given, using https://localhost/") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestOutputFile(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	path := filepath.Join(t.TempDir(), "out.json")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := diagnoseTest(t, "--format", "json", "-o", path, server.URL())
	if code != 0 || out != "" || stderr != "" {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out, stderr)
	}
	data, err := os.ReadFile(path)
	if err != nil || !json.Valid(data) {
		t.Fatalf("file: %v %s", err, data)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("mode: %v %v", info, err)
		}
	}
}

func TestStdoutStderrSplit(t *testing.T) {
	code, out, stderr := diagnoseTest(t, "--format", "json", "--timeout", "20ms", "http://127.0.0.1:1/")
	if code != 1 || !json.Valid([]byte(out)) || strings.Contains(stderr, "{") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out, stderr)
	}
}

func TestColorAuto(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	for _, args := range [][]string{{}, {"--no-color"}} {
		code, out, _ := diagnoseTest(t, append(args, server.URL())...)
		if code != 0 || strings.Contains(out, "\x1b") {
			t.Fatalf("args=%v code=%d output=%q", args, code, out)
		}
	}
	t.Setenv("NO_COLOR", "1")
	var outBuf, errBuf bytes.Buffer
	cmd := NewRootCmd("test", &outBuf, &errBuf)
	cmd.SetArgs([]string{"diagnose", server.URL()})
	code := execute(cmd)
	out := outBuf.String()
	if code != 0 || strings.Contains(out, "\x1b") {
		t.Fatalf("NO_COLOR code=%d output=%q", code, out)
	}
}

func TestDiagnoseRecordsEnvironment(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	setDefaultFlagEnv(t)
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(key, "")
	}
	t.Setenv("ALL_PROXY", "http://user:hunter2@proxy.invalid:3128")
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("test", &out, &errOut)
	cmd.SetArgs([]string{"diagnose", "--format", "json", server.URL()})
	if code := execute(cmd); code != 0 {
		t.Fatalf("code=%d stderr=%s", code, errOut.String())
	}
	if strings.Contains(out.String(), "hunter2") {
		t.Fatal("proxy credentials leaked")
	}
	var doc struct {
		Run struct {
			Environment *struct {
				ProxyEnv []struct{ Name, Value string } `json:"proxy_env"`
				CASource string                         `json:"ca_source"`
				Hosts    *[]string                      `json:"hosts_entry"`
			} `json:"environment"`
		} `json:"run"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	env := doc.Run.Environment
	if env == nil || env.CASource != "system" || len(env.ProxyEnv) != 1 || env.ProxyEnv[0].Value != "http://proxy.invalid:3128" || env.Hosts == nil {
		t.Fatalf("environment %+v", env)
	}
}

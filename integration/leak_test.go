package integration

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/engine"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
	"go.uber.org/goleak"
)

func TestCanarySecretsNeverLeak(t *testing.T) {
	other := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1, Redirects: map[string]string{"/start": other.URL() + "/final"}}, testfix.PlainHTTP)
	u, err := url.Parse(server.URL())
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword("user", "s3cr3t-pw")
	u.Path = "/start"
	u.RawQuery = "token=s3cr3t-q"
	for _, format := range []string{"human", "json"} {
		for _, verbose := range []bool{false, true} {
			args := []string{"diagnose", "--format", format, "-H", "Authorization: s3cr3t-hdr"}
			if verbose {
				args = append(args, "--verbose")
			}
			args = append(args, u.String())
			cmd := binaryCommand(args...)
			output, _ := cmd.CombinedOutput()
			for _, secret := range []string{"s3cr3t-hdr", "s3cr3t-pw", "s3cr3t-q"} {
				if strings.Contains(string(output), secret) {
					t.Errorf("%s verbose=%v leaked %s: %s", format, verbose, secret, output)
				}
			}
			if format == "json" {
				var doc any
				if err := json.Unmarshal(output, &doc); err != nil {
					t.Fatalf("invalid JSON: %v\n%s", err, output)
				}
			}
		}
	}
	path := t.TempDir() + "/report.json"
	cmd := binaryCommand("diagnose", "--format", "json", "-o", path, u.String())
	output, _ := cmd.CombinedOutput()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"s3cr3t-pw", "s3cr3t-q"} {
		if strings.Contains(string(output), secret) || strings.Contains(string(data), secret) {
			t.Errorf("file output leaked %s", secret)
		}
	}

	tlsServer := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.TLSH1)
	tlsURL, err := url.Parse(tlsServer.URL())
	if err != nil {
		t.Fatal(err)
	}
	tlsURL.User = url.UserPassword("user", "s3cr3t-pw")
	tlsURL.RawQuery = "token=s3cr3t-q"
	proxy := testfix.NewConnectProxy(t, "user:s3cr3t-proxy")
	proxyURL := strings.Replace(proxy.URL(), "http://", "http://user:s3cr3t-proxy@", 1)
	for _, format := range []string{"human", "json"} {
		cmd := binaryCommand("diagnose", "--format", format, "--verbose", "--proxy", proxyURL, "-H", "Authorization: s3cr3t-hdr", tlsURL.String())
		output, _ := cmd.CombinedOutput()
		for _, secret := range []string{"s3cr3t-hdr", "s3cr3t-pw", "s3cr3t-q", "s3cr3t-proxy"} {
			if strings.Contains(string(output), secret) {
				t.Errorf("proxy/TLS %s leaked %s: %s", format, secret, output)
			}
		}
		if format == "json" && !json.Valid(output) {
			t.Fatalf("proxy/TLS invalid JSON: %s", output)
		}
	}
}

func TestNoGoroutineLeakRepeatedRuns(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	closing := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1, CloseAfterResponse: true}, testfix.PlainHTTP)
	u, err := url.Parse(server.URL())
	if err != nil {
		t.Fatal(err)
	}
	closingURL, err := url.Parse(closing.URL())
	if err != nil {
		t.Fatal(err)
	}
	baseline := fdCount()
	for i := 0; i < 1000; i++ {
		target := u
		if i%2 == 1 {
			target = closingURL
		}
		run := engine.Run(context.Background(), engine.RunSpec{Target: target, Timeout: time.Second, MaxBody: 1024})
		if run.Status != "ok" {
			t.Fatalf("run %d status %s", i, run.Status)
		}
	}
	if runtime.GOOS == "linux" {
		for i := 0; i < 20 && fdCount() > baseline+2; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if got := fdCount(); got > baseline+2 {
			t.Errorf("open fds grew from %d to %d", baseline, got)
		}
	}
	goleak.VerifyNone(t, goleak.IgnoreCurrent())
}

func fdCount() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	return len(entries)
}

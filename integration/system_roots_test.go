package integration

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestSystemRootLoadingIsNotMeasured(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SSL_CERT_FILE replaces the system roots only on Linux here")
	}
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid)
	dir := t.TempDir()
	small, large := filepath.Join(dir, "small.pem"), filepath.Join(dir, "large.pem")
	if err := os.WriteFile(small, ca.PEM(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(large, bytes.Repeat(ca.PEM(), 20000), 0600); err != nil {
		t.Fatal(err)
	}
	secure := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1, Cert: &cert}, testfix.TLSH1)
	plain := testfix.NewHTTPServer(t, testfix.HTTPOptions{Redirects: map[string]string{"/": secure.URL() + "/"}}, testfix.PlainHTTP)
	read := func(roots, target string) reportDoc {
		t.Helper()
		cmd := binaryCommand("diagnose", "--format", "json", target)
		cmd.Env = append(cmd.Env, "SSL_CERT_FILE="+roots, "SSL_CERT_DIR="+filepath.Join(dir, "none"))
		output, err := cmd.Output()
		if err != nil {
			t.Fatalf("diagnose: %v\n%s", err, output)
		}
		var doc reportDoc
		if err := json.Unmarshal(output, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	phase := func(doc reportDoc, name string) time.Duration {
		t.Helper()
		hops := doc.Samples[0].Hops
		ns := hops[len(hops)-1].Phases[name].DurationNS
		if ns == nil {
			t.Fatalf("%s unavailable", name)
		}
		return time.Duration(*ns)
	}
	for _, tc := range []struct{ name, target, phase string }{
		{"direct tls", secure.URL(), "tls"},
		{"direct total", secure.URL(), "total"},
		{"after redirect tls", plain.URL(), "tls"},
		{"after redirect total", plain.URL(), "total"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, slow := phase(read(small, tc.target), tc.phase), phase(read(large, tc.target), tc.phase)
			t.Logf("%s: small roots %s, large roots %s", tc.phase, base, slow)
			if slow > base+100*time.Millisecond {
				t.Errorf("%s includes loading the system roots: %s with few roots, %s with many", tc.phase, base, slow)
			}
		})
	}
}

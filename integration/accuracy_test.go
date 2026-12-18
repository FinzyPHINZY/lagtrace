package integration

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

type reportDoc struct {
	Run struct {
		Status string `json:"status"`
	} `json:"run"`
	Samples []struct {
		Hops []struct {
			Phases map[string]struct {
				DurationNS *int64 `json:"duration_ns"`
			} `json:"phases"`
			DNS             json.RawMessage `json:"dns"`
			ConnectAttempts json.RawMessage `json:"connect_attempts"`
		} `json:"hops"`
	} `json:"samples"`
}

func readReport(t *testing.T, args ...string) reportDoc {
	t.Helper()
	cmd := binaryCommand(append([]string{"diagnose", "--format", "json"}, args...)...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("diagnose: %v\n%s", err, output)
	}
	var doc reportDoc
	if err := json.Unmarshal(output, &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, output)
	}
	return doc
}

func assertPhaseRange(t *testing.T, doc reportDoc, phase string, min, max time.Duration) {
	t.Helper()
	if doc.Run.Status != "ok" {
		t.Fatalf("run status %q", doc.Run.Status)
	}
	for i, sample := range doc.Samples {
		if len(sample.Hops) == 0 {
			t.Fatalf("sample %d has no hops", i)
		}
		hop := sample.Hops[len(sample.Hops)-1]
		ns := hop.Phases[phase].DurationNS
		if ns == nil {
			t.Errorf("sample %d %s unavailable, want [%s,%s)", i, phase, min, max)
			continue
		}
		if *ns < min.Nanoseconds() || *ns >= max.Nanoseconds() {
			t.Errorf("sample %d %s = %s, want [%s,%s)\ndns: %s\nconnect attempts: %s", i, phase, time.Duration(*ns), min, max, hop.DNS, hop.ConnectAttempts)
		}
	}
}

func assertInjectedDelay(t *testing.T, docs []reportDoc, phase string, delay, tolerance time.Duration) {
	t.Helper()
	var values []time.Duration
	for _, doc := range docs {
		assertPhaseRange(t, doc, phase, delay, time.Minute)
		for _, sample := range doc.Samples {
			if ns := sample.Hops[len(sample.Hops)-1].Phases[phase].DurationNS; ns != nil {
				values = append(values, time.Duration(*ns))
			}
		}
	}
	if len(values) == 0 {
		t.Fatalf("no %s measurements", phase)
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	if median := values[len(values)/2]; median >= delay+tolerance {
		t.Errorf("median %s = %s, want under %s; all %v", phase, median, delay+tolerance, values)
	}
}

func TestInjectedTTFBAccuracy(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: 200 * time.Millisecond, BodyBytes: 1}, testfix.PlainHTTP)
	doc := readReport(t, "--samples", "10", server.URL())
	if len(doc.Samples) != 10 {
		t.Fatalf("samples = %d", len(doc.Samples))
	}
	assertInjectedDelay(t, []reportDoc{doc}, "ttfb_wait", 200*time.Millisecond, 30*time.Millisecond)
}

func TestInjectedDNSAccuracy(t *testing.T) {
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	dns := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"slow.test": {A: []string{"127.0.0.1"}, Delay: 150 * time.Millisecond}})
	u, err := url.Parse(server.URL())
	if err != nil {
		t.Fatal(err)
	}
	var docs []reportDoc
	for i := 0; i < 3; i++ {
		docs = append(docs, readReport(t, "--resolver", dns.Addr(), "--ipv4", fmt.Sprintf("http://slow.test:%s/", u.Port())))
	}
	assertInjectedDelay(t, docs, "dns", 150*time.Millisecond, 30*time.Millisecond)
}

func TestInjectedTLSAccuracy(t *testing.T) {
	ca := testfix.NewCA(t)
	cert := ca.Issue(testfix.CertValid)
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, ca.PEM(), 0600); err != nil {
		t.Fatal(err)
	}
	baseline := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1, Cert: &cert}, testfix.TLSH1)
	base := readReport(t, "--cacert", path, baseline.URL())
	handshake := base.Samples[0].Hops[0].Phases["tls"].DurationNS
	if handshake == nil {
		t.Fatal("baseline TLS phase unavailable")
	}
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{TLSHandshakeDelay: 150 * time.Millisecond, BodyBytes: 1, Cert: &cert}, testfix.TLSH1)
	doc := readReport(t, "--cacert", path, server.URL())
	max := 200*time.Millisecond + time.Duration(*handshake)
	assertPhaseRange(t, doc, "tls", 150*time.Millisecond, max)
}

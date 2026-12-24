package report

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

func TestHumanGoldens(t *testing.T) {
	for _, name := range []string{"success", "tls_failure", "multi_sample", "quiet", "non_tty", "environment_verbose"} {
		t.Run(name, func(t *testing.T) {
			run := testRun()
			opts := HumanOptions{Bars: true, Width: 80}
			switch name {
			case "tls_failure":
				run.Status = "failed"
				run.Samples[0].Status = "failed"
				h := &run.Samples[0].Hops[0]
				h.HTTP = nil
				h.TLS.VerifyError = &observe.VerifyError{Category: "hostname_mismatch", Detail: "wrong host"}
				h.Error = &observe.ErrorInfo{Category: observe.ErrorTLSVerify, Phase: observe.PhaseTLS, Message: "certificate name mismatch"}
				for _, p := range []observe.Phase{observe.PhaseRequestWrite, observe.PhaseTTFBWait, observe.PhaseBodyDownload} {
					h.Phases[p] = observe.Unavailable("obs_"+string(p), p, "tls_failed")
				}
			case "multi_sample":
				sample := run.Samples[0]
				sample.Index = 2
				run.Samples = append(run.Samples, sample)
				run.Aggregates[observe.PhaseTTFBWait] = observe.Aggregate{Count: 2, MinNS: i64(4_000_000), MedianNS: i64(5_000_000), MaxNS: i64(6_000_000)}
			case "quiet":
				opts.Quiet = true
				run.Findings = []observe.Finding{{Summary: "First-byte wait dominates", Severity: "warning", Confidence: "high", Next: []string{"Try more samples"}}}
			case "non_tty":
				opts.Bars = false
			case "environment_verbose":
				opts.Verbose = true
				run.Environment = testEnvironment()
			}
			var got bytes.Buffer
			if err := WriteHuman(&got, run, security.NewRedactor(nil, nil), opts); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", name+".human.golden")
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err := os.WriteFile(path, got.Bytes(), 0644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("human golden mismatch\n--- got ---\n%s\n--- want ---\n%s", got.String(), want)
			}
		})
	}
}

func TestUnavailablePhaseShowsDash(t *testing.T) {
	run := testRun()
	var output bytes.Buffer
	if err := WriteHuman(&output, run, nil, HumanOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "Proxy CONNECT") || !strings.Contains(output.String(), "—") || !strings.Contains(output.String(), "no_proxy") {
		t.Fatal(output.String())
	}
}

func TestDurationFormat(t *testing.T) {
	for ns, want := range map[int64]string{850_000: "850 µs", 12_400_000: "12 ms", 1_332_000_000: "1332 ms"} {
		if got := formatDuration(ns); got != want {
			t.Errorf("%d: got %s, want %s", ns, got, want)
		}
	}
}

func TestHostileStringsEscaped(t *testing.T) {
	run := testRun()
	h := &run.Samples[0].Hops[0]
	h.HTTP.Headers["Server"] = "evil\x1b[2J"
	h.TLS.Chain[0].Subject = "CN=a\r\nb"
	var output bytes.Buffer
	if err := WriteHuman(&output, run, nil, HumanOptions{Verbose: true, Color: false}); err != nil {
		t.Fatal(err)
	}
	got := output.String()
	if !strings.Contains(got, `evil\x1b[2J`) || !strings.Contains(got, `CN=a\r\nb`) || strings.ContainsAny(got, "\x1b\r") {
		t.Fatal(got)
	}
}

func TestInsecureBanner(t *testing.T) {
	run := testRun()
	run.Insecure = true
	var output bytes.Buffer
	if err := WriteHuman(&output, run, nil, HumanOptions{}); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(output.String(), "\n")
	if len(lines) < 2 || lines[1] != "!! TLS verification disabled (--insecure)" {
		t.Fatal(output.String())
	}
}

func TestNoColorHasNoANSI(t *testing.T) {
	var output bytes.Buffer
	if err := WriteHuman(&output, testRun(), nil, HumanOptions{Color: false, Bars: false}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), "\x1b") {
		t.Fatal(output.String())
	}
}

func TestHumanHeaderUsesMethod(t *testing.T) {
	run := testRun()
	run.Method = "HEAD"
	var output bytes.Buffer
	if err := WriteHuman(&output, run, nil, HumanOptions{Quiet: true}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(output.String(), "HEAD https://example.test/path → 200 OK") {
		t.Fatal(output.String())
	}
}

func TestWaterfallUsesOffset(t *testing.T) {
	total := observe.Measured("total", observe.PhaseTotal, 0, 100)
	a := observe.Measured("a", observe.PhaseDNS, 20, 50)
	b := observe.Measured("b", observe.PhaseTLS, 20, 40)
	if got := waterfall(a, total, 10); got != "  ███" {
		t.Fatalf("first bar: %q", got)
	}
	if got := waterfall(b, total, 10); got != "  ██" {
		t.Fatalf("overlap: %q", got)
	}
}

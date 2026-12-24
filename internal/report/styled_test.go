package report

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

func slowTTFBRun() *observe.Run {
	run := testRun()
	h := &run.Samples[0].Hops[0]
	ttfb := h.Phases[observe.PhaseTTFBWait]
	h.Phases[observe.PhaseTTFBWait] = observe.Measured(ttfb.ID, observe.PhaseTTFBWait, *ttfb.StartNS, *ttfb.StartNS+50_000_000)
	body := h.Phases[observe.PhaseBodyDownload]
	bodyStart := *ttfb.StartNS + 50_000_000
	h.Phases[observe.PhaseBodyDownload] = observe.Measured(body.ID, observe.PhaseBodyDownload, bodyStart, bodyStart+5_000_000)
	h.Phases[observe.PhaseTotal] = observe.Measured("obs_total", observe.PhaseTotal, 0, bodyStart+5_000_000)
	run.Findings = []observe.Finding{{RuleID: "ttfb.dominant", Severity: "warning", Confidence: "high", Summary: "Waiting for first byte dominates (69% of total)", Explanation: "The server took 50 ms after the request was sent.", Next: []string{"lagtrace diagnose --samples 5 https://example.test/path"}}}
	return run
}

func tlsFailureRun() *observe.Run {
	run := testRun()
	run.Status = "failed"
	run.Samples[0].Status = "failed"
	h := &run.Samples[0].Hops[0]
	h.HTTP = nil
	h.TLS.VerifyError = &observe.VerifyError{Category: "hostname_mismatch", Detail: "wrong host"}
	h.Error = &observe.ErrorInfo{Category: observe.ErrorTLSVerify, Phase: observe.PhaseTLS, Message: "certificate name mismatch"}
	for _, p := range []observe.Phase{observe.PhaseRequestWrite, observe.PhaseTTFBWait, observe.PhaseBodyDownload} {
		h.Phases[p] = observe.Unavailable("obs_"+string(p), p, "tls_failed")
	}
	run.Findings = []observe.Finding{{RuleID: "tls.verify_failed", Severity: "error", Confidence: "high", Summary: "TLS verification failed", Next: []string{"Check SANs and CA configuration"}}}
	return run
}

func styled(t *testing.T, run *observe.Run, o StyledOptions) string {
	t.Helper()
	var b bytes.Buffer
	if err := WriteStyled(&b, run, security.NewRedactor(nil, nil), o); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestStyledGoldens(t *testing.T) {
	cases := map[string]func() (*observe.Run, StyledOptions){
		"success":     func() (*observe.Run, StyledOptions) { return slowTTFBRun(), StyledOptions{Color: true, Width: 100} },
		"tls_failure": func() (*observe.Run, StyledOptions) { return tlsFailureRun(), StyledOptions{Color: true, Width: 100} },
		"multi_sample": func() (*observe.Run, StyledOptions) {
			run := slowTTFBRun()
			sample := run.Samples[0]
			sample.Index = 2
			run.Samples = append(run.Samples, sample)
			run.Aggregates[observe.PhaseTTFBWait] = observe.Aggregate{Count: 2, MinNS: i64(40_000_000), MedianNS: i64(45_000_000), MaxNS: i64(50_000_000)}
			return run, StyledOptions{Color: true, Width: 100}
		},
		"insecure": func() (*observe.Run, StyledOptions) {
			run := slowTTFBRun()
			run.Insecure = true
			run.Samples[0].Hops[0].TLS.Insecure = true
			return run, StyledOptions{Color: true, Width: 100}
		},
		"narrow":   func() (*observe.Run, StyledOptions) { return slowTTFBRun(), StyledOptions{Color: true, Width: 60} },
		"no_color": func() (*observe.Run, StyledOptions) { return slowTTFBRun(), StyledOptions{Color: false, Width: 100} },
		"environment_verbose": func() (*observe.Run, StyledOptions) {
			run := slowTTFBRun()
			run.Environment = testEnvironment()
			return run, StyledOptions{Color: true, Width: 100, Verbose: true}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			run, opts := build()
			got := styled(t, run, opts)
			path := filepath.Join("testdata", name+".styled.golden")
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err := os.WriteFile(path, []byte(got), 0644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Fatalf("styled golden mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
			}
		})
	}
}

func lineWith(out, label string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), label) {
			return line
		}
	}
	return ""
}

func TestStyledMarksSlowestPhase(t *testing.T) {
	out := styled(t, slowTTFBRun(), StyledOptions{Color: false, Width: 100})
	if strings.Count(out, "◀ slowest") != 1 || !strings.Contains(lineWith(out, "Wait (first byte)"), "◀ slowest") {
		t.Fatal(out)
	}
}

func TestStyledUnavailablePhaseShowsDash(t *testing.T) {
	out := styled(t, slowTTFBRun(), StyledOptions{Color: false, Width: 100})
	line := lineWith(out, "Proxy CONNECT")
	if !strings.Contains(line, "—") || strings.Contains(line, " 0 ") {
		t.Fatal(line)
	}
}

func TestStyledNoColorHasNoANSI(t *testing.T) {
	if out := styled(t, slowTTFBRun(), StyledOptions{Color: false, Width: 100}); strings.Contains(out, "\x1b[") {
		t.Fatal(out)
	}
}

func TestStyledHostileStringsEscaped(t *testing.T) {
	run := slowTTFBRun()
	h := &run.Samples[0].Hops[0]
	h.HTTP.Headers["Server"] = "evil\x1b[2J"
	h.TLS.Chain[0].Subject = "CN=a\r\nb"
	h.TLS.ALPN = "h2\x1b]0;x\a"
	h.Error = &observe.ErrorInfo{Category: observe.ErrorHTTPProtocol, Phase: observe.PhaseBodyDownload, Message: "boom\x1b]0;x\a"}
	plain := styled(t, run, StyledOptions{Color: false, Width: 100, Verbose: true})
	if strings.ContainsAny(plain, "\x1b\r\a") || !strings.Contains(plain, `evil\x1b[2J`) || !strings.Contains(plain, `CN=a\r\nb`) {
		t.Fatal(plain)
	}
	colored := styled(t, run, StyledOptions{Color: true, Width: 100, Verbose: true})
	if strings.ContainsAny(colored, "\r\a") || strings.Contains(colored, "\x1b[2J") || strings.Contains(colored, "\x1b]") {
		t.Fatal(colored)
	}
}

func TestStyledFindingsBox(t *testing.T) {
	out := styled(t, slowTTFBRun(), StyledOptions{Color: false, Width: 100})
	top := lineWith(out, "╭ Findings")
	if !strings.HasPrefix(strings.TrimSpace(top), "╭ Findings") {
		t.Fatal(out)
	}
	for _, want := range []string{"▲ warning", "Waiting for first byte dominates", "high", "lagtrace diagnose --samples 5"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	if !strings.Contains(lineWith(out, "│   Next: lagtrace diagnose --samples 5"), "│") {
		t.Fatal(out)
	}
}

func TestStyledNoSlowestMarkerOnTie(t *testing.T) {
	if out := styled(t, testRun(), StyledOptions{Color: false, Width: 100}); strings.Contains(out, "◀ slowest") {
		t.Fatal(out)
	}
}

func TestStyledNarrowDropsBars(t *testing.T) {
	if out := styled(t, slowTTFBRun(), StyledOptions{Color: false, Width: 60}); strings.Contains(out, "█") {
		t.Fatal(out)
	}
}

func TestStyledInterruptedHeader(t *testing.T) {
	run := testRun()
	run.Status = "interrupted"
	h := &run.Samples[0].Hops[0]
	h.HTTP = nil
	for _, p := range []observe.Phase{observe.PhaseTTFBWait, observe.PhaseBodyDownload} {
		h.Phases[p] = observe.Unavailable("obs_"+string(p), p, "not_reached")
	}
	out := styled(t, run, StyledOptions{Color: false, Width: 100})
	if !strings.Contains(strings.SplitN(out, "\n", 2)[0], "interrupted") || !strings.Contains(lineWith(out, "Body download"), "—") {
		t.Fatal(out)
	}
}

func TestStyledFailedPhaseShowsError(t *testing.T) {
	out := styled(t, tlsFailureRun(), StyledOptions{Color: false, Width: 100})
	if !strings.Contains(lineWith(out, "TLS handshake"), "✗ certificate name mismatch") || !strings.Contains(out, "● error") {
		t.Fatal(out)
	}
}

func TestFormatDurationExported(t *testing.T) {
	if FormatDuration(850_000) != "850 µs" || FormatDuration(12_400_000) != "12 ms" {
		t.Fatal(FormatDuration(850_000), FormatDuration(12_400_000))
	}
}

func TestBarPlacement(t *testing.T) {
	if got := Bar(20, 30, 0, 100, 10); got != "  ███" {
		t.Fatalf("%q", got)
	}
	if got := Bar(20, 30, 0, 0, 10); got != "" {
		t.Fatalf("%q", got)
	}
}

func TestStyledNoEmptyStyleSequences(t *testing.T) {
	out := styled(t, slowTTFBRun(), StyledOptions{Color: true, Width: 100})
	if regexp.MustCompile(`\x1b\[[0-9;]*m\x1b\[0m`).MatchString(out) {
		t.Fatalf("%q", out)
	}
}

func TestStyledHeaderIgnoresEmptyHTTPStatus(t *testing.T) {
	run := testRun()
	run.Status = "interrupted"
	h := &run.Samples[0].Hops[0]
	h.HTTP = &observe.HTTPInfo{}
	out := styled(t, run, StyledOptions{Color: false, Width: 100})
	if head := strings.SplitN(out, "\n", 2)[0]; !strings.Contains(head, "→ interrupted") {
		t.Fatal(head)
	}
}

func TestStyledRowsFitWidth(t *testing.T) {
	for _, width := range []int{70, 80, 100, 120, 200} {
		run := slowTTFBRun()
		days := 364
		run.Samples[0].Hops[0].TLS.DaysRemaining = &days
		out := styled(t, run, StyledOptions{Color: true, Width: width})
		for _, line := range strings.Split(out, "\n")[1:] {
			if w := lipgloss.Width(line); w > width {
				t.Fatalf("width %d: line is %d wide: %q", width, w, line)
			}
		}
	}
}

func TestStyledFindingsWrapKeepsIndent(t *testing.T) {
	run := testRun()
	run.Findings = []observe.Finding{{RuleID: "r", Severity: "warning", Confidence: "high", Summary: "s", Explanation: strings.Repeat("word ", 40)}}
	out := styled(t, run, StyledOptions{Color: false, Width: 60})
	var body []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "│") && strings.Contains(line, "word") {
			body = append(body, line)
		}
	}
	if len(body) < 2 {
		t.Fatalf("explanation did not wrap:\n%s", out)
	}
	for _, line := range body {
		if !strings.HasPrefix(line, "│   word") {
			t.Fatalf("lost indent: %q\n%s", line, out)
		}
	}
}

package report

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

type HumanOptions struct {
	Color, Bars, Verbose, Quiet bool
	Width                       int
}

var phaseLabels = map[observe.Phase]string{
	observe.PhaseDNS: "DNS lookup", observe.PhaseTCPConnect: "TCP connect",
	observe.PhaseProxyConnect: "Proxy CONNECT", observe.PhaseTLS: "TLS handshake",
	observe.PhaseRequestWrite: "Request write", observe.PhaseTTFBWait: "Wait (first byte)",
	observe.PhaseBodyDownload: "Body download", observe.PhaseTotal: "Total",
}

func WriteHuman(w io.Writer, run *observe.Run, redactor *security.Redactor, o HumanOptions) error {
	if w == nil || run == nil {
		return errors.New("human output requires a writer and run")
	}
	if redactor == nil {
		redactor = security.NewRedactor(nil, nil)
	}
	copyRun, err := cloneRun(run)
	if err != nil {
		return err
	}
	redactRun(copyRun, redactor)
	var b bytes.Buffer
	hop := lastHop(copyRun)
	method := copyRun.Method
	if method == "" {
		method = "GET"
	}
	fmt.Fprintf(&b, "%s %s → %s\n", clean(method), clean(copyRun.Target), headerResult(hop, copyRun.Status))
	if copyRun.Insecure {
		b.WriteString("!! TLS verification disabled (--insecure)\n")
	}
	if !o.Quiet {
		if len(copyRun.Samples) > 1 {
			fmt.Fprintf(&b, "\nSamples: %d\n", len(copyRun.Samples))
		}
		for _, sample := range copyRun.Samples {
			for hi := range sample.Hops {
				h := &sample.Hops[hi]
				if len(copyRun.Samples) > 1 || len(sample.Hops) > 1 {
					fmt.Fprintf(&b, "\nSample %d · hop %d · %s\n", sample.Index, hi+1, clean(h.URL))
				} else {
					b.WriteByte('\n')
				}
				writePhases(&b, h, o)
				if h.Error != nil {
					fmt.Fprintf(&b, "  Error: %s (%s): %s\n", clean(string(h.Error.Category)), clean(string(h.Error.Phase)), clean(h.Error.Message))
				}
				if o.Verbose {
					writeDetails(&b, h)
				}
			}
		}
		if len(copyRun.Samples) > 1 {
			writeAggregates(&b, copyRun.Aggregates)
		}
		if h := firstMultiAttempt(copyRun); h != nil {
			writeAttempts(&b, h)
		}
	}
	if o.Verbose && !o.Quiet {
		writeEnvironment(&b, copyRun.Environment)
	}
	writePlainFindings(&b, copyRun.Findings, o.Quiet)
	_, err = w.Write(b.Bytes())
	return err
}

func writePlainFindings(b *bytes.Buffer, findings []observe.Finding, quiet bool) {
	if len(findings) > 0 {
		b.WriteString("\nFindings\n")
		for _, f := range findings {
			fmt.Fprintf(b, "  ● %s [%s · confidence: %s]\n", clean(f.Summary), clean(f.Severity), clean(f.Confidence))
			if !quiet {
				if f.Explanation != "" {
					fmt.Fprintf(b, "    %s\n", clean(f.Explanation))
				}
				for _, v := range f.Limitations {
					fmt.Fprintf(b, "    Limits: %s\n", clean(v))
				}
			}
			for _, n := range f.Next {
				fmt.Fprintf(b, "    Next: %s\n", clean(n))
			}
		}
	}
}

func clean(s string) string { return security.EscapeTerminal(s) }

func PhaseLabel(p observe.Phase) string { return phaseLabels[p] }

func lastHop(run *observe.Run) *observe.Hop {
	for si := len(run.Samples) - 1; si >= 0; si-- {
		hops := run.Samples[si].Hops
		if len(hops) > 0 {
			return &hops[len(hops)-1]
		}
	}
	return nil
}

func headerResult(h *observe.Hop, status string) string {
	if h == nil || h.HTTP == nil {
		return clean(status)
	}
	value := fmt.Sprintf("%d %s", h.HTTP.Status, strings.TrimPrefix(h.HTTP.StatusText, fmt.Sprintf("%d ", h.HTTP.Status)))
	if h.HTTP.Protocol != "" {
		value += " · " + h.HTTP.Protocol
	}
	for _, a := range h.ConnectAttempts {
		if a.Outcome == observe.ConnectConnected {
			value += fmt.Sprintf(" · %s (%s)", a.Address, strings.ToUpper(a.Family[:2])+a.Family[2:])
			break
		}
	}
	return clean(value)
}

func writePhases(b *bytes.Buffer, h *observe.Hop, o HumanOptions) {
	width := o.Width - 50
	if width < 10 {
		width = 10
	}
	if width > 100 {
		width = 100
	}
	bars := o.Bars && o.Width >= 70
	for _, phase := range observe.PhaseOrder {
		obs := h.Phases[phase]
		value := "—"
		if obs != nil && obs.DurationNS != nil {
			value = formatDuration(*obs.DurationNS)
		}
		fmt.Fprintf(b, "  %-18s %8s", phaseLabels[phase], value)
		if bars {
			fmt.Fprintf(b, "  %s", waterfall(obs, h.Phases[observe.PhaseTotal], width))
		}
		if o.Verbose && obs != nil && obs.UnavailableReason != "" {
			fmt.Fprintf(b, "  (%s)", clean(obs.UnavailableReason))
		}
		if phase == observe.PhaseDNS && h.DNS != nil {
			fmt.Fprintf(b, "  %s resolver", clean(h.DNS.Path))
		}
		if phase == observe.PhaseTLS && h.TLS != nil {
			fmt.Fprintf(b, "  TLS %s", clean(h.TLS.Version))
			if h.TLS.ALPN != "" {
				fmt.Fprintf(b, " · %s", clean(h.TLS.ALPN))
			}
			if h.TLS.DaysRemaining != nil {
				fmt.Fprintf(b, " · cert valid %d days", *h.TLS.DaysRemaining)
			}
		}
		if phase == observe.PhaseBodyDownload && h.HTTP != nil {
			fmt.Fprintf(b, "  %d bytes", h.HTTP.ResponseBytes)
			if h.HTTP.Truncated {
				b.WriteString(" (truncated)")
			}
		}
		b.WriteByte('\n')
	}
	b.WriteString("  ─────────────────────────\n")
	total := "—"
	if v := h.Phases[observe.PhaseTotal]; v != nil && v.DurationNS != nil {
		total = formatDuration(*v.DurationNS)
	}
	fmt.Fprintf(b, "  %-18s %8s\n", "Total", total)
}

func formatDuration(ns int64) string { return FormatDuration(ns) }

func FormatDuration(ns int64) string {
	if ns < 1_000_000 {
		return fmt.Sprintf("%d µs", int64(math.Round(float64(ns)/1_000)))
	}
	return fmt.Sprintf("%d ms", int64(math.Round(float64(ns)/1_000_000)))
}

func writeDetails(b *bytes.Buffer, h *observe.Hop) {
	if h.HTTP != nil {
		for _, name := range []string{"Server", "Location", "Via", "X-Cache", "Server-Timing"} {
			if value := h.HTTP.Headers[name]; value != "" {
				fmt.Fprintf(b, "  %s: %s\n", name, clean(value))
			}
		}
	}
	if h.TLS != nil {
		for _, cert := range h.TLS.Chain {
			fmt.Fprintf(b, "  Certificate: %s · issuer %s\n", clean(cert.Subject), clean(cert.Issuer))
		}
	}
}

func writeAggregates(b *bytes.Buffer, aggregates map[observe.Phase]observe.Aggregate) {
	b.WriteString("\nPhase aggregates (min / median / max)\n")
	for _, phase := range append(append([]observe.Phase{}, observe.PhaseOrder...), observe.PhaseTotal) {
		a := aggregates[phase]
		if a.Count == 0 || a.MinNS == nil || a.MedianNS == nil || a.MaxNS == nil {
			continue
		}
		fmt.Fprintf(b, "  %-18s %s / %s / %s (%d)\n", phaseLabels[phase], formatDuration(*a.MinNS), formatDuration(*a.MedianNS), formatDuration(*a.MaxNS), a.Count)
	}
}

func firstMultiAttempt(run *observe.Run) *observe.Hop {
	for si := range run.Samples {
		for hi := range run.Samples[si].Hops {
			h := &run.Samples[si].Hops[hi]
			if len(h.ConnectAttempts) > 1 {
				return h
			}
		}
	}
	return nil
}

func writeAttempts(b *bytes.Buffer, h *observe.Hop) {
	b.WriteString("\nConnection attempts\n")
	for _, a := range h.ConnectAttempts {
		duration := a.EndNS - a.StartNS
		if duration < 0 {
			duration = 0
		}
		fmt.Fprintf(b, "  %-24s %s in %s · %s", a.Address, clean(string(a.Outcome)), formatDuration(duration), clean(a.Family))
		if a.Outcome == observe.ConnectConnected {
			b.WriteString(" ← used")
		}
		if a.Error != "" {
			fmt.Fprintf(b, " · %s", clean(a.Error))
		}
		b.WriteByte('\n')
	}
}

package report

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

type StyledOptions struct {
	Color   bool
	Width   int
	Verbose bool
}

type palette struct {
	r                                            *lipgloss.Renderer
	muted, bold, blue, purple, amber, green, red lipgloss.Style
}

func newPalette(color bool) palette {
	r := lipgloss.NewRenderer(io.Discard)
	if color {
		r.SetColorProfile(termenv.ANSI)
	} else {
		r.SetColorProfile(termenv.Ascii)
	}
	fg := func(c string) lipgloss.Style { return r.NewStyle().Foreground(lipgloss.Color(c)) }
	return palette{
		r:      r,
		muted:  r.NewStyle().Faint(true),
		bold:   r.NewStyle().Bold(true),
		blue:   fg("4"),
		purple: fg("5"),
		amber:  fg("3"),
		green:  fg("2"),
		red:    fg("1"),
	}
}

func (p palette) phase(ph observe.Phase) lipgloss.Style {
	switch ph {
	case observe.PhaseTLS:
		return p.purple
	case observe.PhaseRequestWrite, observe.PhaseTTFBWait:
		return p.amber
	case observe.PhaseBodyDownload:
		return p.green
	default:
		return p.blue
	}
}

func WriteStyled(w io.Writer, run *observe.Run, redactor *security.Redactor, o StyledOptions) error {
	if w == nil {
		return errors.New("styled output requires a writer")
	}
	out, err := RenderStyled(run, redactor, o)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, out)
	return err
}

func RenderStyled(run *observe.Run, redactor *security.Redactor, o StyledOptions) (string, error) {
	if run == nil {
		return "", errors.New("styled output requires a run")
	}
	if redactor == nil {
		redactor = security.NewRedactor(nil, nil)
	}
	copyRun, err := cloneRun(run)
	if err != nil {
		return "", err
	}
	redactRun(copyRun, redactor)
	if o.Width <= 0 {
		o.Width = 80
	}
	p := newPalette(o.Color)
	var b bytes.Buffer
	hop := lastHop(copyRun)
	method := copyRun.Method
	if method == "" {
		method = "GET"
	}
	fmt.Fprintf(&b, "%s %s → %s\n", clean(method), clean(copyRun.Target), styledStatus(p, hop, copyRun.Status))
	if copyRun.Insecure {
		b.WriteString(p.amber.Render("!! TLS verification disabled (--insecure)") + "\n")
	}
	if n := len(copyRun.Samples); n > 0 {
		sample := copyRun.Samples[n-1]
		if n > 1 {
			fmt.Fprintf(&b, "\n%s\n", p.muted.Render(fmt.Sprintf("Samples: %d · showing sample %d", n, sample.Index)))
		}
		for hi := range sample.Hops {
			h := &sample.Hops[hi]
			b.WriteByte('\n')
			if len(sample.Hops) > 1 {
				b.WriteString(p.muted.Render(fmt.Sprintf("hop %d · %s", hi+1, clean(h.URL))) + "\n")
			}
			writeStyledPhases(&b, p, h, o)
			if o.Verbose {
				writeDetails(&b, h)
			}
		}
	}
	if len(copyRun.Samples) > 1 && len(copyRun.Aggregates) > 0 {
		writeAggregates(&b, copyRun.Aggregates)
	}
	if h := firstMultiAttempt(copyRun); h != nil {
		writeAttempts(&b, h)
	}
	if o.Verbose {
		writeEnvironment(&b, copyRun.Environment)
	}
	if len(copyRun.Findings) > 0 {
		b.WriteByte('\n')
		writeFindingsBox(&b, p, copyRun.Findings, o.Width)
	}
	return b.String(), nil
}

func styledStatus(p palette, h *observe.Hop, status string) string {
	if h != nil && h.HTTP != nil && h.HTTP.Status == 0 {
		copyHop := *h
		copyHop.HTTP = nil
		h = &copyHop
	}
	text := headerResult(h, status)
	if h == nil || h.HTTP == nil {
		if h != nil && h.Error != nil && status == "failed" {
			text += " (" + PhaseLabel(h.Error.Phase) + ")"
		}
		if status == "failed" {
			return p.red.Render(text)
		}
		return p.amber.Render(text)
	}
	switch code := h.HTTP.Status; {
	case code >= 200 && code < 300:
		return p.green.Render(text)
	case code >= 300 && code < 400:
		return p.blue.Render(text)
	default:
		return p.amber.Render(text)
	}
}

func slowestPhase(h *observe.Hop) observe.Phase {
	var best observe.Phase
	var bestNS int64 = -1
	tied := false
	for _, ph := range observe.PhaseOrder {
		obs := h.Phases[ph]
		if obs == nil || obs.DurationNS == nil {
			continue
		}
		switch d := *obs.DurationNS; {
		case d > bestNS:
			best, bestNS, tied = ph, d, false
		case d == bestNS:
			tied = true
		}
	}
	if tied {
		return ""
	}
	return best
}

func BarWidth(width, detailWidth int) int {
	w := width - 32
	if detailWidth > 40 {
		detailWidth = 40
	}
	if detailWidth > 0 {
		w -= detailWidth + 2
	}
	if w > 100 {
		w = 100
	}
	if width < 70 || w < 10 {
		return 0
	}
	return w
}

func writeStyledPhases(b *bytes.Buffer, p palette, h *observe.Hop, o StyledOptions) {
	slowest := slowestPhase(h)
	total := h.Phases[observe.PhaseTotal]
	details := make(map[observe.Phase]string, len(observe.PhaseOrder))
	detailWidth := 0
	for _, ph := range observe.PhaseOrder {
		obs := h.Phases[ph]
		var parts []string
		if o.Verbose && obs != nil && obs.UnavailableReason != "" {
			parts = append(parts, p.muted.Render("("+clean(obs.UnavailableReason)+")"))
		}
		parts = append(parts, phaseDetail(ph, h)...)
		if h.Error != nil && h.Error.Phase == ph {
			parts = append(parts, p.red.Render("✗ "+clean(h.Error.Message)))
		}
		if ph == slowest {
			parts = append(parts, p.bold.Render("◀ slowest"))
		}
		details[ph] = strings.Join(parts, "  ")
		if w := lipgloss.Width(details[ph]); w > detailWidth {
			detailWidth = w
		}
	}
	bw := BarWidth(o.Width, detailWidth)
	for _, ph := range observe.PhaseOrder {
		obs := h.Phases[ph]
		value := "—"
		measured := obs != nil && obs.DurationNS != nil
		if measured {
			value = FormatDuration(*obs.DurationNS)
		}
		valueText := fmt.Sprintf("%8s", value)
		switch {
		case ph == slowest:
			valueText = p.bold.Render(valueText)
		case !measured:
			valueText = p.muted.Render(valueText)
		}
		row := fmt.Sprintf("  %s %s", p.muted.Render(fmt.Sprintf("%-18s", PhaseLabel(ph))), valueText)
		if bw > 0 {
			bar := waterfall(obs, total, bw)
			row += "  "
			if bar != "" {
				row += p.phase(ph).Render(bar)
			}
			row += strings.Repeat(" ", bw-len([]rune(bar)))
		}
		if details[ph] != "" {
			row += "  " + details[ph]
		}
		b.WriteString(strings.TrimRight(row, " ") + "\n")
	}
	if h.Error != nil && !isRowPhase(h.Error.Phase) {
		b.WriteString("  " + p.red.Render(fmt.Sprintf("✗ %s (%s): %s", clean(string(h.Error.Category)), clean(string(h.Error.Phase)), clean(h.Error.Message))) + "\n")
	}
	b.WriteString("  " + p.muted.Render(strings.Repeat("─", 26)) + "\n")
	totalText := "—"
	if total != nil && total.DurationNS != nil {
		totalText = FormatDuration(*total.DurationNS)
	}
	fmt.Fprintf(b, "  %-18s %s\n", "Total", p.bold.Render(fmt.Sprintf("%8s", totalText)))
}

func isRowPhase(ph observe.Phase) bool {
	for _, p := range observe.PhaseOrder {
		if p == ph {
			return true
		}
	}
	return false
}

func phaseDetail(ph observe.Phase, h *observe.Hop) []string {
	switch {
	case ph == observe.PhaseDNS && h.DNS != nil:
		return []string{clean(h.DNS.Path) + " resolver"}
	case ph == observe.PhaseTLS && h.TLS != nil:
		parts := []string{"TLS " + clean(h.TLS.Version)}
		if h.TLS.ALPN != "" {
			parts = append(parts, clean(h.TLS.ALPN))
		}
		if h.TLS.DaysRemaining != nil {
			parts = append(parts, fmt.Sprintf("cert valid %d days", *h.TLS.DaysRemaining))
		}
		return []string{strings.Join(parts, " · ")}
	case ph == observe.PhaseBodyDownload && h.HTTP != nil:
		text := fmt.Sprintf("%d bytes", h.HTTP.ResponseBytes)
		if h.HTTP.Truncated {
			text += " (truncated)"
		}
		return []string{text}
	}
	return nil
}

var severityRank = map[string]int{"error": 0, "warning": 1, "info": 2}

func writeFindingsBox(b *bytes.Buffer, p palette, findings []observe.Finding, width int) {
	sorted := append([]observe.Finding(nil), findings...)
	sort.SliceStable(sorted, func(i, j int) bool { return rank(sorted[i].Severity) < rank(sorted[j].Severity) })
	boxWidth := width - 2
	if boxWidth > 100 {
		boxWidth = 100
	}
	if boxWidth < 30 {
		boxWidth = 30
	}
	inner := boxWidth - 4
	var lines []string
	add := func(indent int, style lipgloss.Style, text string) {
		wrapped := style.Width(inner - indent).Render(text)
		for _, l := range strings.Split(wrapped, "\n") {
			lines = append(lines, strings.Repeat(" ", indent)+strings.TrimRight(l, " "))
		}
	}
	plain := p.r.NewStyle()
	for i, f := range sorted {
		if i > 0 {
			lines = append(lines, "")
		}
		icon, style := "ℹ", p.blue
		switch f.Severity {
		case "error":
			icon, style = "●", p.red
		case "warning":
			icon, style = "▲", p.amber
		}
		add(0, plain, style.Render(icon+" "+clean(f.Severity))+"  "+clean(f.Summary)+p.muted.Render("  · "+clean(f.Confidence)))
		if f.Explanation != "" {
			add(2, plain, clean(f.Explanation))
		}
		for _, v := range f.Limitations {
			add(2, p.muted, "Limits: "+clean(v))
		}
		for _, n := range f.Next {
			add(2, plain, "Next: "+clean(n))
		}
	}
	body := strings.Join(lines, "\n")
	title := " Findings "
	b.WriteString(p.muted.Render("╭"+title+strings.Repeat("─", boxWidth-2-len([]rune(title)))+"╮") + "\n")
	for _, line := range strings.Split(body, "\n") {
		pad := inner - lipgloss.Width(line)
		if pad < 0 {
			pad = 0
		}
		b.WriteString(p.muted.Render("│") + " " + line + strings.Repeat(" ", pad) + " " + p.muted.Render("│") + "\n")
	}
	b.WriteString(p.muted.Render("╰"+strings.Repeat("─", boxWidth-2)+"╯") + "\n")
}

func rank(severity string) int {
	if r, ok := severityRank[severity]; ok {
		return r
	}
	return len(severityRank)
}

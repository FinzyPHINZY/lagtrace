package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/report"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

type styles struct {
	muted, active, red, blue, purple, amber, green lipgloss.Style
}

func newStyles(color bool) styles {
	r := lipgloss.NewRenderer(nil)
	if color {
		r.SetColorProfile(termenv.ANSI)
	} else {
		r.SetColorProfile(termenv.Ascii)
	}
	fg := func(c string) lipgloss.Style { return r.NewStyle().Foreground(lipgloss.Color(c)) }
	return styles{muted: r.NewStyle().Faint(true), active: fg("6"), red: fg("1"), blue: fg("4"), purple: fg("5"), amber: fg("3"), green: fg("2")}
}

func (s styles) phase(p observe.Phase) lipgloss.Style {
	switch p {
	case observe.PhaseTLS:
		return s.purple
	case observe.PhaseRequestWrite, observe.PhaseTTFBWait:
		return s.amber
	case observe.PhaseBodyDownload:
		return s.green
	default:
		return s.blue
	}
}

func clean(v string) string { return security.EscapeTerminal(v) }

func (m Model) View() string {
	if m.done {
		return m.final
	}
	var b strings.Builder
	b.WriteString(clean(m.target) + "\n")
	if m.samples > 1 && m.sample > 0 {
		b.WriteString("\n  " + m.samplesLine() + "\n")
	}
	for i, h := range m.hops {
		b.WriteByte('\n')
		if len(m.hops) > 1 {
			header := fmt.Sprintf("hop %d · %s", i+1, clean(h.url))
			if h.retry > 0 {
				header += fmt.Sprintf(" · retry %d", h.retry)
			}
			b.WriteString(m.styles.muted.Render(header) + "\n")
		}
		m.writeRows(&b, h)
	}
	return b.String()
}

func (m Model) samplesLine() string {
	const width = 30
	filled := (m.sample - 1) * width / m.samples
	return fmt.Sprintf("sample %d/%d  %s", m.sample, m.samples, m.styles.active.Render(strings.Repeat("━", filled))+m.styles.muted.Render(strings.Repeat("─", width-filled)))
}

func (m Model) writeRows(b *strings.Builder, h *hopView) {
	bars := m.opts.Width >= 70
	bw := m.opts.Width - 50
	if bw < 10 {
		bw = 10
	}
	if bw > 100 {
		bw = 100
	}
	for _, p := range observe.PhaseOrder {
		r := h.rows[p]
		label := m.styles.muted.Render(fmt.Sprintf("%-18s", report.PhaseLabel(p)))
		var value, bar string
		var details []string
		switch {
		case r.state == rowPending:
			value = m.styles.muted.Render(fmt.Sprintf("%8s", "·"))
		case r.state == rowActive:
			elapsed := m.now().Sub(r.startedWall)
			value = m.spin.View() + " " + report.FormatDuration(int64(elapsed/time.Nanosecond)) + "…"
		case r.durationNS != nil:
			value = fmt.Sprintf("%8s", report.FormatDuration(*r.durationNS))
			if bars {
				if text := report.Bar(r.startNS, *r.durationNS, h.startNS, h.latestNS-h.startNS, bw); text != "" {
					bar = m.styles.phase(p).Render(text) + strings.Repeat(" ", bw-len([]rune(text)))
				}
			}
		default:
			value = m.styles.muted.Render(fmt.Sprintf("%8s", "—"))
			if m.opts.Verbose && r.unavailable != "" {
				details = append(details, m.styles.muted.Render("("+clean(r.unavailable)+")"))
			}
		}
		if r.detail != "" {
			details = append(details, clean(r.detail))
		}
		if r.err != "" {
			details = append(details, m.styles.red.Render("✗ "+clean(r.err)))
		}
		line := "  " + label + " " + value
		if bar != "" {
			line += "  " + bar
		}
		if len(details) > 0 {
			line += "  " + strings.Join(details, "  ")
		}
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}
}

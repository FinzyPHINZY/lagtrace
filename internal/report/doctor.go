package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

func WriteDoctorJSON(w io.Writer, r *observe.DoctorReport) error {
	if w == nil || r == nil {
		return errors.New("doctor output requires a writer and report")
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(sanitizeDoctor(r))
}

func WriteDoctorHuman(w io.Writer, r *observe.DoctorReport, o HumanOptions) error {
	return writeDoctor(w, r, newPalette(false), o.Quiet)
}

func WriteDoctorStyled(w io.Writer, r *observe.DoctorReport, o StyledOptions) error {
	return writeDoctor(w, r, newPalette(o.Color), false)
}

func sanitizeDoctor(r *observe.DoctorReport) *observe.DoctorReport {
	redactor := security.NewRedactor(nil, nil)
	out := *r
	env := r.Environment
	env.ProxyEnv = append([]observe.ProxyVar{}, r.Environment.ProxyEnv...)
	redactEnvironment(&env, redactor)
	out.Environment = env
	out.Checks = make([]observe.DoctorCheck, len(r.Checks))
	for i, c := range r.Checks {
		c.Summary, c.Detail = redactor.URLString(c.Summary), redactor.URLString(c.Detail)
		out.Checks[i] = c
	}
	return &out
}

func writeDoctor(w io.Writer, r *observe.DoctorReport, p palette, quiet bool) error {
	if w == nil || r == nil {
		return errors.New("doctor output requires a writer and report")
	}
	safe := sanitizeDoctor(r)
	var b bytes.Buffer
	if !quiet {
		fmt.Fprintf(&b, "%s %s\n\n", p.bold.Render("lagtrace doctor"), p.muted.Render("· "+clean(safe.Vantage.OS)+"/"+clean(safe.Vantage.Arch)))
	}
	for _, c := range safe.Checks {
		if quiet && c.Status != "warn" && c.Status != "fail" {
			continue
		}
		icon, style := doctorIcon(p, c.Status)
		fmt.Fprintf(&b, "  %s %s\n", style.Render(fmt.Sprintf("%s %-4s", icon, c.Status)), clean(c.Summary))
		if c.Detail != "" && !quiet {
			for _, line := range strings.Split(clean(c.Detail), "\n") {
				fmt.Fprintf(&b, "         %s\n", p.muted.Render(line))
			}
		}
	}
	if quiet && b.Len() == 0 {
		b.WriteString("No problems found\n")
	}
	_, err := w.Write(b.Bytes())
	return err
}

func doctorIcon(p palette, status string) (string, lipgloss.Style) {
	switch status {
	case "ok":
		return "✓", p.green
	case "warn":
		return "▲", p.amber
	case "fail":
		return "✗", p.red
	default:
		return "ℹ", p.blue
	}
}

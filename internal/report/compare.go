package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

func WriteCompareJSON(w io.Writer, c *observe.Comparison) error {
	if w == nil || c == nil {
		return errors.New("compare output requires a writer and comparison")
	}
	safe := sanitizeComparison(c)
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(safe)
}

func WriteCompareHuman(w io.Writer, c *observe.Comparison, o HumanOptions) error {
	if w == nil || c == nil {
		return errors.New("compare output requires a writer and comparison")
	}
	safe := sanitizeComparison(c)
	var b bytes.Buffer
	if !o.Quiet {
		writeCompareBody(&b, newPalette(false), safe, o.Verbose)
	}
	writePlainFindings(&b, safe.Findings, o.Quiet)
	if o.Quiet && len(safe.Findings) == 0 {
		b.WriteString("No notable differences\n")
	}
	_, err := w.Write(b.Bytes())
	return err
}

func WriteCompareStyled(w io.Writer, c *observe.Comparison, o StyledOptions) error {
	if w == nil || c == nil {
		return errors.New("compare output requires a writer and comparison")
	}
	if o.Width <= 0 {
		o.Width = 80
	}
	safe := sanitizeComparison(c)
	p := newPalette(o.Color)
	var b bytes.Buffer
	writeCompareBody(&b, p, safe, o.Verbose)
	if len(safe.Findings) > 0 {
		b.WriteByte('\n')
		writeFindingsBox(&b, p, safe.Findings, o.Width)
	}
	_, err := w.Write(b.Bytes())
	return err
}

func sanitizeComparison(c *observe.Comparison) *observe.Comparison {
	r := security.NewRedactor(nil, nil)
	out := *c
	out.Baseline.Location = r.URLString(c.Baseline.Location)
	out.Candidate.Location = r.URLString(c.Candidate.Location)
	out.Rows = make([]observe.CompareRow, len(c.Rows))
	for i, row := range c.Rows {
		row.Baseline, row.Candidate = redactValue(r, row.Baseline), redactValue(r, row.Candidate)
		out.Rows[i] = row
	}
	out.Findings = append([]observe.Finding{}, c.Findings...)
	redactFindings(out.Findings, r)
	if out.Rows == nil {
		out.Rows = []observe.CompareRow{}
	}
	if out.Timing == nil {
		out.Timing = []observe.CompareTiming{}
	}
	return &out
}

func redactValue(r *security.Redactor, v any) any {
	switch value := v.(type) {
	case string:
		return r.URLString(value)
	case []string:
		out := make([]string, len(value))
		for i, s := range value {
			out[i] = r.URLString(s)
		}
		return out
	default:
		return v
	}
}

func writeCompareBody(b *bytes.Buffer, p palette, c *observe.Comparison, verbose bool) {
	b.WriteString(p.bold.Render("Comparing") + "\n")
	fmt.Fprintf(b, "  baseline   %s %s\n", clean(c.Baseline.Location), p.muted.Render("("+clean(c.Baseline.Source)+")"))
	fmt.Fprintf(b, "  candidate  %s %s\n", clean(c.Candidate.Location), p.muted.Render("("+clean(c.Candidate.Source)+")"))
	if len(c.Timing) > 0 {
		b.WriteString("\n" + p.bold.Render(fmt.Sprintf("%-19s %10s %10s %10s", "Timing (median)", "baseline", "candidate", "change")) + "\n")
		notableUsed, lowUsed := false, false
		for _, row := range c.Timing {
			mark := ""
			style := p.r.NewStyle()
			switch {
			case row.Notable && row.DeltaNS != nil && *row.DeltaNS > 0:
				mark, style = " !", p.amber
			case row.Notable:
				mark, style = " !", p.green
			}
			if row.Notable {
				notableUsed = true
			}
			if row.Confidence == "low" {
				mark += " ~"
				lowUsed = true
			}
			line := fmt.Sprintf("  %-17s %10s %10s %10s", PhaseLabel(row.Phase), optDuration(row.BaselineMedianNS), optDuration(row.CandidateMedianNS), signedDuration(row.DeltaNS))
			b.WriteString(style.Render(line+mark) + "\n")
		}
		var legend []string
		if notableUsed {
			legend = append(legend, "! notable change")
		}
		if lowUsed {
			legend = append(legend, "~ measured once on one side, low confidence")
		}
		if len(legend) > 0 {
			b.WriteString(p.muted.Render("  "+strings.Join(legend, "   ")) + "\n")
		}
	}
	var changed, same, missing []observe.CompareRow
	for _, row := range c.Rows {
		switch row.State {
		case "changed":
			changed = append(changed, row)
		case "not_recorded":
			missing = append(missing, row)
		default:
			same = append(same, row)
		}
	}
	if len(changed) > 0 {
		b.WriteString("\n" + p.bold.Render("Changed") + "\n")
		for _, row := range changed {
			writeCompareRow(b, p, row, true)
		}
	} else {
		b.WriteString("\n" + p.green.Render("No differences in the recorded facts") + "\n")
	}
	if verbose {
		if len(missing) > 0 {
			b.WriteString("\n" + p.bold.Render("Recorded in one report only") + "\n")
			for _, row := range missing {
				writeCompareRow(b, p, row, true)
			}
		}
		if len(same) > 0 {
			b.WriteString("\n" + p.bold.Render("Same") + "\n")
			for _, row := range same {
				writeCompareRow(b, p, row, false)
			}
		}
		return
	}
	summary := fmt.Sprintf("%d the same", len(same))
	if len(missing) > 0 {
		summary += fmt.Sprintf(", %d not recorded in one report", len(missing))
	}
	b.WriteString("\n" + p.muted.Render(summary+" (--verbose lists them)") + "\n")
}

func writeCompareRow(b *bytes.Buffer, p palette, row observe.CompareRow, both bool) {
	label := fmt.Sprintf("  %-9s %-16s", clean(row.Area), clean(strings.ReplaceAll(row.Field, "_", " ")))
	if !both {
		fmt.Fprintf(b, "%s %s\n", label, compareValue(row.Baseline))
		return
	}
	fmt.Fprintf(b, "%s %s %s %s\n", label, compareValue(row.Baseline), p.muted.Render("→"), compareValue(row.Candidate))
}

func compareValue(v any) string {
	switch value := v.(type) {
	case nil:
		return "(not recorded)"
	case string:
		if value == "" {
			return "(none)"
		}
		return clean(value)
	case []string:
		if len(value) == 0 {
			return "(none)"
		}
		parts := make([]string, len(value))
		for i, s := range value {
			parts[i] = clean(s)
		}
		return strings.Join(parts, ", ")
	case []any:
		parts := make([]string, len(value))
		for i, s := range value {
			parts[i] = compareValue(s)
		}
		if len(parts) == 0 {
			return "(none)"
		}
		return strings.Join(parts, ", ")
	default:
		return clean(fmt.Sprint(value))
	}
}

func optDuration(ns *int64) string {
	if ns == nil {
		return "—"
	}
	return FormatDuration(*ns)
}

func signedDuration(ns *int64) string {
	if ns == nil {
		return "—"
	}
	if *ns == 0 {
		return "0 ms"
	}
	if *ns < 0 {
		return "-" + FormatDuration(-*ns)
	}
	return "+" + FormatDuration(*ns)
}

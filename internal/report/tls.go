package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

var verifyLabels = map[string]string{
	"expired": "expired", "not_yet_valid": "not valid yet", "hostname_mismatch": "hostname mismatch", "unknown_authority": "unknown authority",
}

func WriteTLSJSON(w io.Writer, report *observe.TLSReport, redactor *security.Redactor) error {
	copied, err := prepareTLS(w, report, redactor)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(copied)
}

func WriteTLSHuman(w io.Writer, report *observe.TLSReport, redactor *security.Redactor, o HumanOptions) error {
	copied, err := prepareTLS(w, report, redactor)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	writeTLSBody(&b, newPalette(false), copied, o.Width, o.Verbose, o.Quiet)
	writePlainFindings(&b, copied.Findings, o.Quiet)
	_, err = w.Write(b.Bytes())
	return err
}

func WriteTLSStyled(w io.Writer, report *observe.TLSReport, redactor *security.Redactor, o StyledOptions) error {
	copied, err := prepareTLS(w, report, redactor)
	if err != nil {
		return err
	}
	if o.Width <= 0 {
		o.Width = 80
	}
	p := newPalette(o.Color)
	var b bytes.Buffer
	writeTLSBody(&b, p, copied, o.Width, o.Verbose, false)
	if len(copied.Findings) > 0 {
		b.WriteByte('\n')
		writeFindingsBox(&b, p, copied.Findings, o.Width)
	}
	_, err = w.Write(b.Bytes())
	return err
}

func prepareTLS(w io.Writer, report *observe.TLSReport, redactor *security.Redactor) (*observe.TLSReport, error) {
	if w == nil || report == nil {
		return nil, errors.New("TLS output requires a writer and report")
	}
	if redactor == nil {
		redactor = security.NewRedactor(nil, nil)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	var copied observe.TLSReport
	if err := json.Unmarshal(encoded, &copied); err != nil {
		return nil, err
	}
	redactHop(&observe.Hop{DNS: copied.DNS, ConnectAttempts: copied.ConnectAttempts, TLS: copied.TLS, Error: copied.Error}, redactor)
	redactFindings(copied.Findings, redactor)
	return &copied, nil
}

func writeTLSBody(b *bytes.Buffer, p palette, r *observe.TLSReport, width int, verbose, quiet bool) {
	fmt.Fprintf(b, "%s → %s\n", clean(r.Target), tlsStatus(p, r))
	if r.Insecure {
		b.WriteString(p.amber.Render("!! TLS verification disabled (--insecure)") + "\n")
	}
	if quiet {
		return
	}
	b.WriteByte('\n')
	for _, ph := range []observe.Phase{observe.PhaseDNS, observe.PhaseTCPConnect, observe.PhaseTLS} {
		obs := r.Phases[ph]
		value, detail := p.muted.Render(fmt.Sprintf("%8s", "—")), ""
		if obs != nil && obs.DurationNS != nil {
			value = fmt.Sprintf("%8s", FormatDuration(*obs.DurationNS))
		} else if verbose && obs != nil {
			detail = "  " + p.muted.Render("("+clean(obs.UnavailableReason)+")")
		}
		fmt.Fprintf(b, "  %s %s%s\n", p.muted.Render(fmt.Sprintf("%-13s", PhaseLabel(ph))), value, detail)
	}
	if r.TLS != nil && len(r.TLS.Chain) > 0 {
		writeCertificate(b, p, r, width, verbose)
	}
	if r.Error != nil {
		fmt.Fprintf(b, "\n  %s\n", p.red.Render(fmt.Sprintf("Error: %s (%s): %s", clean(string(r.Error.Category)), clean(string(r.Error.Phase)), clean(r.Error.Message))))
	}
	if len(r.Notes) > 0 {
		b.WriteByte('\n')
		for _, note := range r.Notes {
			fmt.Fprintf(b, "  Note: %s\n", clean(note))
		}
	}
	if len(r.ConnectAttempts) > 1 {
		writeAttempts(b, &observe.Hop{ConnectAttempts: r.ConnectAttempts})
	}
}

func tlsStatus(p palette, r *observe.TLSReport) string {
	style, text := p.green, "trusted"
	client := r.ClientCertificate.Outcome
	switch {
	case r.Status == "interrupted":
		style, text = p.amber, "interrupted"
	case r.TLS != nil && r.TLS.VerifyError != nil:
		label := verifyLabels[r.TLS.VerifyError.Category]
		if label == "" {
			label = "verification failed"
		}
		style, text = p.red, "not trusted ("+label+")"
	case client == "rejected":
		style, text = p.red, "failed (client certificate rejected)"
		if !r.ClientCertificate.Provided {
			text = "failed (client certificate required)"
		}
	case client == "connection_closed":
		style, text = p.red, "failed (connection closed)"
	case r.Error != nil:
		style, text = p.red, "failed ("+PhaseLabel(r.Error.Phase)+")"
	case r.Status != "ok" || r.TLS == nil:
		style, text = p.red, clean(r.Status)
	}
	if r.TLS != nil {
		if r.TLS.Version != "" {
			text += " · TLS " + clean(r.TLS.Version)
		}
		if r.TLS.ALPN != "" {
			text += " · " + clean(r.TLS.ALPN)
		}
	}
	for _, a := range r.ConnectAttempts {
		if a.Outcome == observe.ConnectConnected {
			text += fmt.Sprintf(" · %s (IP%s)", a.Address.Addr(), strings.TrimPrefix(a.Family, "ip"))
			break
		}
	}
	return style.Render(text)
}

func writeCertificate(b *bytes.Buffer, p palette, r *observe.TLSReport, width int, verbose bool) {
	type row struct{ name, detail string }
	chain := r.TLS.Chain
	var rows []row
	for i, cert := range chain {
		name := certName(cert)
		if i > 0 {
			name = "issued by " + name
		}
		rows = append(rows, row{name, expiry(p, cert.NotAfter, r.StartedAt)})
	}
	if last := chain[len(chain)-1]; last.Issuer != last.Subject {
		rows = append(rows, row{"issued by " + commonName(last.Issuer), p.muted.Render("not sent by the server")})
	}
	nameWidth := 0
	for i := range rows {
		rows[i].name = clean(rows[i].name)
		if width > 0 {
			rows[i].name = shorten(rows[i].name, max(width-37, 24))
		}
		nameWidth = max(nameWidth, lipgloss.Width(rows[i].name))
	}
	if width <= 0 {
		width = 80
	}
	b.WriteString("\nCertificate\n")
	for _, r := range rows {
		fmt.Fprintf(b, "  %s%s  %s\n", r.name, strings.Repeat(" ", nameWidth-lipgloss.Width(r.name)), r.detail)
	}
	field := func(label, value string) {
		fmt.Fprintf(b, "  %s %s\n", p.muted.Render(fmt.Sprintf("%-11s", label)), value)
	}
	if names := chain[0].SANs; len(names) > 0 {
		limit := width - 14
		if verbose {
			limit = 0
		}
		field("Names", joinNames(names, limit))
	}
	if r.TLS.Cipher != "" {
		field("Cipher", clean(r.TLS.Cipher))
	}
	field("Revocation", "not checked")
	if r.TLS.VerifyError != nil && r.Error == nil {
		field("Problem", p.red.Render(clean(r.TLS.VerifyError.Detail)))
	}
	if r.ClientCertificate.Requested {
		field("Client cert", map[string]string{
			"no_rejection_seen": "requested; no rejection seen", "rejected": "requested; connection rejected", "connection_closed": "requested; connection closed",
		}[r.ClientCertificate.Outcome])
	}
	if verbose {
		field("Server name", clean(r.TLS.ServerName))
		for _, cert := range chain {
			field("Subject", clean(cert.Subject))
			field("SHA-256", clean(cert.SHA256))
		}
	}
}

func expiry(p palette, notAfter, now time.Time) string {
	date := " (" + notAfter.UTC().Format("2006-01-02") + ")"
	left := notAfter.Sub(now)
	days := int(left.Abs() / (24 * time.Hour))
	count := fmt.Sprintf("%d days", days)
	if days == 1 {
		count = "1 day"
	}
	if days == 0 {
		count = "less than a day"
	}
	switch {
	case left < 0:
		return p.red.Render("expired " + count + " ago" + date)
	case days < 3:
		return p.red.Render("expires in " + count + date)
	case days < 14:
		return p.amber.Render("expires in " + count + date)
	}
	return "expires in " + count + date
}

func certName(cert observe.CertSummary) string {
	if name := commonName(cert.Subject); name != "" {
		return name
	}
	if len(cert.SANs) > 0 {
		return cert.SANs[0]
	}
	return "(unnamed)"
}

func commonName(dn string) string {
	start, escaped := 0, false
	for i := 0; i <= len(dn); i++ {
		if i < len(dn) && (escaped || (dn[i] != ',' && dn[i] != '+')) {
			escaped = !escaped && dn[i] == '\\'
			continue
		}
		if value, ok := strings.CutPrefix(dn[start:i], "CN="); ok {
			return strings.ReplaceAll(value, `\`, "")
		}
		start = i + 1
	}
	return dn
}

func shorten(s string, width int) string {
	if lipgloss.Width(s) <= width {
		return s
	}
	runes := []rune(s)
	for len(runes) > 0 && lipgloss.Width(string(runes)) > width-1 {
		runes = runes[:len(runes)-1]
	}
	return string(runes) + "…"
}

func joinNames(names []string, limit int) string {
	text := ""
	for i, name := range names {
		next := clean(name)
		if i > 0 {
			next = text + ", " + next
		}
		more := ""
		if rest := len(names) - i - 1; rest > 0 {
			more = fmt.Sprintf(", +%d more", rest)
		}
		if limit > 0 && lipgloss.Width(next+more) > limit {
			if i == 0 {
				return shorten(next, max(limit-lipgloss.Width(more), 8)) + more
			}
			return fmt.Sprintf("%s, +%d more", text, len(names)-i)
		}
		text = next
	}
	return text
}

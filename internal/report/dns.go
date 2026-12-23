package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func WriteDNSJSON(w io.Writer, report *observe.DNSReport) error {
	if w == nil || report == nil {
		return errors.New("DNS output requires a writer and report")
	}
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

func WriteDNSHuman(w io.Writer, report *observe.DNSReport, o HumanOptions) error {
	if w == nil || report == nil {
		return errors.New("DNS output requires a writer and report")
	}
	var b bytes.Buffer
	writeDNSBody(&b, newPalette(false), report, o.Verbose, o.Quiet)
	writePlainFindings(&b, report.Findings, o.Quiet)
	_, err := w.Write(b.Bytes())
	return err
}

func WriteDNSStyled(w io.Writer, report *observe.DNSReport, o StyledOptions) error {
	if w == nil || report == nil {
		return errors.New("DNS output requires a writer and report")
	}
	if o.Width <= 0 {
		o.Width = 80
	}
	p := newPalette(o.Color)
	var b bytes.Buffer
	writeDNSBody(&b, p, report, o.Verbose, false)
	if len(report.Findings) > 0 {
		b.WriteByte('\n')
		writeFindingsBox(&b, p, report.Findings, o.Width)
	}
	_, err := w.Write(b.Bytes())
	return err
}

type dnsRow struct {
	label, server, value, ttl, detail string
	style                             lipgloss.Style
}

func writeDNSBody(b *bytes.Buffer, p palette, r *observe.DNSReport, verbose, quiet bool) {
	b.WriteString(p.bold.Render(clean(r.Target)))
	if len(r.Servers) > 0 {
		if r.Source == "compared" {
			b.WriteString(" · compared " + comparedServers(r))
		} else {
			b.WriteString(" · asked " + askedServers(r))
		}
	}
	b.WriteString("\n")

	plain, compared := p.r.NewStyle(), r.Source == "compared"
	var rows []dnsRow
	var aliases []string
	for _, lookup := range r.Lookups {
		for _, alias := range lookup.CNAMEChain {
			server := ""
			if compared {
				server = displayServer(lookup.Server)
			}
			text := server + " " + alias.Name + " → " + alias.Value
			if !slices.Contains(aliases, text) {
				aliases = append(aliases, text)
				rows = append(rows, dnsRow{"CNAME", server, clean(alias.Name) + " → " + clean(alias.Value), formatTTL(alias.TTL), "", plain})
			}
		}
	}
	retried, previous := false, ""
	for _, lookup := range r.Lookups {
		detail, label, server := lookupTiming(lookup), lookup.Type, ""
		if compared {
			server = displayServer(lookup.Server)
			if label == previous {
				label = ""
			}
			previous = lookup.Type
		}
		retried = retried || len(lookup.Queries) > 1 && lookup.Queries[0].Server != lookup.Server
		if len(lookup.Records) == 0 {
			style := p.red
			if lookup.Outcome == "no_records" || lookup.Outcome == "cancelled" {
				style = p.muted
			}
			rows = append(rows, dnsRow{label, server, outcomeText(lookup), "", detail, style})
		}
		for i, record := range lookup.Records {
			row := dnsRow{"", "", clean(record.Value), formatTTL(record.TTL), "", plain}
			if i == 0 {
				row.label, row.server, row.detail = label, server, detail
			}
			rows = append(rows, row)
		}
	}
	if len(rows) > 0 {
		b.WriteByte('\n')
	}
	serverWidth, valueWidth, ttlWidth := 0, 0, 0
	for _, row := range rows {
		serverWidth = max(serverWidth, lipgloss.Width(row.server))
		valueWidth = max(valueWidth, min(lipgloss.Width(row.value), 44))
		ttlWidth = max(ttlWidth, lipgloss.Width(row.ttl))
	}
	for _, row := range rows {
		line := "  " + p.muted.Render(fmt.Sprintf("%-6s", row.label)) + " "
		if compared {
			line += row.server + pad(row.server, serverWidth) + "   "
		}
		line += row.style.Render(row.value) + pad(row.value, valueWidth)
		line += "   " + p.muted.Render(row.ttl) + pad(row.ttl, ttlWidth) + "   " + row.detail
		b.WriteString(strings.TrimRight(line, " ") + "\n")
	}

	if (retried || verbose) && !quiet && len(r.Lookups) > 0 {
		writeQueries(b, p, r, verbose)
	}
	if r.SystemLookup != nil && (verbose || systemDiffers(r)) {
		writeSystemLookup(b, p, r.SystemLookup)
	}
	if r.Error != nil && len(r.Lookups) == 0 {
		fmt.Fprintf(b, "\n  %s\n", p.red.Render("Error: "+clean(r.Error.Message)))
	}
	if len(r.Notes) > 0 && !quiet {
		b.WriteByte('\n')
		for _, note := range r.Notes {
			fmt.Fprintf(b, "  Note: %s\n", clean(note))
		}
	}
}

func systemDiffers(r *observe.DNSReport) bool {
	return slices.ContainsFunc(r.Findings, func(f observe.Finding) bool { return f.RuleID == "dns.system_differs" })
}

func writeSystemLookup(b *bytes.Buffer, p palette, lookup *observe.SystemLookup) {
	text := map[string]string{"not_found": "no address found", "no_response": "no response", "cancelled": "cancelled"}[lookup.Outcome]
	if text == "" {
		text = "failed"
	}
	if len(lookup.Addresses) > 0 {
		var addresses []string
		for _, address := range lookup.Addresses {
			addresses = append(addresses, clean(address.String()))
		}
		text = strings.Join(addresses, ", ")
	}
	fmt.Fprintf(b, "\n  %s %s   %s\n", p.muted.Render("System lookup"), text, FormatDuration(lookup.DurationNS))
}

func comparedServers(r *observe.DNSReport) string {
	var names []string
	for _, server := range r.Servers {
		names = append(names, displayServer(server.Address))
	}
	if n := len(names); n > 1 {
		return strings.Join(names[:n-1], ", ") + " and " + names[n-1]
	}
	return strings.Join(names, "")
}

func askedServers(r *observe.DNSReport) string {
	var asked []string
	local := false
	for _, server := range r.Servers {
		used := false
		for _, lookup := range r.Lookups {
			for _, q := range lookup.Queries {
				used = used || q.Server == server.Address
			}
		}
		if used {
			asked = append(asked, displayServer(server.Address))
			local = local || server.Local
		}
	}
	label := "chosen with --resolver"
	if r.Source == "configured" {
		label = "system DNS server"
		if len(asked) > 1 {
			label += "s"
		}
	}
	if local {
		label += ", local cache or forwarder"
	}
	return strings.Join(asked, ", then ") + " (" + label + ")"
}

func displayServer(server string) string {
	if host, ok := strings.CutSuffix(server, ":53"); ok {
		server = strings.Trim(host, "[]")
	}
	return clean(server)
}

func outcomeText(lookup observe.DNSLookup) string {
	rcode := ""
	if n := len(lookup.Queries); n > 0 && lookup.Queries[n-1].Rcode != nil {
		rcode = " (" + clean(*lookup.Queries[n-1].Rcode) + ")"
	}
	switch lookup.Outcome {
	case "no_records":
		return "no records"
	case "nxdomain":
		return "name does not exist" + rcode
	case "servfail", "failed":
		return "server failed" + rcode
	case "refused":
		return "server refused" + rcode
	case "no_response":
		return "no response"
	case "tcp_failed":
		return "answer truncated, TCP retry failed"
	case "cname_loop":
		return "CNAME records never reach an answer"
	}
	return clean(lookup.Outcome)
}

func lookupTiming(lookup observe.DNSLookup) string {
	var total int64
	tcp := false
	for _, q := range lookup.Queries {
		total += q.DurationNS
		tcp = tcp || q.Transport == "tcp"
	}
	text := fmt.Sprintf("%7s", FormatDuration(total))
	if tcp {
		text += " over TCP"
	}
	return text
}

func writeQueries(b *bytes.Buffer, p palette, r *observe.DNSReport, verbose bool) {
	b.WriteString("\nQueries\n")
	for _, lookup := range r.Lookups {
		for _, q := range lookup.Queries {
			result := "no response"
			if q.Rcode != nil {
				result = clean(*q.Rcode)
			} else if lookup.Outcome == "cancelled" {
				result = "cancelled"
			} else if q.Truncated {
				result = "truncated, TCP retry failed"
			}
			fmt.Fprintf(b, "  %s  %s  %s  %s in %s", displayServer(q.Server), clean(q.Type), clean(q.Name), result, FormatDuration(q.DurationNS))
			if !verbose {
				b.WriteByte('\n')
				continue
			}
			b.WriteString(" over " + strings.ToUpper(q.Transport))
			if q.Flags != nil {
				for _, flag := range []struct {
					set  bool
					text string
				}{{q.Flags.Authoritative, "authoritative"}, {q.Flags.RecursionAvailable, "recursion available"}, {q.Flags.AuthenticatedData, "AD flag set"}} {
					if flag.set {
						b.WriteString(" · " + flag.text)
					}
				}
			}
			b.WriteByte('\n')
			for _, section := range []struct {
				name    string
				records []observe.DNSRecord
			}{{"answer", q.Answer}, {"authority", q.Authority}, {"additional", q.Additional}} {
				for _, record := range section.records {
					fmt.Fprintf(b, "    %s %s %s %s  %s\n", p.muted.Render(fmt.Sprintf("%-10s", section.name)), clean(record.Name), clean(record.Type), clean(record.Value), p.muted.Render(formatTTL(record.TTL)))
				}
			}
		}
	}
}

func pad(text string, width int) string {
	return strings.Repeat(" ", max(width-lipgloss.Width(text), 0))
}

func formatTTL(seconds uint32) string {
	if seconds == 0 {
		return "TTL 0s"
	}
	left := time.Duration(seconds) * time.Second
	var parts []string
	for _, unit := range []struct {
		size time.Duration
		name string
	}{{24 * time.Hour, "d"}, {time.Hour, "h"}, {time.Minute, "m"}, {time.Second, "s"}} {
		if n := left / unit.size; n > 0 {
			parts = append(parts, fmt.Sprintf("%d%s", n, unit.name))
			left %= unit.size
		}
	}
	return "TTL " + strings.Join(parts, " ")
}

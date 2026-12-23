package diagnose

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

const slowDNS = 200_000_000

func EvaluateDNS(report *observe.DNSReport) []observe.Finding {
	findings := []observe.Finding{}
	if report == nil {
		return findings
	}
	command := "lagtrace dns " + report.Target
	repeat := repeatCommand(report)
	compared := report.Source == "compared"
	index := map[string]int{}
	add := func(key, rule, severity, confidence, summary, explanation, limit, next string, evidence ...string) {
		if i, ok := index[key]; ok {
			findings[i].Evidence = unique(append(findings[i].Evidence, evidence...))
			if severityRank(severity) < severityRank(findings[i].Severity) {
				findings[i].Severity = severity
			}
			return
		}
		index[key] = len(findings)
		f := base(rule, severity, confidence, summary, explanation, report.Target, evidence)
		f.Limitations, f.Next = []string{limit}, []string{next}
		findings = append(findings, f)
	}

	empty := 0
	var emptyTypes, emptyEvidence []string
	var slowest *observe.DNSMessage
	for _, lookup := range report.Lookups {
		failed := lookup.Outcome != "answered" && lookup.Outcome != "no_records" && lookup.Outcome != "nxdomain"
		for i := range lookup.Queries {
			q := &lookup.Queries[i]
			server := serverName(q.Server)
			severity := "warning"
			if failed {
				severity = "error"
			}
			another := repeat + " --resolver <another server>"
			if compared {
				another = repeat + " --resolver " + server
			}
			switch {
			case lookup.Outcome == "cancelled" && i == len(lookup.Queries)-1:
			case q.Rcode != nil && *q.Rcode != "NOERROR" && *q.Rcode != "NXDOMAIN":
				explanation := "The server could not get an answer. The name itself may be fine."
				if *q.Rcode != "SERVFAIL" {
					explanation = "The server answered but would not handle this question. This says nothing about the name."
				}
				add("failure "+server+*q.Rcode, "dns.server_failure", severity, "high", fmt.Sprintf("DNS server %s answered %s", server, *q.Rcode), explanation, "This is one server's answer. Another server may have a working answer.", another, q.ID)
			case q.Rcode == nil && q.Truncated:
				add("tcp "+server, "dns.no_response", severity, "high", fmt.Sprintf("DNS server %s truncated its answer, and the TCP retry failed", server), "Large DNS answers need TCP. A firewall that allows only UDP port 53 causes this.", "The failed retry does not show where the TCP connection was blocked.", another, q.ID)
			case q.Rcode == nil:
				add("silent "+server, "dns.no_response", severity, "high", silentSummary(report, q.Server), "No answer arrived, so this says nothing about the name.", "Each server is asked once, so a single lost packet looks the same.", another, q.ID)
			}
			if q.Rcode != nil && q.DurationNS >= slowDNS && (slowest == nil || q.DurationNS > slowest.DurationNS) {
				slowest = q
			}
		}
		if len(lookup.Queries) == 0 {
			continue
		}
		last := lookup.Queries[len(lookup.Queries)-1]
		server := serverName(last.Server)
		switch lookup.Outcome {
		case "nxdomain":
			name, explanation := report.Name, "The server answered NXDOMAIN: there is no such name, of any record type."
			if n := len(lookup.CNAMEChain); n > 0 {
				name = lookup.CNAMEChain[n-1].Value
				explanation = fmt.Sprintf("%s is an alias that leads to this name, and the server answered NXDOMAIN for it.", report.Name)
			}
			next := repeat + " --resolver <another server>"
			if compared {
				next = repeat + " --resolver " + server
			}
			add("missing "+server+name, "dns.name_not_found", "error", "high", fmt.Sprintf("DNS server %s says %s does not exist", server, name), explanation, "This is one server's answer. A recently created name can stay missing until cached answers expire.", next, last.ID)
		case "cname_loop":
			add("loop "+server, "dns.cname_loop", "error", "high", "The CNAME records never reach an answer", "Each alias points to another alias, in a loop or a chain of more than 16.", "The records are as this server returned them, possibly from its cache.", command+" --type CNAME", last.ID)
		case "no_records":
			empty++
			if !slices.Contains(emptyTypes, lookup.Type) {
				emptyTypes = append(emptyTypes, lookup.Type)
			}
			emptyEvidence = append(emptyEvidence, last.ID)
		}
	}
	if empty > 0 && empty == len(report.Lookups) {
		add("empty", "dns.no_records", "info", "high", fmt.Sprintf("%s has no %s records", report.Name, strings.Join(emptyTypes, " or ")), "The server answered without an error, but had no records of the requested types.", "The name may still have records of other types.", command+" --type A,AAAA,CNAME,MX,TXT,NS", emptyEvidence...)
	}
	if slowest != nil {
		next := repeat
		if compared {
			next += " --resolver " + serverName(slowest.Server)
		}
		add("slow", "dns.slow", "warning", "medium", fmt.Sprintf("DNS server %s took %s to answer", serverName(slowest.Server), fmtMS(slowest.DurationNS)), "The answer took at least 200 ms.", "This is one query. A cached answer is usually much faster.", next, slowest.ID)
	}
	if compared {
		addDisagreements(report, repeat, add)
	}
	if summary := systemDifference(report); summary != "" {
		evidence := []string{report.SystemLookup.ID}
		for _, lookup := range report.Lookups {
			if lookup.Type == "A" || lookup.Type == "AAAA" {
				evidence = append(evidence, lookup.Queries[len(lookup.Queries)-1].ID)
			}
		}
		add("system", "dns.system_differs", "warning", "medium", summary, "Apps on this computer normally use the system lookup, which can also read the hosts file, add search domains and follow VPN rules. Check those first.", "Each side was looked up once, and this does not show which setting causes the difference.", repeat+" --verbose", evidence...)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	for i := range findings {
		findings[i].ID = fmt.Sprintf("fnd_%d", i+1)
	}
	return findings
}

func silentSummary(report *observe.DNSReport, server string) string {
	var types []string
	answered := false
	for _, lookup := range report.Lookups {
		for _, q := range lookup.Queries {
			if q.Server == server && q.Rcode != nil {
				answered = true
			} else if q.Server == server && !q.Truncated && (len(types) == 0 || types[len(types)-1] != lookup.Type) {
				types = append(types, lookup.Type)
			}
		}
	}
	if !answered {
		return "DNS server " + serverName(server) + " did not respond"
	}
	noun := " query"
	if len(types) > 1 {
		noun = " queries"
	}
	return "DNS server " + serverName(server) + " did not answer the " + strings.Join(types, " and ") + noun
}

func repeatCommand(report *observe.DNSReport) string {
	if report.Target != report.Name && strings.HasSuffix(report.Name, ".arpa") {
		return "lagtrace dns --reverse " + report.Target
	}
	var types []string
	for _, lookup := range report.Lookups {
		if !slices.Contains(types, lookup.Type) {
			types = append(types, lookup.Type)
		}
	}
	command := "lagtrace dns " + report.Target
	if list := strings.Join(types, ","); list != "" && list != "A" && list != "AAAA" && list != "A,AAAA" {
		command += " --type " + list
	}
	return command
}

func serverName(server string) string {
	if host, ok := strings.CutSuffix(server, ":53"); ok {
		return strings.Trim(host, "[]")
	}
	return server
}

func addDisagreements(report *observe.DNSReport, repeat string, add func(key, rule, severity, confidence, summary, explanation, limit, next string, evidence ...string)) {
	type result struct {
		outcome, records string
	}
	var types, results, records []string
	var resultEvidence, recordEvidence []string
	for _, lookup := range report.Lookups {
		if !slices.Contains(types, lookup.Type) {
			types = append(types, lookup.Type)
		}
	}
	for _, qtype := range types {
		var seen []result
		var evidence []string
		for _, lookup := range report.Lookups {
			if lookup.Type != qtype || len(lookup.Queries) == 0 {
				continue
			}
			last := lookup.Queries[len(lookup.Queries)-1]
			if last.Rcode == nil || lookup.Outcome == "cancelled" {
				continue
			}
			seen = append(seen, result{lookup.Outcome, recordSet(lookup)})
			evidence = append(evidence, last.ID)
		}
		if len(seen) < 2 {
			continue
		}
		outcomes, values := false, false
		for _, r := range seen[1:] {
			outcomes = outcomes || r.outcome != seen[0].outcome
			values = values || r.records != seen[0].records
		}
		if outcomes {
			results, resultEvidence = append(results, qtype), append(resultEvidence, evidence...)
		} else if values {
			records, recordEvidence = append(records, qtype), append(recordEvidence, evidence...)
		}
	}
	var servers []string
	for _, server := range report.Servers {
		servers = append(servers, serverName(server.Address))
	}
	next := repeat + " --compare-resolvers " + strings.Join(servers, ",") + " --verbose"
	if len(results) > 0 {
		add("results", "dns.resolvers_disagree", "warning", "high", "The resolvers gave different results for "+strings.Join(results, " and "), "At least one resolver has records and another does not, or they returned different errors.", "Each resolver was asked once. This does not show which one is right, or whether a cached answer is out of date.", next, resultEvidence...)
	}
	if len(records) > 0 {
		add("records", "dns.resolvers_disagree", "info", "high", "The resolvers returned different "+strings.Join(records, " and ")+" records", "This is normal for names served by a CDN or load balancer, which often give each resolver different addresses.", "Each resolver was asked once. TTL differences are ignored.", next, recordEvidence...)
	}
}

func recordSet(lookup observe.DNSLookup) string {
	var values []string
	for _, record := range lookup.Records {
		value := record.Value
		if record.Type != "TXT" && record.Type != "CAA" {
			value = strings.ToLower(value)
		}
		values = append(values, value)
	}
	slices.Sort(values)
	return strings.Join(slices.Compact(values), "\n")
}

func systemDifference(report *observe.DNSReport) string {
	system := report.SystemLookup
	if system == nil || system.Outcome == "cancelled" {
		return ""
	}
	var addresses []netip.Addr
	for _, lookup := range report.Lookups {
		if lookup.Outcome == "cancelled" {
			return ""
		}
		for _, record := range lookup.Records {
			if address, err := netip.ParseAddr(record.Value); err == nil {
				addresses = append(addresses, address.Unmap())
			}
		}
	}
	found := len(system.Addresses) > 0
	switch {
	case found && len(addresses) == 0:
		return "The system lookup found an address, but the DNS server did not"
	case !found && len(addresses) > 0:
		return "The DNS server found an address, but the system lookup did not"
	case found && !slices.ContainsFunc(system.Addresses, func(a netip.Addr) bool { return slices.Contains(addresses, a) }):
		return "The system lookup and the DNS server returned different addresses"
	}
	return ""
}

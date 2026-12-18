package diagnose

import (
	"fmt"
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
			add("missing "+server+name, "dns.name_not_found", "error", "high", fmt.Sprintf("DNS server %s says %s does not exist", server, name), explanation, "This is one server's answer. A recently created name can stay missing until cached answers expire.", repeat+" --resolver <another server>", last.ID)
		case "cname_loop":
			add("loop "+server, "dns.cname_loop", "error", "high", "The CNAME records never reach an answer", "Each alias points to another alias, in a loop or a chain of more than 16.", "The records are as this server returned them, possibly from its cache.", command+" --type CNAME", last.ID)
		case "no_records":
			emptyTypes = append(emptyTypes, lookup.Type)
			emptyEvidence = append(emptyEvidence, last.ID)
		}
	}
	if len(emptyTypes) > 0 && len(emptyTypes) == len(report.Lookups) {
		add("empty", "dns.no_records", "info", "high", fmt.Sprintf("%s has no %s records", report.Name, strings.Join(emptyTypes, " or ")), "The server answered without an error, but had no records of the requested types.", "The name may still have records of other types.", command+" --type A,AAAA,CNAME,MX,TXT,NS", emptyEvidence...)
	}
	if slowest != nil {
		add("slow", "dns.slow", "warning", "medium", fmt.Sprintf("DNS server %s took %s to answer", serverName(slowest.Server), fmtMS(slowest.DurationNS)), "The answer took at least 200 ms.", "This is one query. A cached answer is usually much faster.", repeat, slowest.ID)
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
		types = append(types, lookup.Type)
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

package compare

import (
	"fmt"
	"sort"
	"strings"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/report"
)

var limitations = []string{"A comparison shows what differed between two runs. It cannot prove which difference caused a problem."}

func finding(rule, severity, confidence, summary, explanation string, evidence []string) observe.Finding {
	return observe.Finding{RuleID: rule, RuleVersion: 1, Severity: severity, Confidence: confidence, Summary: summary, Explanation: explanation, Evidence: evidence, Limitations: limitations, Next: []string{}}
}

func evaluate(base, cand *observe.Run, rows []observe.CompareRow, timing []observe.CompareTiming) []observe.Finding {
	changed := map[string]observe.CompareRow{}
	for _, row := range rows {
		if row.State == "changed" {
			changed[row.ID] = row
		}
	}
	sameHost := targetHost(base.Target) == targetHost(cand.Target)
	var findings []observe.Finding
	if f, ok := outcomeFinding(base, cand); ok {
		findings = append(findings, f)
	}
	findings = append(findings, timingFindings(timing)...)
	if ids := present(changed, "dns.addrs", "dns.cname_chain"); len(ids) > 0 {
		severity := "warning"
		explanation := "The two runs resolved the target to different addresses or followed a different CNAME chain."
		if !sameHost {
			severity = "info"
			explanation += " The targets are different hosts, so this is expected."
		}
		var causes []string
		for id, label := range map[string]string{"env.dns_servers": "DNS server list", "env.dns_search": "search domain list", "env.dns_ndots": "ndots setting", "env.hosts_entry": "hosts file entry"} {
			if _, ok := changed[id]; ok {
				causes = append(causes, label)
				ids = append(ids, id)
			}
		}
		if len(causes) > 0 {
			sort.Strings(causes)
			explanation += " The two machines also use a different " + joinAnd(causes) + ", which can explain it."
		}
		findings = append(findings, finding("compare.dns_differs", severity, "high", "DNS answers differ", explanation, ids))
	}
	if ids := present(changed, "tls.version", "tls.alpn", "tls.verified", "tls.verify_error", "tls.leaf_sha256"); len(ids) > 0 {
		severity := "warning"
		if !sameHost && len(present(changed, "tls.version", "tls.alpn", "tls.verified", "tls.verify_error")) == 0 {
			severity = "info"
		}
		findings = append(findings, finding("compare.tls_differs", severity, "high", "TLS differs: "+fields(changed, ids), "The TLS handshake negotiated different settings or the server presented a different certificate.", ids))
	}
	if ids := present(changed, "http.protocol", "http.status", "http.error"); len(ids) > 0 {
		findings = append(findings, finding("compare.http_differs", "warning", "high", "HTTP response differs: "+fields(changed, ids), "The two runs got a different protocol, status code or error.", ids))
	}
	var envIDs []string
	for _, row := range rows {
		if row.Area == "env" && row.State == "changed" {
			envIDs = append(envIDs, row.ID)
		}
	}
	if len(envIDs) > 0 {
		findings = append(findings, finding("compare.environment_differs", "info", "high", "The machines are set up differently: "+fields(changed, envIDs), "The DNS, proxy, route or certificate settings of the two machines differ. Compare the rows marked as changed.", envIDs))
	}
	if ids := present(changed, "run.target", "run.method"); len(ids) > 0 {
		findings = append(findings, finding("compare.target_differs", "info", "high", "The runs used different targets or methods", "Differences between the two targets are expected, for example staging and production.", ids))
	}
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := rank(findings[i].Severity), rank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	for i := range findings {
		findings[i].ID = fmt.Sprintf("fnd_%d", i+1)
	}
	if findings == nil {
		return []observe.Finding{}
	}
	return findings
}

func outcomeFinding(base, cand *observe.Run) (observe.Finding, bool) {
	if base.Status == cand.Status || (base.Status != "ok" && cand.Status != "ok") {
		return observe.Finding{}, false
	}
	failedName, failed := "candidate", cand
	if base.Status != "ok" {
		failedName, failed = "baseline", base
	}
	summary := fmt.Sprintf("The %s %s but the other run succeeded", failedName, failed.Status)
	if err := lastError(failed); err != nil {
		summary = fmt.Sprintf("The %s failed at %s (%s) but the other run succeeded", failedName, err.Phase, err.Category)
	}
	return finding("compare.outcome_differs", "error", "high", summary, "Only one of the two runs completed. Start with the phase where the failing run stopped.", []string{"run.status"}), true
}

func lastError(r *observe.Run) *observe.ErrorInfo {
	for i := len(r.Samples) - 1; i >= 0; i-- {
		hops := r.Samples[i].Hops
		for j := len(hops) - 1; j >= 0; j-- {
			if hops[j].Error != nil {
				return hops[j].Error
			}
		}
	}
	return nil
}

func timingFindings(timing []observe.CompareTiming) []observe.Finding {
	var notable []observe.CompareTiming
	var total *observe.CompareTiming
	setupMoved := false
	for i, row := range timing {
		if !row.Notable {
			continue
		}
		if row.Phase == observe.PhaseTotal {
			total = &timing[i]
			continue
		}
		notable = append(notable, row)
		if row.Phase == observe.PhaseDNS || row.Phase == observe.PhaseTCPConnect || row.Phase == observe.PhaseTLS || row.Phase == observe.PhaseProxyConnect {
			setupMoved = true
		}
	}
	if len(notable) == 0 && total != nil {
		notable = append(notable, *total)
	}
	var out []observe.Finding
	for _, row := range notable {
		label := report.PhaseLabel(row.Phase)
		summary := fmt.Sprintf("%s changed from %s to %s", label, report.FormatDuration(*row.BaselineMedianNS), report.FormatDuration(*row.CandidateMedianNS))
		explanation := "The medians differ by at least 20 ms and 1.5 times, and the samples of the two runs do not overlap."
		if row.Confidence == "low" {
			explanation = "The medians differ by at least 20 ms and 1.5 times, but one side measured this phase only once, so it may be noise. Later samples reuse the connection, so DNS, TCP and TLS are measured once per run."
		}
		rule, severity := "compare.phase_faster", "info"
		if *row.DeltaNS > 0 {
			rule, severity = "compare.phase_slower", "warning"
			if row.Confidence == "low" {
				severity = "info"
			}
			if row.Phase == observe.PhaseTTFBWait && !setupMoved {
				explanation += " DNS, TCP and TLS did not change notably, so the extra time is spent by the server or something behind it, not by the network setup."
			}
		}
		out = append(out, finding(rule, severity, row.Confidence, summary, explanation, []string{"timing." + string(row.Phase)}))
	}
	return out
}

func present(changed map[string]observe.CompareRow, ids ...string) []string {
	var out []string
	for _, id := range ids {
		if _, ok := changed[id]; ok {
			out = append(out, id)
		}
	}
	return out
}

func fields(changed map[string]observe.CompareRow, ids []string) string {
	names := make([]string, 0, len(ids))
	for _, id := range ids {
		if row, ok := changed[id]; ok {
			names = append(names, strings.ReplaceAll(row.Field, "_", " "))
		}
	}
	return strings.Join(names, ", ")
}

func joinAnd(items []string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " and " + items[len(items)-1]
}

func rank(severity string) int {
	switch severity {
	case "error":
		return 0
	case "warning":
		return 1
	default:
		return 2
	}
}

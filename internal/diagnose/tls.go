package diagnose

import (
	"fmt"
	"sort"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

var tlsRules = map[string]bool{
	"dns.slow": true, "dns.failed": true, "conn.failed": true, "ip.family_fallback": true, "ip.address_failed": true,
	"tls.slow_vs_rtt": true, "tls.expiring": true, "tls.verify_failed": true, "tls.insecure": true,
}

func EvaluateTLS(report *observe.TLSReport) []observe.Finding {
	if report == nil {
		return []observe.Finding{}
	}
	target := "https://" + report.Target + "/"
	hop := observe.Hop{URL: target, DNS: report.DNS, ConnectAttempts: report.ConnectAttempts, TLS: report.TLS, Phases: report.Phases, Error: report.Error}
	run := &observe.Run{Target: target, Status: report.Status, Insecure: report.Insecure, DurationNS: report.DurationNS, Samples: []observe.Sample{{Index: 1, Status: report.Status, Hops: []observe.Hop{hop}}}}
	expired := report.TLS != nil && len(report.TLS.Chain) > 0 && report.TLS.Chain[0].NotAfter.Before(report.StartedAt)
	verifyFailed := !report.Insecure && report.TLS != nil && report.TLS.VerifyError != nil
	findings := []observe.Finding{}
	for _, f := range Evaluate(run, target) {
		if !tlsRules[f.RuleID] {
			continue
		}
		if f.RuleID == "tls.expiring" && expired {
			if verifyFailed {
				continue
			}
			f.Summary = "The certificate has expired"
			f.Explanation = "The certificate's validity period ended before this check."
		}
		f.Limitations = []string{"This is one connection from this machine. Other addresses or networks may behave differently."}
		findings = append(findings, f)
	}
	if f := clientCertFinding(report, target); f != nil {
		findings = append(findings, *f)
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

func clientCertFinding(report *observe.TLSReport, target string) *observe.Finding {
	client := report.ClientCertificate
	if !client.Requested {
		return nil
	}
	severity, confidence := "info", "high"
	summary := "The server asked for a client certificate"
	explanation := "The server did not reject this connection within 250 ms of the handshake, which does not prove that it accepted it."
	switch client.Outcome {
	case "rejected":
		severity = "error"
		summary = "The server rejected the connection because no client certificate was sent"
		explanation = "The server asked for a client certificate and then ended the connection with a TLS alert."
		if client.Provided {
			summary = "The server rejected the connection after asking for a client certificate"
		}
	case "connection_closed":
		severity, confidence = "error", "medium"
		summary = "The server closed the connection after asking for a client certificate"
		explanation = "No TLS alert arrived, so the reason is not certain. A missing or unaccepted client certificate is the most common one."
	}
	f := base("tls.client_cert_requested", severity, confidence, summary, explanation, target, evid(&observe.Hop{Phases: report.Phases}, observe.PhaseTLS))
	f.Limitations = []string{"A server can also check the client certificate later, when it receives a request."}
	f.Next = []string{"lagtrace tls " + report.Target + " --cert client.pem --key client-key.pem"}
	return &f
}

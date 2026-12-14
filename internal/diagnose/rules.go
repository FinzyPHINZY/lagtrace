package diagnose

import (
	"fmt"
	"math"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

type rule struct {
	id      string
	version int
	eval    func(*observe.Run) []observe.Finding
}

var rules = []rule{
	{id: "ttfb.dominant", version: 1, eval: bind(evalTTFBDominant)},
	{id: "ttfb.persists_warm", version: 1, eval: bind(evalTTFBPersistsWarm)},
	{id: "setup.dominant", version: 1, eval: bind(evalSetupDominant)},
	{id: "dns.slow", version: 1, eval: bind(evalDNSSlow)},
	{id: "tls.slow_vs_rtt", version: 1, eval: bind(evalTLSSlow)},
	{id: "body.dominant", version: 1, eval: bind(evalBodyDominant)},
	{id: "body.truncated", version: 1, eval: bind(evalBodyTruncated)},
	{id: "ip.family_fallback", version: 1, eval: bind(evalFamilyFallback)},
	{id: "ip.address_failed", version: 1, eval: bind(evalAddressFailed)},
	{id: "redirect.overhead", version: 1, eval: bind(evalRedirectOverhead)},
	{id: "tls.expiring", version: 1, eval: bind(evalTLSExpiring)},
	{id: "tls.verify_failed", version: 1, eval: bind(evalTLSVerifyFailed)},
	{id: "tls.insecure", version: 1, eval: bind(evalTLSInsecure)},
	{id: "conn.failed", version: 1, eval: bind(evalConnectFailed)},
	{id: "dns.failed", version: 1, eval: bind(evalDNSFailed)},
	{id: "http.status", version: 1, eval: bind(evalHTTPStatus)},
	{id: "proxy.in_path", version: 1, eval: bind(evalProxyInPath)},
}

func bind(eval func(*observe.Run, string) []observe.Finding) func(*observe.Run) []observe.Finding {
	return func(run *observe.Run) []observe.Finding { return eval(run, run.Target) }
}

func Evaluate(run *observe.Run, target string) []observe.Finding {
	if run == nil {
		return []observe.Finding{}
	}
	if target == "" {
		target = run.Target
	}
	target = redactTarget(target)
	copy := *run
	copy.Target = target
	var findings []observe.Finding
	for _, r := range rules {
		for _, finding := range r.eval(&copy) {
			finding.RuleID = r.id
			finding.RuleVersion = r.version
			findings = append(findings, finding)
		}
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
	if findings == nil {
		return []observe.Finding{}
	}
	return findings
}

func base(id, severity, confidence, summary, explanation, target string, evidence []string) observe.Finding {
	return observe.Finding{RuleID: id, RuleVersion: 1, Severity: severity, Confidence: confidence, Summary: summary, Explanation: explanation, Evidence: unique(evidence), Limitations: []string{"Measurements describe this request path and may vary across samples."}, Next: []string{"lagtrace diagnose " + target + " --samples 5"}}
}

func severityRank(s string) int {
	switch s {
	case "error":
		return 0
	case "warning":
		return 1
	default:
		return 2
	}
}
func redactTarget(target string) string {
	r := security.NewRedactor(nil, nil)
	if u, err := url.Parse(target); err == nil && u.Scheme != "" {
		return r.URL(u)
	}
	return r.URLString(target)
}

type hopRef struct {
	sample int
	hop    int
	value  *observe.Hop
}

func allHops(run *observe.Run) []hopRef {
	var result []hopRef
	for si := range run.Samples {
		for hi := range run.Samples[si].Hops {
			result = append(result, hopRef{si, hi, &run.Samples[si].Hops[hi]})
		}
	}
	return result
}
func primaryHop(run *observe.Run) *observe.Hop {
	for si := range run.Samples {
		if len(run.Samples[si].Hops) > 0 {
			return &run.Samples[si].Hops[0]
		}
	}
	return nil
}
func finalHop(run *observe.Run) *observe.Hop {
	for si := range run.Samples {
		if len(run.Samples[si].Hops) > 0 {
			return &run.Samples[si].Hops[len(run.Samples[si].Hops)-1]
		}
	}
	return nil
}
func obs(h *observe.Hop, p observe.Phase) *observe.Observation {
	if h == nil {
		return nil
	}
	return h.Phases[p]
}
func duration(h *observe.Hop, p observe.Phase) (int64, bool) {
	o := obs(h, p)
	if o == nil || o.DurationNS == nil || o.StartNS == nil {
		return 0, false
	}
	return *o.DurationNS, true
}
func evid(h *observe.Hop, phases ...observe.Phase) []string {
	var ids []string
	for _, p := range phases {
		if o := obs(h, p); o != nil && o.ID != "" {
			ids = append(ids, o.ID)
		}
	}
	return ids
}
func evidenceForAttempts(h *observe.Hop) []string { return evid(h, observe.PhaseTCPConnect) }
func unique(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
func sampleFinal(sample *observe.Sample) *observe.Hop {
	if sample == nil || len(sample.Hops) == 0 {
		return nil
	}
	return &sample.Hops[len(sample.Hops)-1]
}
func fmtMS(ns int64) string {
	return fmt.Sprintf("%d ms", int64(math.Round(float64(ns)/float64(time.Millisecond))))
}

func evalTTFBDominant(run *observe.Run, target string) []observe.Finding {
	h := primaryHop(run)
	ttfb, ok := duration(h, observe.PhaseTTFBWait)
	total, totalOK := duration(h, observe.PhaseTotal)
	if !ok || !totalOK || total <= 0 || ttfb < TTFBDominantMin.Nanoseconds() || float64(ttfb)/float64(total) < TTFBDominantShare {
		return nil
	}
	pct := int(math.Round(float64(ttfb) * 100 / float64(total)))
	f := base("ttfb.dominant", "warning", "high", fmt.Sprintf("Waiting for first byte dominates (%d%% of total)", pct), "The measured wait for the first response byte accounted for most of this hop's elapsed time. This timing includes the network path and any remote processing before the response.", target, evid(h, observe.PhaseTTFBWait, observe.PhaseTotal))
	f.Limitations = []string{"Client-side timing cannot tell application, database or upstream proxy apart."}
	return []observe.Finding{f}
}

func evalTTFBPersistsWarm(run *observe.Run, target string) []observe.Finding {
	if len(run.Samples) < 2 {
		return nil
	}
	if run.Samples[0].Status != "ok" {
		return nil
	}
	cold := sampleFinal(&run.Samples[0])
	coldNS, ok := duration(cold, observe.PhaseTTFBWait)
	if !ok || coldNS <= 0 {
		return nil
	}
	warm := measuredFromSamples(run, observe.PhaseTTFBWait, 1)
	if len(warm) == 0 {
		return nil
	}
	sort.Slice(warm, func(i, j int) bool { return warm[i].ns < warm[j].ns })
	median := warm[(len(warm)-1)/2].ns
	if math.Abs(float64(median-coldNS))/float64(coldNS) > WarmPersistTolerance {
		return nil
	}
	ev := evid(cold, observe.PhaseTTFBWait)
	for _, v := range warm {
		ev = append(ev, evid(v.h, observe.PhaseTTFBWait)...)
	}
	return []observe.Finding{base("ttfb.persists_warm", "warning", "high", "First-byte wait persisted on warm samples", "The warm-sample median was within 20% of the initial first-byte wait, so connection setup alone does not explain the measured delay.", target, ev)}
}
func measuredFromSamples(run *observe.Run, phase observe.Phase, start int) []struct {
	h  *observe.Hop
	ns int64
} {
	var out []struct {
		h  *observe.Hop
		ns int64
	}
	for i := start; i < len(run.Samples); i++ {
		if run.Samples[i].Status != "ok" {
			continue
		}
		h := sampleFinal(&run.Samples[i])
		if ns, ok := duration(h, phase); ok {
			out = append(out, struct {
				h  *observe.Hop
				ns int64
			}{h, ns})
		}
	}
	return out
}

func evalSetupDominant(run *observe.Run, target string) []observe.Finding {
	h := primaryHop(run)
	total, ok := duration(h, observe.PhaseTotal)
	if !ok || total <= 0 {
		return nil
	}
	var sum int64
	var phases []observe.Phase
	for _, p := range []observe.Phase{observe.PhaseDNS, observe.PhaseTCPConnect, observe.PhaseTLS} {
		if n, measured := duration(h, p); measured {
			sum += n
			phases = append(phases, p)
		}
	}
	if sum < SetupDominantMin.Nanoseconds() || float64(sum)/float64(total) < SetupDominantShare {
		return nil
	}
	phases = append(phases, observe.PhaseTotal)
	return []observe.Finding{base("setup.dominant", "warning", "medium", "Connection setup dominated this hop", "DNS, TCP and TLS measurements together accounted for at least half of the hop time. Compare additional samples to see how setup changes on a warm connection.", target, evid(h, phases...))}
}
func evalDNSSlow(run *observe.Run, target string) []observe.Finding {
	h := primaryHop(run)
	ns, ok := duration(h, observe.PhaseDNS)
	if !ok || ns < DNSSlow.Nanoseconds() {
		return nil
	}
	return []observe.Finding{base("dns.slow", "warning", "medium", "Name resolution took "+fmtMS(ns), "The measured DNS phase was at least 200 ms for this request path.", target, evid(h, observe.PhaseDNS))}
}
func evalTLSSlow(run *observe.Run, target string) []observe.Finding {
	h := primaryHop(run)
	tcp, tok := duration(h, observe.PhaseTCPConnect)
	tls, lok := duration(h, observe.PhaseTLS)
	if !tok || !lok || tcp <= 0 || tls < TLSSlowMin.Nanoseconds() || tls <= int64(TLSvsRTTFactor)*tcp {
		return nil
	}
	return []observe.Finding{base("tls.slow_vs_rtt", "info", "medium", "TLS handshake took "+fmtMS(tls), "The TLS handshake measurement exceeded four times the TCP connect duration. This comparison describes observed timings and does not identify a specific remote cause.", target, evid(h, observe.PhaseTLS, observe.PhaseTCPConnect))}
}
func evalBodyDominant(run *observe.Run, target string) []observe.Finding {
	h := finalHop(run)
	body, bok := duration(h, observe.PhaseBodyDownload)
	total, tok := duration(h, observe.PhaseTotal)
	if !bok || !tok || total <= 0 || float64(body)/float64(total) < BodyDominantShare {
		return nil
	}
	summary := "Body download dominated this hop"
	if h.HTTP != nil && body > 0 {
		rate := float64(h.HTTP.ResponseBytes) * float64(time.Second) / float64(body)
		summary = fmt.Sprintf("Body download dominated this hop (%.1f bytes/s)", rate)
	}
	return []observe.Finding{base("body.dominant", "info", "medium", summary, "The body download phase accounted for at least half of this hop's elapsed time.", target, evid(h, observe.PhaseBodyDownload, observe.PhaseTotal))}
}
func evalBodyTruncated(run *observe.Run, target string) []observe.Finding {
	h := finalHop(run)
	if h == nil || h.HTTP == nil || !h.HTTP.Truncated {
		return nil
	}
	return []observe.Finding{base("body.truncated", "info", "high", "Response body reached the configured byte limit", "The response body was stopped at the configured maximum size.", target, evid(h, observe.PhaseBodyDownload, observe.PhaseTotal))}
}

func evalFamilyFallback(run *observe.Run, target string) []observe.Finding {
	for _, ref := range allHops(run) {
		h := ref.value
		var failed *observe.ConnectAttempt
		var winner *observe.ConnectAttempt
		for i := range h.ConnectAttempts {
			a := &h.ConnectAttempts[i]
			if a.Outcome == observe.ConnectConnected {
				winner = a
				break
			}
		}
		if winner == nil {
			continue
		}
		for i := range h.ConnectAttempts {
			a := &h.ConnectAttempts[i]
			if isFailedAttempt(a.Outcome) && a.Family != winner.Family {
				failed = a
				break
			}
		}
		if failed == nil {
			continue
		}
		cost := winner.StartNS - failed.StartNS
		if cost < 0 {
			cost = 0
		}
		families := map[string]string{"ipv4": "IPv4", "ipv6": "IPv6"}
		summary := fmt.Sprintf("%s connection failed; %s fallback cost %d ms", families[failed.Family], families[winner.Family], int(math.Round(float64(cost)/float64(time.Millisecond))))
		return []observe.Finding{base("ip.family_fallback", "info", "high", summary, "A failed connection attempt in one address family was followed by a successful attempt in the other family.", target, evidenceForAttempts(h))}
	}
	return nil
}
func evalAddressFailed(run *observe.Run, target string) []observe.Finding {
	for _, ref := range allHops(run) {
		h := ref.value
		connected, failed := false, false
		for _, a := range h.ConnectAttempts {
			connected = connected || a.Outcome == observe.ConnectConnected
			failed = failed || isFailedAttempt(a.Outcome)
		}
		if connected && failed {
			return []observe.Finding{base("ip.address_failed", "warning", "medium", "A connection address failed before another address succeeded", "At least one address attempt failed while a different address connected successfully.", target, evidenceForAttempts(h))}
		}
	}
	return nil
}
func isFailedAttempt(outcome observe.ConnectOutcome) bool {
	return outcome == observe.ConnectRefused || outcome == observe.ConnectTimeout || outcome == observe.ConnectUnreachable || outcome == observe.ConnectError
}

func evalRedirectOverhead(run *observe.Run, target string) []observe.Finding {
	if run.DurationNS <= 0 {
		return nil
	}
	var total int64
	var ev []string
	for si := range run.Samples {
		hops := run.Samples[si].Hops
		for i := 0; i+1 < len(hops); i++ {
			if hops[i+1].RedirectParent == nil || *hops[i+1].RedirectParent != hops[i].ID {
				continue
			}
			if n, ok := duration(&hops[i], observe.PhaseTotal); ok {
				total += n
				if o := obs(&hops[i], observe.PhaseTotal); o != nil {
					ev = append(ev, o.ID)
				}
			}
		}
	}
	if len(ev) == 0 || float64(total)/float64(run.DurationNS) < RedirectOverheadShare {
		return nil
	}
	pct := int(math.Round(float64(total) * 100 / float64(run.DurationNS)))
	return []observe.Finding{base("redirect.overhead", "info", "medium", fmt.Sprintf("Redirect hops accounted for %d%% of run time", pct), "The measured time spent on followed redirect hops was at least one quarter of the run duration.", target, ev)}
}

func evalTLSExpiring(run *observe.Run, target string) []observe.Finding {
	var h *observe.Hop
	for _, ref := range allHops(run) {
		if ref.value.TLS != nil && ref.value.TLS.DaysRemaining != nil && (h == nil || *ref.value.TLS.DaysRemaining < *h.TLS.DaysRemaining) {
			h = ref.value
		}
	}
	if h == nil || h.TLS == nil || h.TLS.DaysRemaining == nil || *h.TLS.DaysRemaining >= CertExpiringWarnDays {
		return nil
	}
	severity := "warning"
	if *h.TLS.DaysRemaining < CertExpiringErrorDays {
		severity = "error"
	}
	return []observe.Finding{base("tls.expiring", severity, "high", fmt.Sprintf("TLS certificate expires in %d days", *h.TLS.DaysRemaining), "The peer certificate validity period ends within the configured warning window.", target, evid(h, observe.PhaseTLS))}
}
func evalTLSVerifyFailed(run *observe.Run, target string) []observe.Finding {
	if run.Insecure {
		return nil
	}
	var h *observe.Hop
	for _, ref := range allHops(run) {
		if ref.value.TLS != nil && ref.value.TLS.VerifyError != nil {
			h = ref.value
			break
		}
	}
	if h == nil {
		return nil
	}
	sans := []string{}
	if len(h.TLS.Chain) > 0 {
		sans = h.TLS.Chain[0].SANs
	}
	summary := fmt.Sprintf("TLS certificate verification failed (%s) for %s; certificate names: %s", h.TLS.VerifyError.Category, h.TLS.ServerName, strings.Join(sans, ", "))
	return []observe.Finding{base("tls.verify_failed", "error", "high", summary, "The peer certificate did not pass the configured trust and name checks.", target, evid(h, observe.PhaseTLS))}
}
func evalTLSInsecure(run *observe.Run, target string) []observe.Finding {
	if !run.Insecure {
		return nil
	}
	for _, ref := range allHops(run) {
		h := ref.value
		if obs(h, observe.PhaseTLS) != nil {
			return []observe.Finding{base("tls.insecure", "warning", "high", "The --insecure option was enabled", "Certificate verification is disabled for TLS hops in this run.", target, evid(h, observe.PhaseTLS))}
		}
	}
	return nil
}

func evalConnectFailed(run *observe.Run, target string) []observe.Finding {
	for _, ref := range allHops(run) {
		if ref.value.Error == nil {
			continue
		}
		category := ref.value.Error.Category
		if category != observe.ErrorConnectRefused && category != observe.ErrorConnectTimeout && category != observe.ErrorConnectUnreachable && category != observe.ErrorConnectFailure {
			continue
		}
		connected := false
		for _, a := range ref.value.ConnectAttempts {
			connected = connected || a.Outcome == observe.ConnectConnected
		}
		if connected {
			continue
		}
		return []observe.Finding{base("conn.failed", "error", "high", "TCP connection failed ("+string(category)+")", "No connection attempt reached the selected destination.", target, evid(ref.value, observe.PhaseTCPConnect))}
	}
	return nil
}
func evalDNSFailed(run *observe.Run, target string) []observe.Finding {
	for _, ref := range allHops(run) {
		if ref.value.Error == nil {
			continue
		}
		category := ref.value.Error.Category
		switch category {
		case observe.ErrorDNSNXDomain, observe.ErrorDNSServfail, observe.ErrorDNSTimeout, observe.ErrorDNSNoAddress, observe.ErrorDNSFailure:
			return []observe.Finding{base("dns.failed", "error", "high", "DNS lookup failed ("+string(category)+")", "The resolver did not return a usable address for this hop.", target, evid(ref.value, observe.PhaseDNS))}
		}
	}
	return nil
}
func evalHTTPStatus(run *observe.Run, target string) []observe.Finding {
	h := finalHop(run)
	if h == nil || h.HTTP == nil || (h.HTTP.Status >= 200 && h.HTTP.Status < 400) {
		return nil
	}
	return []observe.Finding{base("http.status", "info", "high", fmt.Sprintf("HTTP response status was %d", h.HTTP.Status), "The final HTTP response used a non-success status code. Status expectations are evaluated separately.", target, evid(h, observe.PhaseTTFBWait, observe.PhaseBodyDownload, observe.PhaseTotal))}
}
func evalProxyInPath(run *observe.Run, target string) []observe.Finding {
	for _, ref := range allHops(run) {
		if ref.value.Proxy != nil {
			return []observe.Finding{base("proxy.in_path", "info", "high", "A proxy was in the request path", "The connection was routed through the configured or environment-selected proxy.", target, evid(ref.value, observe.PhaseTCPConnect, observe.PhaseProxyConnect))}
		}
	}
	return nil
}

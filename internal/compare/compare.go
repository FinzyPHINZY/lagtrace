package compare

import (
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func Compare(base, cand *observe.Run) ([]observe.CompareRow, []observe.CompareTiming, []observe.Finding) {
	rows := buildRows(base, cand)
	timing := buildTiming(base, cand)
	return rows, timing, evaluate(base, cand, rows, timing)
}

type fact struct {
	area, field string
	get         func(*observe.Run) any
}

var runFacts = []fact{
	{"run", "target", func(r *observe.Run) any { return r.Target }},
	{"run", "method", func(r *observe.Run) any { return r.Method }},
	{"run", "status", func(r *observe.Run) any { return r.Status }},
	{"run", "samples", func(r *observe.Run) any { return strconv.Itoa(len(r.Samples)) }},
	{"run", "tool_version", func(r *observe.Run) any { return r.Tool.Version }},
	{"run", "os", func(r *observe.Run) any { return r.Vantage.OS }},
	{"run", "arch", func(r *observe.Run) any { return r.Vantage.Arch }},
	{"run", "host", func(r *observe.Run) any { return r.Vantage.HostnameHash }},
}

var envFacts = []struct {
	field string
	get   func(*observe.Environment) any
}{
	{"dns_servers", func(e *observe.Environment) any {
		if e.DNSServers == nil {
			return "unknown"
		}
		return nonNil(e.DNSServers)
	}},
	{"dns_search", func(e *observe.Environment) any { return nonNil(e.DNSSearch) }},
	{"dns_ndots", func(e *observe.Environment) any { return optInt(e.DNSNdots) }},
	{"hosts_entry", func(e *observe.Environment) any { return nonNil(e.HostsEntry) }},
	{"proxy_env", func(e *observe.Environment) any {
		out := []string{}
		for _, v := range e.ProxyEnv {
			out = append(out, v.Name+"="+v.Value)
		}
		return out
	}},
	{"ipv4_route", func(e *observe.Environment) any { return optBool(e.IPv4Route) }},
	{"ipv6_route", func(e *observe.Environment) any { return optBool(e.IPv6Route) }},
	{"ca_source", func(e *observe.Environment) any { return e.CASource }},
	{"ssl_cert_file", func(e *observe.Environment) any { return e.SSLCertFile }},
	{"ssl_cert_dir", func(e *observe.Environment) any { return e.SSLCertDir }},
}

var hopFacts = []struct {
	area, field string
	get         func(*observe.Hop) []string
}{
	{"dns", "path", func(h *observe.Hop) []string {
		if h.DNS == nil {
			return nil
		}
		return []string{h.DNS.Path}
	}},
	{"dns", "server", func(h *observe.Hop) []string {
		if h.DNS == nil {
			return nil
		}
		return []string{h.DNS.Server}
	}},
	{"dns", "addrs", func(h *observe.Hop) []string {
		if h.DNS == nil {
			return nil
		}
		out := []string{}
		for _, a := range h.DNS.Addrs {
			out = append(out, a.String())
		}
		return out
	}},
	{"dns", "cname_chain", func(h *observe.Hop) []string {
		if h.DNS == nil || len(h.DNS.CNAMEChain) == 0 {
			return nil
		}
		return []string{strings.Join(h.DNS.CNAMEChain, " → ")}
	}},
	{"connect", "family", func(h *observe.Hop) []string {
		for _, a := range h.ConnectAttempts {
			if a.Outcome == observe.ConnectConnected {
				return []string{a.Family}
			}
		}
		return nil
	}},
	{"connect", "failed_attempts", func(h *observe.Hop) []string {
		n := 0
		for _, a := range h.ConnectAttempts {
			if a.Outcome != observe.ConnectConnected && a.Outcome != observe.ConnectCancelledLostRace {
				n++
			}
		}
		return []string{strconv.Itoa(n)}
	}},
	{"tls", "version", tlsFact(func(t *observe.TLSInfo) string { return t.Version })},
	{"tls", "alpn", tlsFact(func(t *observe.TLSInfo) string { return t.ALPN })},
	{"tls", "verified", tlsFact(func(t *observe.TLSInfo) string { return strconv.FormatBool(t.Verified) })},
	{"tls", "verify_error", tlsFact(func(t *observe.TLSInfo) string {
		if t.VerifyError == nil {
			return "none"
		}
		return t.VerifyError.Category
	})},
	{"tls", "leaf_sha256", tlsFact(func(t *observe.TLSInfo) string {
		if len(t.Chain) == 0 {
			return ""
		}
		return t.Chain[0].SHA256
	})},
	{"tls", "leaf_issuer", tlsFact(func(t *observe.TLSInfo) string {
		if len(t.Chain) == 0 {
			return ""
		}
		return t.Chain[0].Issuer
	})},
	{"tls", "days_remaining", tlsFact(func(t *observe.TLSInfo) string {
		if t.DaysRemaining == nil {
			return ""
		}
		return strconv.Itoa(*t.DaysRemaining)
	})},
	{"http", "protocol", func(h *observe.Hop) []string {
		if h.HTTP == nil {
			return nil
		}
		return []string{h.HTTP.Protocol}
	}},
	{"http", "status", func(h *observe.Hop) []string {
		if h.HTTP == nil {
			return nil
		}
		return []string{strconv.Itoa(h.HTTP.Status)}
	}},
	{"http", "proxy", func(h *observe.Hop) []string {
		if h.Proxy == nil {
			return []string{"none"}
		}
		return []string{h.Proxy.URL}
	}},
	{"http", "error", func(h *observe.Hop) []string {
		if h.Error == nil {
			return []string{"none"}
		}
		return []string{fmt.Sprintf("%s (%s)", h.Error.Category, h.Error.Phase)}
	}},
}

func tlsFact(get func(*observe.TLSInfo) string) func(*observe.Hop) []string {
	return func(h *observe.Hop) []string {
		if h.TLS == nil {
			return nil
		}
		if v := get(h.TLS); v != "" {
			return []string{v}
		}
		return nil
	}
}

func buildRows(base, cand *observe.Run) []observe.CompareRow {
	var rows []observe.CompareRow
	add := func(area, field string, b, c any, recorded bool) {
		state := "same"
		switch {
		case !recorded:
			state = "not_recorded"
		case !reflect.DeepEqual(b, c):
			state = "changed"
		}
		rows = append(rows, observe.CompareRow{ID: area + "." + field, Area: area, Field: field, Baseline: b, Candidate: c, State: state})
	}
	for _, f := range runFacts {
		add(f.area, f.field, f.get(base), f.get(cand), true)
	}
	for _, f := range envFacts {
		var b, c any
		if base.Environment != nil {
			b = f.get(base.Environment)
		}
		if cand.Environment != nil {
			c = f.get(cand.Environment)
		}
		add("env", f.field, b, c, base.Environment != nil && cand.Environment != nil)
	}
	for _, f := range hopFacts {
		add(f.area, f.field, finalHopSet(base, f.get), finalHopSet(cand, f.get), true)
	}
	add("redirects", "chain", redirectChain(base), redirectChain(cand), true)
	return rows
}

func finalHopSet(r *observe.Run, get func(*observe.Hop) []string) []string {
	out := []string{}
	for i := range r.Samples {
		hops := r.Samples[i].Hops
		if len(hops) == 0 {
			continue
		}
		for _, v := range get(&hops[len(hops)-1]) {
			if !slices.Contains(out, v) {
				out = append(out, v)
			}
		}
	}
	sort.Strings(out)
	return out
}

func redirectChain(r *observe.Run) []string {
	out := []string{}
	if len(r.Samples) == 0 {
		return out
	}
	for _, h := range r.Samples[0].Hops {
		if h.RetryIndex == 0 {
			out = append(out, h.URL)
		}
	}
	return out
}

func targetHost(target string) string {
	if u, err := url.Parse(target); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return target
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

func optInt(v *int) any {
	if v == nil {
		return nil
	}
	return strconv.Itoa(*v)
}

func optBool(v *bool) any {
	if v == nil {
		return "unknown"
	}
	return strconv.FormatBool(*v)
}

package inspect

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
)

type DNSSpec struct {
	Target       string
	Name         string
	Types        []string
	Resolver     string
	Compare      []string
	Timeout      time.Duration
	Tool         observe.ToolInfo
	Configured   func() ([]string, error)
	SystemLookup func(ctx context.Context, network, name string) ([]netip.Addr, error)
}

func DNS(ctx context.Context, spec DNSSpec) *observe.DNSReport {
	if spec.Timeout <= 0 {
		spec.Timeout = 5 * time.Second
	}
	if spec.Configured == nil {
		spec.Configured = dnsprobe.ConfiguredServers
	}
	if spec.SystemLookup == nil {
		spec.SystemLookup = net.DefaultResolver.LookupNetIP
	}
	clk, ids := observe.NewClock(), &observe.IDGen{}
	report := &observe.DNSReport{
		SchemaVersion: "1", Kind: "dns", Tool: spec.Tool, ID: ids.Next("run"), StartedAt: clk.Start(), Target: spec.Target, Name: spec.Name, Status: "failed", Source: "resolver",
		Vantage: observe.Vantage{OS: runtime.GOOS, Arch: runtime.GOARCH}, Servers: []observe.DNSServer{}, Lookups: []observe.DNSLookup{}, Notes: []string{}, Findings: []observe.Finding{},
	}
	servers := []string{spec.Resolver}
	if len(spec.Compare) > 0 {
		report.Source, servers = "compared", spec.Compare
	} else if spec.Resolver == "" {
		report.Source = "configured"
		var err error
		if servers, err = spec.Configured(); err != nil || len(servers) == 0 {
			message := "no DNS server is configured on this computer; choose one with --resolver"
			if err != nil {
				message = "cannot read this computer's DNS servers; choose one with --resolver"
			}
			report.Error = &observe.ErrorInfo{Category: observe.ErrorDNSFailure, Phase: observe.PhaseDNS, Message: message}
			report.DurationNS = clk.Now()
			return report
		}
	}
	for _, server := range servers {
		report.Servers = append(report.Servers, observe.DNSServer{Address: server, Local: dnsprobe.IsLocal(server)})
	}
	if name := strings.TrimSuffix(spec.Name, "."); name != "" && !strings.Contains(name, ".") {
		report.Notes = append(report.Notes, "This name has no dot. Search domains are not applied, so apps on this computer may look up a longer name.")
	}

	runCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()
	groups := [][]string{servers}
	if report.Source == "compared" {
		groups = nil
		for _, server := range servers {
			groups = append(groups, []string{server})
		}
	}
	report.Lookups = make([]observe.DNSLookup, len(spec.Types)*len(groups))
	var wg sync.WaitGroup
	for i, qtype := range spec.Types {
		for j, group := range groups {
			wg.Add(1)
			go func() {
				defer wg.Done()
				report.Lookups[i*len(groups)+j] = dnsprobe.Lookup(runCtx, clk, ids, spec.Name, qtype, group)
			}()
		}
	}
	if network := addressNetwork(spec.Types); network != "" && report.Source == "configured" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			report.SystemLookup = systemLookup(runCtx, clk, ids, network, spec)
		}()
	}
	wg.Wait()
	report.DurationNS = clk.Now()

	var failure *observe.ErrorInfo
	incomplete := false
	for _, lookup := range report.Lookups {
		incomplete = incomplete || report.Source == "compared" && lookup.Outcome != "answered" && lookup.Outcome != "no_records"
		if lookup.Outcome == "answered" {
			report.Status = "ok"
		}
		if failure == nil {
			failure = lookup.Error
		}
	}
	if incomplete {
		report.Status = "failed"
	}
	switch {
	case ctx.Err() != nil:
		report.Status = "interrupted"
		report.Error = &observe.ErrorInfo{Category: observe.ErrorCancelled, Phase: observe.PhaseDNS, Message: "DNS lookup cancelled"}
	case report.Status == "ok":
	case failure != nil:
		report.Error = failure
	default:
		report.Error = &observe.ErrorInfo{Category: observe.ErrorDNSNoRecords, Phase: observe.PhaseDNS, Message: "the name has no records of the requested types"}
	}
	return report
}

func addressNetwork(types []string) string {
	v4, v6 := slices.Contains(types, "A"), slices.Contains(types, "AAAA")
	switch {
	case v4 && v6:
		return "ip"
	case v4:
		return "ip4"
	case v6:
		return "ip6"
	}
	return ""
}

func systemLookup(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, network string, spec DNSSpec) *observe.SystemLookup {
	result := &observe.SystemLookup{ID: ids.Next("sys"), StartNS: clk.Now(), Outcome: "answered", Addresses: []netip.Addr{}}
	addresses, err := spec.SystemLookup(ctx, network, spec.Name)
	result.DurationNS = clk.Now() - result.StartNS
	for _, address := range addresses {
		if address = address.Unmap(); !slices.Contains(result.Addresses, address) {
			result.Addresses = append(result.Addresses, address)
		}
	}
	if err == nil && len(result.Addresses) > 0 {
		return result
	}
	fail := func(outcome string, category observe.ErrorCategory, message string) *observe.SystemLookup {
		result.Outcome, result.Error = outcome, &observe.ErrorInfo{Category: category, Phase: observe.PhaseDNS, Message: message}
		return result
	}
	var dnsErr *net.DNSError
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return fail("cancelled", observe.ErrorCancelled, "system lookup cancelled")
	case ctx.Err() != nil || errors.As(err, &dnsErr) && dnsErr.IsTimeout:
		return fail("no_response", observe.ErrorDNSTimeout, "no answer before the timeout")
	case err == nil || errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		return fail("not_found", observe.ErrorDNSNoRecords, "the system lookup found no address")
	}
	return fail("failed", observe.ErrorDNSFailure, err.Error())
}

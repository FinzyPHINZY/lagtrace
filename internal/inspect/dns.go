package inspect

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
)

type DNSSpec struct {
	Target     string
	Name       string
	Types      []string
	Resolver   string
	Timeout    time.Duration
	Tool       observe.ToolInfo
	Configured func() ([]string, error)
}

func DNS(ctx context.Context, spec DNSSpec) *observe.DNSReport {
	if spec.Timeout <= 0 {
		spec.Timeout = 5 * time.Second
	}
	if spec.Configured == nil {
		spec.Configured = dnsprobe.ConfiguredServers
	}
	clk, ids := observe.NewClock(), &observe.IDGen{}
	report := &observe.DNSReport{
		SchemaVersion: "1", Kind: "dns", Tool: spec.Tool, ID: ids.Next("run"), StartedAt: clk.Start(), Target: spec.Target, Name: spec.Name, Status: "failed", Source: "resolver",
		Vantage: observe.Vantage{OS: runtime.GOOS, Arch: runtime.GOARCH}, Servers: []observe.DNSServer{}, Lookups: []observe.DNSLookup{}, Notes: []string{}, Findings: []observe.Finding{},
	}
	servers := []string{spec.Resolver}
	if spec.Resolver == "" {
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
	report.Lookups = make([]observe.DNSLookup, len(spec.Types))
	var wg sync.WaitGroup
	for i, qtype := range spec.Types {
		wg.Add(1)
		go func() {
			defer wg.Done()
			report.Lookups[i] = dnsprobe.Lookup(runCtx, clk, ids, spec.Name, qtype, servers)
		}()
	}
	wg.Wait()
	report.DurationNS = clk.Now()

	var failure *observe.ErrorInfo
	for _, lookup := range report.Lookups {
		if lookup.Outcome == "answered" {
			report.Status = "ok"
		}
		if failure == nil {
			failure = lookup.Error
		}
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

// Package dnsprobe resolves target names while retaining per-family timing and
// resolver evidence for the report.
package dnsprobe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

type Family int

const (
	FamilyAny Family = iota
	FamilyIPv4
	FamilyIPv6
)

type Options struct {
	Server          string
	Family          Family
	Timeout         time.Duration
	ResolutionDelay time.Duration
}

type lookuper interface {
	lookup(ctx context.Context, family, host string) ([]netip.Addr, *string, []string, error)
}

type queryResult struct {
	index int
	query observe.DNSQuery
	addrs []netip.Addr
	chain []string
	err   error
}

func Resolve(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, host string, opts Options) (*observe.DNSResult, *observe.ErrorInfo) {
	var l lookuper = systemLookuper{}
	result := &observe.DNSResult{Path: "system", Server: "system", Queries: []observe.DNSQuery{}, CNAMEChain: []string{}, Addrs: []netip.Addr{}}
	if opts.Server != "" {
		l = &explicitLookuper{server: normalizeServer(opts.Server)}
		result.Path, result.Server = "explicit", opts.Server
	}
	return resolveWith(ctx, clk, ids, host, opts, l)
}

func resolveWith(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, host string, opts Options, l lookuper) (*observe.DNSResult, *observe.ErrorInfo) {
	result := &observe.DNSResult{Path: "system", Server: "system", Queries: []observe.DNSQuery{}, CNAMEChain: []string{}, Addrs: []netip.Addr{}}
	if explicit, ok := l.(*explicitLookuper); ok {
		result.Path = "explicit"
		result.Server = explicit.server
	}
	if clk == nil {
		clk = observe.NewClock()
	}
	if ids == nil {
		ids = &observe.IDGen{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	delay := opts.ResolutionDelay
	if delay <= 0 {
		delay = 50 * time.Millisecond
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var earlyCancel atomic.Bool

	types := []struct{ name, family string }{{"A", "ip4"}, {"AAAA", "ip6"}}
	if opts.Family == FamilyIPv4 {
		types = types[:1]
	}
	if opts.Family == FamilyIPv6 {
		types = types[1:]
	}
	ch := make(chan queryResult, len(types))
	for i, typ := range types {
		id := ids.Next("dns")
		go func(i int, id string, typ struct{ name, family string }) {
			start := clk.Now()
			q := observe.DNSQuery{ID: id, Type: typ.name, Server: result.Server, StartNS: start, Answers: []string{}}
			addrs, rcode, chain, err := l.lookup(lookupCtx, typ.family, host)
			if explicit, ok := l.(*explicitLookuper); ok {
				q.Server = explicit.queryServer(typ.family)
			}
			if rcode != nil {
				q.Rcode = rcode
			}
			for _, addr := range addrs {
				q.Answers = append(q.Answers, addr.String())
			}
			if earlyCancel.Load() && errors.Is(lookupCtx.Err(), context.Canceled) {
				q.Outcome = "abandoned"
			} else if err != nil {
				q.DurationNS = int64Ptr(clk.Now() - start)
				q.Outcome = "failed"
				q.Error = dnsErrorInfo(err, rcode)
			} else {
				q.DurationNS = int64Ptr(clk.Now() - start)
				q.Outcome = "answered"
			}
			ch <- queryResult{index: i, query: q, addrs: addrs, chain: chain, err: err}
		}(i, id, typ)
	}

	got := make([]*queryResult, len(types))
	remaining := len(types)
	var timer *time.Timer
	var timerC <-chan time.Time
	doneC := lookupCtx.Done()
	for remaining > 0 {
		select {
		case item := <-ch:
			copy := item
			got[item.index] = &copy
			remaining--
			if len(item.addrs) > 0 {
				if remaining > 0 && timer == nil {
					timer = time.NewTimer(delay)
					timerC = timer.C
				}
			}
		case <-timerC:
			earlyCancel.Store(true)
			cancel()
			timerC = nil
		case <-doneC:
			cancel()
			doneC = nil
		}
	}
	if timer != nil {
		timer.Stop()
	}
	// The channel is buffered, so abandoned workers can finish without blocking.
	for i := range got {
		if got[i] == nil {
			typ := types[i]
			got[i] = &queryResult{index: i, query: observe.DNSQuery{ID: ids.Next("dns"), Type: typ.name, Server: result.Server, StartNS: clk.Now(), Answers: []string{}, Outcome: "abandoned"}}
		}
		item := got[i]
		result.Queries = append(result.Queries, item.query)
		for _, addr := range item.addrs {
			if !containsAddr(result.Addrs, addr) {
				result.Addrs = append(result.Addrs, addr)
			}
		}
		for _, cname := range item.chain {
			if !containsString(result.CNAMEChain, cname) {
				result.CNAMEChain = append(result.CNAMEChain, cname)
			}
		}
	}
	if len(result.Addrs) > 0 {
		return result, nil
	}
	if ctx.Err() != nil {
		return result, &observe.ErrorInfo{Category: observe.ErrorCancelled, Phase: observe.PhaseDNS, Message: "DNS lookup cancelled"}
	}
	if errors.Is(lookupCtx.Err(), context.DeadlineExceeded) {
		return result, &observe.ErrorInfo{Category: observe.ErrorDNSTimeout, Phase: observe.PhaseDNS, Message: "DNS lookup timed out"}
	}
	for _, item := range got {
		if item.err != nil {
			info := dnsErrorInfo(item.err, item.query.Rcode)
			if info != nil {
				return result, info
			}
		}
	}
	label := "address"
	if opts.Family == FamilyIPv4 {
		label = "IPv4 address"
	}
	if opts.Family == FamilyIPv6 {
		label = "IPv6 address"
	}
	return result, &observe.ErrorInfo{Category: observe.ErrorDNSNoAddress, Phase: observe.PhaseDNS, Message: "DNS returned no " + label}
}

func dnsErrorInfo(err error, rcode *string) *observe.ErrorInfo {
	category := observe.ErrorDNSFailure
	if rcode != nil {
		switch *rcode {
		case "NXDOMAIN":
			category = observe.ErrorDNSNXDomain
		case "SERVFAIL":
			category = observe.ErrorDNSServfail
		}
	} else {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			if dnsErr.IsNotFound {
				category = observe.ErrorDNSNXDomain
			} else if dnsErr.IsTimeout {
				category = observe.ErrorDNSTimeout
			}
		} else if errors.Is(err, context.DeadlineExceeded) {
			category = observe.ErrorDNSTimeout
		} else if netErr := net.Error(nil); errors.As(err, &netErr) && netErr.Timeout() {
			category = observe.ErrorDNSTimeout
		}
	}
	return &observe.ErrorInfo{Category: category, Phase: observe.PhaseDNS, Message: err.Error()}
}

func normalizeServer(server string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(strings.Trim(server, "[]"), "53")
}

func int64Ptr(v int64) *int64 { return &v }
func containsAddr(addrs []netip.Addr, target netip.Addr) bool {
	for _, addr := range addrs {
		if addr == target {
			return true
		}
	}
	return false
}
func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

package inspect

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestDNS(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{
		"www.test": {A: []string{"192.0.2.1"}}, "broken.test": {Rcode: dns.RcodeServerFailure}, "bare": {A: []string{"192.0.2.2"}},
		"half.test": {A: []string{"192.0.2.3"}, RcodeFor: map[uint16]int{dns.TypeAAAA: dns.RcodeServerFailure}},
	})
	for _, tc := range []struct {
		name     string
		types    []string
		status   string
		category observe.ErrorCategory
		outcomes string
		note     string
	}{
		{"www.test", []string{"A", "AAAA"}, "ok", "", "answered,no_records", ""},
		{"www.test", []string{"MX", "TXT"}, "failed", observe.ErrorDNSNoRecords, "no_records,no_records", ""},
		{"missing.test", []string{"A", "AAAA"}, "failed", observe.ErrorDNSNXDomain, "nxdomain,nxdomain", ""},
		{"broken.test", []string{"A"}, "failed", observe.ErrorDNSServfail, "servfail", ""},
		{"half.test", []string{"A", "AAAA"}, "ok", "", "answered,servfail", ""},
		{"bare", []string{"A"}, "ok", "", "answered", "Search domains are not applied"},
	} {
		r := DNS(context.Background(), DNSSpec{Target: tc.name, Name: tc.name, Types: tc.types, Resolver: server.Addr(), Timeout: 2 * time.Second})
		var outcomes []string
		for _, l := range r.Lookups {
			outcomes = append(outcomes, l.Outcome)
		}
		category := observe.ErrorCategory("")
		if r.Error != nil {
			category = r.Error.Category
		}
		if r.Status != tc.status || category != tc.category || strings.Join(outcomes, ",") != tc.outcomes || !strings.Contains(strings.Join(r.Notes, " "), tc.note) || (tc.note == "" && len(r.Notes) != 0) {
			t.Errorf("%s %v: status %s error %v outcomes %v notes %v", tc.name, tc.types, r.Status, r.Error, outcomes, r.Notes)
		}
		if r.Kind != "dns" || r.SchemaVersion != "1" || r.Source != "resolver" || len(r.Servers) != 1 || !r.Servers[0].Local || r.DurationNS < 0 || r.ID == "" || r.StartedAt.IsZero() || r.Findings == nil {
			t.Errorf("%s: incomplete report %+v", tc.name, r)
		}
	}
}

func TestDNSConfiguredServers(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"www.test": {A: []string{"192.0.2.1"}}})
	spec := DNSSpec{Target: "www.test", Name: "www.test", Types: []string{"A"}, Timeout: 2 * time.Second}
	spec.Configured = func() ([]string, error) { return []string{server.Addr()}, nil }
	spec.SystemLookup = systemAnswer("192.0.2.1")
	if r := DNS(context.Background(), spec); r.Status != "ok" || r.Source != "configured" || r.Servers[0].Address != server.Addr() {
		t.Fatalf("%+v", r)
	}
	for _, configured := range []func() ([]string, error){func() ([]string, error) { return nil, nil }, func() ([]string, error) { return nil, errors.New("denied") }} {
		spec.Configured = configured
		if r := DNS(context.Background(), spec); r.Status != "failed" || r.Error == nil || !strings.Contains(r.Error.Message, "--resolver") || len(r.Lookups) != 0 {
			t.Fatalf("%+v", r)
		}
	}
}

func TestDNSTimeoutAndInterrupt(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"silent.test": {Drop: true}, "half.test": {A: []string{"192.0.2.1"}, DelayAAAA: time.Minute}})
	spec := DNSSpec{Target: "silent.test", Name: "silent.test", Types: []string{"A", "AAAA"}, Resolver: server.Addr(), Timeout: 100 * time.Millisecond}
	if r := DNS(context.Background(), spec); r.Status != "failed" || r.Error == nil || r.Error.Category != observe.ErrorDNSTimeout {
		t.Fatalf("%+v", r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	spec.Name, spec.Timeout = "half.test", 20*time.Second
	r := DNS(ctx, spec)
	if r.Status != "interrupted" || r.Lookups[0].Outcome != "answered" || r.Lookups[1].Outcome != "cancelled" || r.Error == nil || r.Error.Category != observe.ErrorCancelled {
		t.Fatalf("%+v", r)
	}
}

func systemAnswer(addresses ...string) func(context.Context, string, string) ([]netip.Addr, error) {
	return func(context.Context, string, string) ([]netip.Addr, error) {
		var result []netip.Addr
		for _, a := range addresses {
			result = append(result, netip.MustParseAddr(a))
		}
		return result, nil
	}
}

func TestDNSCompare(t *testing.T) {
	good := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"www.test": {A: []string{"192.0.2.1"}}})
	other := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"www.test": {A: []string{"192.0.2.2"}}})
	empty := testfix.NewDNSServer(t, nil)
	for _, tc := range []struct {
		name     string
		types    []string
		servers  []string
		status   string
		outcomes string
	}{
		{"www.test", []string{"A", "AAAA"}, []string{good.Addr(), other.Addr()}, "ok", "answered,answered,no_records,no_records"},
		{"www.test", []string{"A"}, []string{good.Addr(), empty.Addr()}, "failed", "answered,nxdomain"},
		{"www.test", []string{"MX"}, []string{good.Addr(), other.Addr()}, "failed", "no_records,no_records"},
	} {
		called := false
		r := DNS(context.Background(), DNSSpec{Target: tc.name, Name: tc.name, Types: tc.types, Compare: tc.servers, Timeout: 2 * time.Second, SystemLookup: func(context.Context, string, string) ([]netip.Addr, error) { called = true; return nil, nil }})
		var outcomes []string
		for i, l := range r.Lookups {
			outcomes = append(outcomes, l.Outcome)
			if l.Server != tc.servers[i%2] || l.Type != tc.types[i/2] {
				t.Errorf("lookup %d is %s from %s", i, l.Type, l.Server)
			}
		}
		if r.Status != tc.status || (r.Error == nil) != (tc.status == "ok") || strings.Join(outcomes, ",") != tc.outcomes || r.Source != "compared" || len(r.Servers) != 2 || r.SystemLookup != nil || called {
			t.Errorf("%v: status %s outcomes %v %+v", tc.types, r.Status, outcomes, r)
		}
	}
}

func TestDNSSystemLookup(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"www.test": {A: []string{"192.0.2.1"}, Records: nil}})
	base := DNSSpec{Target: "www.test", Name: "www.test", Types: []string{"A", "AAAA"}, Timeout: 500 * time.Millisecond, Configured: func() ([]string, error) { return []string{server.Addr()}, nil }}
	for _, tc := range []struct {
		name, outcome string
		addresses     int
		lookup        func(context.Context, string, string) ([]netip.Addr, error)
	}{
		{"found", "answered", 2, systemAnswer("::ffff:192.0.2.1", "2001:db8::1", "192.0.2.1")},
		{"not found", "not_found", 0, func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
		}},
		{"error", "failed", 0, func(context.Context, string, string) ([]netip.Addr, error) { return nil, errors.New("boom") }},
		{"slow", "no_response", 0, func(ctx context.Context, _, _ string) ([]netip.Addr, error) { <-ctx.Done(); return nil, ctx.Err() }},
	} {
		spec := base
		spec.SystemLookup = tc.lookup
		r := DNS(context.Background(), spec)
		s := r.SystemLookup
		if r.Status != "ok" || s == nil || s.Outcome != tc.outcome || len(s.Addresses) != tc.addresses || s.ID == "" || s.Addresses == nil || (s.Error == nil) != (tc.outcome == "answered") {
			t.Errorf("%s: status %s lookup %+v", tc.name, r.Status, s)
		}
	}
	for want, types := range map[string][]string{"ip": {"A", "AAAA"}, "ip4": {"A", "MX"}, "ip6": {"AAAA"}, "": {"MX", "TXT"}} {
		spec, got := base, ""
		spec.Types = types
		spec.SystemLookup = func(_ context.Context, network, name string) ([]netip.Addr, error) { got = network; return nil, nil }
		if r := DNS(context.Background(), spec); got != want || (r.SystemLookup == nil) != (want == "") {
			t.Errorf("%v asked for %q, want %q", types, got, want)
		}
	}
	spec := base
	spec.Resolver = server.Addr()
	if r := DNS(context.Background(), spec); r.SystemLookup != nil {
		t.Error("the system lookup ran with --resolver")
	}
}

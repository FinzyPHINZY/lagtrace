package dnsprobe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
	"go.uber.org/goleak"
)

func TestMain(m *testing.M) { goleak.VerifyTestMain(m) }

func TestResolveBothFamilies(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{
		"a.test": {A: []string{"127.0.0.1"}, AAAA: []string{"::1"}},
	})
	result, errInfo := Resolve(context.Background(), observe.NewClock(), &observe.IDGen{}, "a.test", Options{Server: server.Addr(), Timeout: time.Second})
	if errInfo != nil {
		t.Fatalf("Resolve error = %#v", errInfo)
	}
	if len(result.Queries) != 2 {
		t.Fatalf("got %d queries, want 2", len(result.Queries))
	}
	seen := map[string]bool{}
	for _, q := range result.Queries {
		seen[q.Type] = true
		if q.Outcome != "answered" || q.Rcode == nil || *q.Rcode != "NOERROR" {
			t.Errorf("query = %#v, want answered NOERROR", q)
		}
	}
	if !seen["A"] || !seen["AAAA"] {
		t.Errorf("query types = %v, want A and AAAA", seen)
	}
	got := map[netip.Addr]bool{}
	for _, addr := range result.Addrs {
		got[addr] = true
	}
	for _, want := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")} {
		if !got[want] {
			t.Errorf("addresses %v missing %v", got, want)
		}
	}
}

func TestResolutionDelayAbandons(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"a.test": {A: []string{"127.0.0.1"}, AAAA: []string{"::1"}, DelayAAAA: 300 * time.Millisecond}})
	start := time.Now()
	result, errInfo := Resolve(context.Background(), observe.NewClock(), &observe.IDGen{}, "a.test", Options{Server: server.Addr(), Timeout: time.Second})
	if elapsed := time.Since(start); elapsed >= 300*time.Millisecond {
		t.Fatalf("Resolve took %s, want less than the 300ms AAAA delay", elapsed)
	}
	if errInfo != nil {
		t.Fatalf("Resolve error = %#v", errInfo)
	}
	if len(result.Addrs) != 1 || result.Addrs[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("addresses = %v, want [127.0.0.1]", result.Addrs)
	}
	var abandoned bool
	for _, q := range result.Queries {
		if q.Type == "AAAA" {
			abandoned = q.Outcome == "abandoned" && q.DurationNS == nil
		}
	}
	if !abandoned {
		t.Errorf("queries = %#v, want abandoned AAAA without duration", result.Queries)
	}
}

func TestNXDOMAIN(t *testing.T) {
	s := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"a.test": {Rcode: 3}})
	_, errInfo := Resolve(context.Background(), observe.NewClock(), &observe.IDGen{}, "a.test", Options{Server: s.Addr(), Timeout: time.Second})
	assertDNSError(t, errInfo, observe.ErrorDNSNXDomain)
}

func TestSERVFAIL(t *testing.T) {
	s := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"a.test": {Rcode: 2}})
	_, errInfo := Resolve(context.Background(), observe.NewClock(), &observe.IDGen{}, "a.test", Options{Server: s.Addr(), Timeout: time.Second})
	assertDNSError(t, errInfo, observe.ErrorDNSServfail)
}

func TestTimeout(t *testing.T) {
	s := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"a.test": {A: []string{"127.0.0.1"}, AAAA: []string{"::1"}, Delay: 2 * time.Second}})
	start := time.Now()
	_, errInfo := Resolve(context.Background(), observe.NewClock(), &observe.IDGen{}, "a.test", Options{Server: s.Addr(), Timeout: 200 * time.Millisecond})
	if time.Since(start) >= 400*time.Millisecond {
		t.Errorf("Resolve took %s, want <400ms", time.Since(start))
	}
	assertDNSError(t, errInfo, observe.ErrorDNSTimeout)
}

func TestTruncatedFallsBackToTCP(t *testing.T) {
	s := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"a.test": {A: []string{"127.0.0.1"}, Truncate: true}})
	result, errInfo := Resolve(context.Background(), observe.NewClock(), &observe.IDGen{}, "a.test", Options{Server: s.Addr(), Family: FamilyIPv4, Timeout: time.Second})
	if errInfo != nil {
		t.Fatalf("Resolve error = %#v", errInfo)
	}
	if len(result.Queries) != 1 || result.Queries[0].Outcome != "answered" || !strings.HasSuffix(result.Queries[0].Server, "/tcp") {
		t.Fatalf("queries = %#v, want one answered TCP query", result.Queries)
	}
}

func TestCNAMEChain(t *testing.T) {
	s := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"www.test": {CNAME: "edge.test"}, "edge.test": {A: []string{"127.0.0.1"}}})
	result, errInfo := Resolve(context.Background(), observe.NewClock(), &observe.IDGen{}, "www.test", Options{Server: s.Addr(), Family: FamilyIPv4, Timeout: time.Second})
	if errInfo != nil {
		t.Fatalf("Resolve error = %#v", errInfo)
	}
	if len(result.CNAMEChain) != 1 || result.CNAMEChain[0] != "edge.test." {
		t.Fatalf("CNAMEChain = %v, want [edge.test.]", result.CNAMEChain)
	}
}

func TestFamilyRestriction(t *testing.T) {
	s := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"v6.test": {AAAA: []string{"::1"}}})
	result, errInfo := Resolve(context.Background(), observe.NewClock(), &observe.IDGen{}, "v6.test", Options{Server: s.Addr(), Family: FamilyIPv4, Timeout: time.Second})
	assertDNSError(t, errInfo, observe.ErrorDNSNoAddress)
	if !strings.Contains(errInfo.Message, "no IPv4 address") {
		t.Errorf("message = %q", errInfo.Message)
	}
	if len(result.Queries) != 1 {
		t.Errorf("got %d queries, want 1", len(result.Queries))
	}
}

func TestSystemErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want observe.ErrorCategory
	}{
		{"not found", &net.DNSError{IsNotFound: true}, observe.ErrorDNSNXDomain},
		{"timeout", &net.DNSError{IsTimeout: true}, observe.ErrorDNSTimeout},
		{"other", errors.New("resolver failure"), observe.ErrorDNSFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := fakeLookuper{err: tc.err}
			result, errInfo := resolveWith(context.Background(), observe.NewClock(), &observe.IDGen{}, "a.test", Options{Timeout: time.Second, Family: FamilyIPv4}, fake)
			assertDNSError(t, errInfo, tc.want)
			if len(result.Queries) != 1 || result.Queries[0].Rcode != nil {
				t.Fatalf("queries = %#v, want one query with null rcode", result.Queries)
			}
		})
	}
}

type fakeLookuper struct{ err error }

func (f fakeLookuper) lookup(context.Context, string, string) ([]netip.Addr, *string, []string, error) {
	return nil, nil, nil, f.err
}

func assertDNSError(t *testing.T, got *observe.ErrorInfo, want observe.ErrorCategory) {
	t.Helper()
	if got == nil || got.Category != want || got.Phase != observe.PhaseDNS {
		t.Fatalf("error = %#v, want category %q phase dns", got, want)
	}
}

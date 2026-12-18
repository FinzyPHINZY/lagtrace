package dnsprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

const maxCNAMEs = 16

// Lookup asks servers in order for one record type, moving on only when a
// server fails to give an answer. It keeps every question that was sent.
func Lookup(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, name, qtype string, servers []string) observe.DNSLookup {
	result := observe.DNSLookup{Type: qtype, CNAMEChain: []observe.DNSRecord{}, Records: []observe.DNSRecord{}, Queries: []observe.DNSMessage{}}
	current := dns.Fqdn(name)
	seen := map[string]bool{strings.ToLower(current): true}
	fail := func(outcome string, category observe.ErrorCategory, message string) observe.DNSLookup {
		result.Outcome = outcome
		result.Error = &observe.ErrorInfo{Category: category, Phase: observe.PhaseDNS, Message: message}
		return result
	}
	for next := 0; next < len(servers); {
		result.Server = servers[next]
		askCtx, cancel := withShare(ctx, len(servers)-next)
		resp, message, outcome := ask(askCtx, clk, ids, current, qtype, servers[next])
		cancel()
		if outcome != "" && errors.Is(ctx.Err(), context.Canceled) {
			outcome = "cancelled"
			message.Error = &observe.ErrorInfo{Category: observe.ErrorCancelled, Phase: observe.PhaseDNS, Message: "DNS lookup cancelled"}
		}
		result.Queries = append(result.Queries, message)
		switch outcome {
		case "":
		case "servfail", "refused", "no_response", "tcp_failed":
			result.Outcome, result.Error = outcome, message.Error
			next++
			continue
		default:
			result.Outcome, result.Error = outcome, message.Error
			return result
		}

		result.Error = nil
		followed := false
		for {
			alias := findCNAME(resp.Answer, current)
			if alias == nil || qtype == "CNAME" {
				break
			}
			if len(result.CNAMEChain) == maxCNAMEs {
				return fail("cname_loop", observe.ErrorDNSFailure, fmt.Sprintf("the CNAME chain is longer than %d records", maxCNAMEs))
			}
			result.CNAMEChain = append(result.CNAMEChain, toRecord(alias))
			current, followed = dns.Fqdn(alias.Target), true
			if seen[strings.ToLower(current)] {
				return fail("cname_loop", observe.ErrorDNSFailure, "the CNAME records point back to each other")
			}
			seen[strings.ToLower(current)] = true
		}
		if resp.Rcode == dns.RcodeNameError {
			return fail("nxdomain", observe.ErrorDNSNXDomain, rcodeError(resp.Rcode).Error())
		}
		for _, rr := range resp.Answer {
			if dns.TypeToString[rr.Header().Rrtype] == qtype && strings.EqualFold(rr.Header().Name, current) {
				result.Records = append(result.Records, toRecord(rr))
			}
		}
		if len(result.Records) > 0 {
			result.Outcome = "answered"
			return result
		}
		if !followed || hasSOA(resp.Ns) {
			result.Outcome = "no_records"
			return result
		}
	}
	return result
}

func withShare(ctx context.Context, remaining int) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok || remaining <= 1 {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, time.Until(deadline)/time.Duration(remaining))
}

func ask(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, name, qtype, server string) (*dns.Msg, observe.DNSMessage, string) {
	message := observe.DNSMessage{ID: ids.Next("dns"), Name: trimDot(name), Type: qtype, Server: server, Transport: "udp", Answer: []observe.DNSRecord{}, Authority: []observe.DNSRecord{}, Additional: []observe.DNSRecord{}, StartNS: clk.Now()}
	request := new(dns.Msg)
	request.SetQuestion(name, dns.StringToType[qtype])
	client := &explicitLookuper{server: server}
	resp, _, err := client.exchange(ctx, request, "udp")
	if err == nil && resp.Truncated {
		message.Transport, message.Truncated = "tcp", true
		resp, _, err = client.exchange(ctx, request, "tcp")
	}
	message.DurationNS = clk.Now() - message.StartNS
	if err != nil {
		message.Error = dnsErrorInfo(err, nil)
		if ctx.Err() != nil {
			message.Error.Category, message.Error.Message = observe.ErrorDNSTimeout, "no answer before the timeout"
		}
		if message.Truncated {
			message.Error.Message = "the UDP answer was truncated and the TCP retry failed: " + message.Error.Message
			return nil, message, "tcp_failed"
		}
		return nil, message, "no_response"
	}
	rcode := dnsRcode(resp.Rcode)
	message.Rcode = &rcode
	message.Flags = &observe.DNSFlags{Authoritative: resp.Authoritative, RecursionAvailable: resp.RecursionAvailable, AuthenticatedData: resp.AuthenticatedData}
	message.Answer, message.Authority, message.Additional = toRecords(resp.Answer), toRecords(resp.Ns), toRecords(resp.Extra)
	outcome := ""
	switch resp.Rcode {
	case dns.RcodeSuccess:
		return resp, message, ""
	case dns.RcodeNameError:
	case dns.RcodeServerFailure:
		outcome = "servfail"
	case dns.RcodeRefused:
		outcome = "refused"
	default:
		outcome = "failed"
	}
	message.Error = dnsErrorInfo(rcodeError(resp.Rcode), &rcode)
	return resp, message, outcome
}

func findCNAME(answers []dns.RR, name string) *dns.CNAME {
	for _, rr := range answers {
		if alias, ok := rr.(*dns.CNAME); ok && strings.EqualFold(alias.Hdr.Name, name) {
			return alias
		}
	}
	return nil
}

func hasSOA(records []dns.RR) bool {
	for _, rr := range records {
		if rr.Header().Rrtype == dns.TypeSOA {
			return true
		}
	}
	return false
}

func toRecords(rrs []dns.RR) []observe.DNSRecord {
	records := []observe.DNSRecord{}
	for _, rr := range rrs {
		if rr.Header().Rrtype != dns.TypeOPT {
			records = append(records, toRecord(rr))
		}
	}
	return records
}

func toRecord(rr dns.RR) observe.DNSRecord {
	header := rr.Header()
	value := strings.TrimPrefix(rr.String(), header.String())
	switch header.Rrtype {
	case dns.TypeCNAME, dns.TypeNS, dns.TypePTR, dns.TypeMX, dns.TypeSRV:
		if !strings.HasSuffix(value, " .") {
			value = trimDot(value)
		}
	}
	return observe.DNSRecord{Name: trimDot(header.Name), Type: dns.Type(header.Rrtype).String(), TTL: header.Ttl, Value: value}
}

func trimDot(name string) string {
	if name == "." {
		return name
	}
	return strings.TrimSuffix(name, ".")
}

// ParseServer returns the server as host:port, using port 53 if none is given.
func ParseServer(raw string) (string, error) {
	host, port := raw, "53"
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		host = raw[1 : len(raw)-1]
	}
	if addr, err := netip.ParseAddr(host); err != nil || !addr.Is6() {
		if strings.Contains(raw, ":") {
			if host, port, err = net.SplitHostPort(raw); err != nil {
				return "", errors.New("invalid DNS server")
			}
		}
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", errors.New("invalid DNS server port")
	}
	if _, err := netip.ParseAddr(host); err != nil {
		if _, ok := dns.IsDomainName(host); !ok || host == "" || strings.ContainsAny(host, " /:[]\\") {
			return "", errors.New("invalid DNS server")
		}
	}
	return net.JoinHostPort(host, port), nil
}

func IsLocal(server string) bool {
	addr, err := netip.ParseAddrPort(server)
	return err == nil && addr.Addr().IsLoopback()
}

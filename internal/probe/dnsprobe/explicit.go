package dnsprobe

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type explicitLookuper struct {
	server string
	mu     sync.Mutex
	used   map[string]string
}

func (l *explicitLookuper) lookup(ctx context.Context, family, host string) ([]netip.Addr, *string, []string, error) {
	qtype := uint16(dns.TypeA)
	if family == "ip6" {
		qtype = dns.TypeAAAA
	}
	name := dns.Fqdn(host)
	chain := []string{}
	seen := map[string]bool{}
	var finalRcode *string
	for depth := 0; depth < 16; depth++ {
		if seen[name] {
			return nil, finalRcode, chain, fmt.Errorf("DNS CNAME loop")
		}
		seen[name] = true
		msg := new(dns.Msg)
		msg.SetQuestion(name, qtype)
		resp, network, err := l.exchange(ctx, msg, "udp")
		if err != nil {
			return nil, finalRcode, chain, err
		}
		if resp.Truncated {
			resp, network, err = l.exchange(ctx, msg, "tcp")
			if err != nil {
				return nil, finalRcode, chain, err
			}
		}
		l.setUsed(family, l.server+"/"+network)
		code := dnsRcode(resp.Rcode)
		finalRcode = &code
		if resp.Rcode != dns.RcodeSuccess {
			return nil, finalRcode, chain, rcodeError(resp.Rcode)
		}
		var addrs []netip.Addr
		var next string
		for _, answer := range resp.Answer {
			switch rr := answer.(type) {
			case *dns.A:
				if qtype == dns.TypeA {
					if ip, ok := netip.AddrFromSlice(rr.A); ok {
						addrs = append(addrs, ip.Unmap())
					}
				}
			case *dns.AAAA:
				if qtype == dns.TypeAAAA {
					if ip, ok := netip.AddrFromSlice(rr.AAAA); ok {
						addrs = append(addrs, ip)
					}
				}
			case *dns.CNAME:
				if strings.EqualFold(rr.Hdr.Name, name) {
					next = dns.Fqdn(rr.Target)
				}
			}
		}
		if len(addrs) > 0 {
			return addrs, finalRcode, chain, nil
		}
		if next == "" {
			return nil, finalRcode, chain, nil
		}
		chain = append(chain, next)
		name = next
	}
	return nil, finalRcode, chain, fmt.Errorf("DNS CNAME chain exceeds 16 records")
}

func (l *explicitLookuper) exchange(ctx context.Context, msg *dns.Msg, network string) (*dns.Msg, string, error) {
	client := &dns.Client{Net: network, Timeout: 5 * time.Second}
	conn, err := client.DialContext(ctx, l.server)
	if err != nil {
		return nil, network, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	resp, _, err := client.ExchangeWithConnContext(ctx, msg, conn)
	return resp, network, err
}

func (l *explicitLookuper) setUsed(family, server string) {
	l.mu.Lock()
	if l.used == nil {
		l.used = map[string]string{}
	}
	l.used[family] = server
	l.mu.Unlock()
}
func (l *explicitLookuper) queryServer(family string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := l.used[family]; s != "" {
		return s
	}
	return l.server + "/udp"
}

func dnsRcode(code int) string {
	if name, ok := dns.RcodeToString[code]; ok {
		return name
	}
	return fmt.Sprintf("RCODE%d", code)
}

func rcodeError(code int) error { return fmt.Errorf("DNS response: %s", dnsRcode(code)) }

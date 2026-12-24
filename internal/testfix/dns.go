package testfix

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type DNSAnswer struct {
	A, AAAA   []string
	CNAME     string
	Rcode     int
	Delay     time.Duration
	DelayA    time.Duration
	DelayAAAA time.Duration
	Truncate  bool
	Drop      bool
	Records   []string
	RcodeFor  map[uint16]int
}

type DNSServer struct{ addr string }

func (s *DNSServer) Addr() string { return s.addr }

func NewDNSServer(t *testing.T, zone map[string]DNSAnswer) *DNSServer {
	t.Helper()
	tcp, udp, err := listenDNSPair()
	if err != nil {
		t.Fatal(err)
	}
	addr := tcp.Addr().String()
	records := make(map[string]DNSAnswer, len(zone))
	for name, answer := range zone {
		records[strings.ToLower(dns.Fqdn(name))] = answer
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Authoritative = true
		if len(req.Question) != 1 {
			resp.Rcode = dns.RcodeFormatError
		} else {
			q := req.Question[0]
			answer, ok := records[strings.ToLower(q.Name)]
			if !ok {
				resp.Rcode = dns.RcodeNameError
			} else {
				delay := answer.Delay
				if q.Qtype == dns.TypeA && answer.DelayA > 0 {
					delay = answer.DelayA
				}
				if q.Qtype == dns.TypeAAAA && answer.DelayAAAA > 0 {
					delay = answer.DelayAAAA
				}
				if !wait(ctx, delay) {
					return
				}
				if answer.Drop {
					return
				}
				resp.Rcode = answer.Rcode
				if code, ok := answer.RcodeFor[q.Qtype]; ok {
					resp.Rcode = code
				}
				resp.Truncated = answer.Truncate && w.LocalAddr().Network() == "udp"
				if !resp.Truncated && resp.Rcode == dns.RcodeSuccess {
					resp.Answer = dnsRecords(q, answer)
				}
			}
		}
		_ = w.WriteMsg(resp)
	})
	// Both transports are bound before either starts; wait for activation so
	// tests can immediately send requests or finish and call Shutdown.
	for _, server := range []*dns.Server{{Listener: tcp, Handler: handler}, {PacketConn: udp, Handler: handler}} {
		started := make(chan struct{})
		done := make(chan error, 1)
		server.NotifyStartedFunc = func() { close(started) }
		go func() { done <- server.ActivateAndServe() }()
		select {
		case err := <-done:
			cancel()
			_ = tcp.Close()
			_ = udp.Close()
			t.Fatalf("activate DNS fixture: %v", err)
		case <-started:
		}
		t.Cleanup(func() {
			cancel()
			if err := server.Shutdown(); err != nil {
				t.Errorf("shut down DNS fixture: %v", err)
			}
			if err := <-done; err != nil {
				t.Errorf("serve DNS fixture: %v", err)
			}
		})
	}
	return &DNSServer{addr: addr}
}

func dnsRecords(q dns.Question, answer DNSAnswer) []dns.RR {
	header := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: 30}
	var extra []dns.RR
	for _, text := range answer.Records {
		rr, err := dns.NewRR(text)
		if err != nil || rr == nil {
			panic("invalid fixture record: " + text)
		}
		if rr.Header().Rrtype == q.Qtype || rr.Header().Rrtype == dns.TypeCNAME || !strings.EqualFold(rr.Header().Name, q.Name) {
			extra = append(extra, rr)
		}
	}
	if len(extra) > 0 {
		return extra
	}
	if answer.CNAME != "" {
		header.Rrtype = dns.TypeCNAME
		return []dns.RR{&dns.CNAME{Hdr: header, Target: dns.Fqdn(answer.CNAME)}}
	}
	var result []dns.RR
	if q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY {
		header.Rrtype = dns.TypeA
		for _, ip := range answer.A {
			result = append(result, &dns.A{Hdr: header, A: net.ParseIP(ip).To4()})
		}
	}
	if q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeANY {
		header.Rrtype = dns.TypeAAAA
		for _, ip := range answer.AAAA {
			result = append(result, &dns.AAAA{Hdr: header, AAAA: net.ParseIP(ip)})
		}
	}
	return result
}

// Windows can reserve a port range for one protocol only, so alternate which
// protocol picks the port.
func listenDNSPair() (net.Listener, net.PacketConn, error) {
	var lastErr error
	for attempt := range 20 {
		if attempt%2 == 1 {
			udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				return nil, nil, err
			}
			tcp, err := net.Listen("tcp4", udp.LocalAddr().String())
			if err == nil {
				return tcp, udp, nil
			}
			_ = udp.Close()
			lastErr = err
			continue
		}
		tcp, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, nil, err
		}
		udp, err := net.ListenPacket("udp4", tcp.Addr().String())
		if err == nil {
			return tcp, udp, nil
		}
		_ = tcp.Close()
		lastErr = err
	}
	return nil, nil, lastErr
}

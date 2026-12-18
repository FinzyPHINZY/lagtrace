// Package inspect runs the single-protocol commands and returns their reports.
package inspect

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/proxyprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/tcpprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/tlsprobe"
)

const clientCertWait = 250 * time.Millisecond

type TLSSpec struct {
	Host       string
	Port       uint16
	SNI        string
	RootCAs    *x509.CertPool
	ClientCert *tls.Certificate
	Insecure   bool
	Family     dnsprobe.Family
	Resolver   string
	ConnectTo  string
	Timeout    time.Duration
	Tool       observe.ToolInfo
	Env        func(string) string
}

func TLS(ctx context.Context, spec TLSSpec) *observe.TLSReport {
	if spec.Timeout <= 0 {
		spec.Timeout = 10 * time.Second
	}
	if spec.RootCAs == nil {
		tlsprobe.PreloadSystemRoots()
	}
	clk, ids := observe.NewClock(), &observe.IDGen{}
	hostport := net.JoinHostPort(spec.Host, strconv.Itoa(int(spec.Port)))
	report := &observe.TLSReport{
		SchemaVersion: "1", Kind: "tls", Tool: spec.Tool, ID: ids.Next("run"), StartedAt: clk.Start(), Target: hostport,
		Insecure: spec.Insecure, Vantage: observe.Vantage{OS: runtime.GOOS, Arch: runtime.GOARCH},
		ConnectAttempts:   []observe.ConnectAttempt{},
		ClientCertificate: observe.ClientCertificate{Provided: spec.ClientCert != nil, Outcome: "unknown"},
		Phases:            map[observe.Phase]*observe.Observation{},
		Notes:             []string{}, Findings: []observe.Finding{},
	}
	for _, p := range []observe.Phase{observe.PhaseDNS, observe.PhaseTCPConnect, observe.PhaseTLS} {
		report.Phases[p] = observe.Unavailable(ids.Next("obs"), p, "not_reached")
	}
	proxy, err := proxyprobe.Select(proxyprobe.Config{Env: spec.Env}, &url.URL{Scheme: "https", Host: hostport})
	if proxy != nil || err != nil {
		report.Notes = append(report.Notes, "A proxy is configured for this host, but this command connects directly.")
	}

	runCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()
	started := clk.Now()
	conn, failure := handshake(runCtx, clk, ids, spec, report)
	report.Phases[observe.PhaseTotal] = observe.Measured(ids.Next("obs"), observe.PhaseTotal, started, clk.Now())
	if conn != nil {
		if failure == nil && report.ClientCertificate.Requested {
			failure = awaitClientCertVerdict(runCtx, conn, &report.ClientCertificate)
		}
		_ = conn.Close()
	}
	report.Error = classify(ctx, runCtx, failure)
	switch {
	case ctx.Err() != nil:
		report.Status = "interrupted"
	case report.Error != nil:
		report.Status = "failed"
	default:
		report.Status = "ok"
	}
	report.DurationNS = clk.Now()
	return report
}

func handshake(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, spec TLSSpec, report *observe.TLSReport) (*tls.Conn, *observe.ErrorInfo) {
	measured := func(p observe.Phase, start, end int64) {
		report.Phases[p] = observe.Measured(ids.Next("obs"), p, start, end)
	}
	skipped := func(reason string) {
		report.Phases[observe.PhaseDNS] = observe.Unavailable(ids.Next("obs"), observe.PhaseDNS, reason)
	}
	var addresses []netip.Addr
	port := spec.Port
	if spec.ConnectTo != "" {
		skipped("skipped_connect_to")
		target, err := netip.ParseAddrPort(spec.ConnectTo)
		if err != nil {
			return nil, &observe.ErrorInfo{Category: observe.ErrorInternal, Phase: observe.PhaseTCPConnect, Message: "invalid connect-to address"}
		}
		addresses, port = []netip.Addr{target.Addr()}, target.Port()
	} else if ip, err := netip.ParseAddr(spec.Host); err == nil {
		skipped("ip_literal")
		addresses = []netip.Addr{ip}
	} else {
		start := clk.Now()
		result, failure := dnsprobe.Resolve(ctx, clk, ids, spec.Host, dnsprobe.Options{Server: spec.Resolver, Family: spec.Family, Timeout: spec.Timeout})
		measured(observe.PhaseDNS, start, clk.Now())
		report.DNS = result
		if failure != nil {
			return nil, failure
		}
		addresses = result.Addrs
	}

	start := clk.Now()
	raw, attempts, failure := tcpprobe.Dial(ctx, clk, ids, addresses, port, tcpprobe.Options{Family: spec.Family, Timeout: spec.Timeout})
	end := clk.Now()
	for _, a := range attempts {
		if a.Outcome == observe.ConnectConnected {
			end = a.EndNS
		}
	}
	measured(observe.PhaseTCPConnect, start, end)
	if attempts != nil {
		report.ConnectAttempts = attempts
	}
	if failure != nil {
		return nil, failure
	}

	serverName := spec.SNI
	if serverName == "" {
		serverName = spec.Host
	}
	client := &report.ClientCertificate
	conn, info, start, end, failure := tlsprobe.Handshake(ctx, clk, raw, tlsprobe.Options{
		ServerName: serverName, RootCAs: spec.RootCAs, ClientCert: spec.ClientCert, Insecure: spec.Insecure, Timeout: spec.Timeout,
		OnClientCertRequest: func() { client.Requested = true },
	})
	measured(observe.PhaseTLS, start, end)
	report.TLS = info
	if failure != nil {
		if client.Requested && failure.Category == observe.ErrorTLSHandshake {
			client.Outcome = "connection_closed"
			if strings.Contains(failure.Message, "remote error: tls:") {
				client.Outcome = "rejected"
			}
		}
		return nil, failure
	}
	if !client.Requested {
		client.Outcome = "not_requested"
	}
	return conn, nil
}

// In TLS 1.3 the server judges the client certificate after the client's side
// of the handshake has finished, so a rejection only shows up on a later read.
func awaitClientCertVerdict(ctx context.Context, conn *tls.Conn, client *observe.ClientCertificate) *observe.ErrorInfo {
	_ = conn.SetReadDeadline(time.Now().Add(clientCertWait))
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	buffer := make([]byte, 4096)
	for {
		_, err := conn.Read(buffer)
		if err == nil {
			continue
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			if ctx.Err() == nil {
				client.Outcome = "no_rejection_seen"
			}
			return nil
		}
		failure := &observe.ErrorInfo{Category: observe.ErrorTLSHandshake, Phase: observe.PhaseTLS}
		if strings.Contains(err.Error(), "remote error: tls:") {
			client.Outcome = "rejected"
			failure.Message = err.Error()
		} else {
			client.Outcome = "connection_closed"
			failure.Message = "the server closed the connection after requesting a client certificate"
		}
		return failure
	}
}

func classify(parent, run context.Context, failure *observe.ErrorInfo) *observe.ErrorInfo {
	if failure == nil {
		if parent.Err() != nil {
			return &observe.ErrorInfo{Category: observe.ErrorCancelled, Phase: observe.PhaseTLS, Message: "operation cancelled"}
		}
		return nil
	}
	if parent.Err() != nil {
		return &observe.ErrorInfo{Category: observe.ErrorCancelled, Phase: failure.Phase, Message: "operation cancelled"}
	}
	if !errors.Is(run.Err(), context.DeadlineExceeded) {
		return failure
	}
	switch failure.Category {
	case observe.ErrorCancelled, observe.ErrorDNSTimeout, observe.ErrorConnectTimeout, observe.ErrorTLSTimeout:
	default:
		return failure
	}
	category := observe.ErrorTLSTimeout
	switch failure.Phase {
	case observe.PhaseDNS:
		category = observe.ErrorDNSTimeout
	case observe.PhaseTCPConnect:
		category = observe.ErrorConnectTimeout
	}
	return &observe.ErrorInfo{Category: category, Phase: failure.Phase, Message: "no answer before the timeout"}
}

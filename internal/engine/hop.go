package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/httpprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/proxyprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/tcpprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/tlsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

func emptyPhases(ids *observe.IDGen) map[observe.Phase]*observe.Observation {
	phases := make(map[observe.Phase]*observe.Observation, len(observe.PhaseOrder)+1)
	for _, p := range observe.PhaseOrder {
		phases[p] = observe.Unavailable(ids.Next("obs"), p, "not_reached")
	}
	phases[observe.PhaseTotal] = observe.Unavailable(ids.Next("obs"), observe.PhaseTotal, "not_reached")
	return phases
}

func runHop(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, spec RunSpec, target *url.URL, session httpprobe.Session) (observe.Hop, httpprobe.Session) {
	started := clk.Now()
	if spec.hopStartNS != nil {
		started = *spec.hopStartNS
	}
	phases := emptyPhases(ids)
	hop := observe.Hop{ID: ids.Next("hop"), URL: target.String(), ConnectAttempts: []observe.ConnectAttempt{}, Phases: phases}
	hop.ReuseUnavailableReason = spec.reuseUnavailableReason
	spec.emit(observe.ProgressEvent{Kind: observe.ProgressHopStarted, Sample: spec.sampleIndex, HopID: hop.ID, URL: spec.RedactorURL(target), RetryIndex: spec.retryIndex, AtNS: started})
	defer func() {
		phases[observe.PhaseTotal] = observe.Measured(ids.Next("obs"), observe.PhaseTotal, started, clk.Now())
	}()
	if session != nil {
		hop.Reused = true
		hop.ReuseUnavailableReason = ""
		hop.ConnectionID = spec.currentConnectionID
		hop.Proxy = spec.currentProxyInfo
		for _, phase := range []observe.Phase{observe.PhaseDNS, observe.PhaseTCPConnect, observe.PhaseProxyConnect, observe.PhaseTLS} {
			phases[phase] = observe.Unavailable(ids.Next("obs"), phase, "reused_connection")
		}
		defer func() {
			if session != nil && !session.Alive() {
				_ = session.Close()
			}
		}()
		return runHTTP(ctx, clk, ids, spec, target, hop, session)
	}
	proxyURL, proxyErr := proxyprobe.Select(spec.Proxy, target)
	if proxyErr != nil {
		return failHop(clk, ids, phases, hop, observe.PhaseProxyConnect, &observe.ErrorInfo{Category: observe.ErrorProxyFailure, Phase: observe.PhaseProxyConnect, Message: proxyErr.Error()}, started), nil
	}
	if proxyURL != nil {
		hop.Proxy = &observe.ProxyInfo{URL: spec.RedactorURL(proxyURL), ConnectStatus: nil}
	}
	connectHost := target.Hostname()
	connectPort := uint16(80)
	portText := target.Port()
	if target.Scheme == "https" {
		connectPort = 443
	}
	if portText != "" {
		n, e := strconv.ParseUint(portText, 10, 16)
		if e != nil || n == 0 {
			return failHop(clk, ids, phases, hop, observe.PhaseDNS, &observe.ErrorInfo{Category: observe.ErrorInternal, Phase: observe.PhaseDNS, Message: "invalid target port"}, started), nil
		}
		connectPort = uint16(n)
	}
	if proxyURL != nil {
		connectHost = proxyURL.Hostname()
		connectPort = 80
		if p := proxyURL.Port(); p != "" {
			n, e := strconv.ParseUint(p, 10, 16)
			if e != nil || n == 0 {
				return failHop(clk, ids, phases, hop, observe.PhaseDNS, &observe.ErrorInfo{Category: observe.ErrorProxyFailure, Phase: observe.PhaseDNS, Message: "invalid proxy port"}, started), nil
			}
			connectPort = uint16(n)
		}
	}
	var addresses []netip.Addr
	dnsStart := clk.Now()
	if spec.ConnectTo != "" && proxyURL == nil {
		phases[observe.PhaseDNS] = observe.Unavailable(ids.Next("obs"), observe.PhaseDNS, "skipped_connect_to")
		spec.phaseFinished(&hop, observe.PhaseDNS, dnsStart)
		ap, err := parseConnectTo(spec.ConnectTo)
		if err != nil {
			return failHop(clk, ids, phases, hop, observe.PhaseTCPConnect, &observe.ErrorInfo{Category: observe.ErrorInternal, Phase: observe.PhaseTCPConnect, Message: "invalid connect-to address"}, started), nil
		}
		addresses = []netip.Addr{ap.Addr()}
		connectPort = ap.Port()
	} else if ip, err := netip.ParseAddr(connectHost); err == nil && proxyURL == nil {
		phases[observe.PhaseDNS] = observe.Unavailable(ids.Next("obs"), observe.PhaseDNS, "ip_literal")
		spec.phaseFinished(&hop, observe.PhaseDNS, dnsStart)
		addresses = []netip.Addr{ip}
	} else {
		spec.phaseStarted(hop.ID, observe.PhaseDNS, dnsStart)
		dnsCtx, cancel := context.WithTimeout(ctx, spec.DNSTimeout)
		resolver := spec.resolveDNS
		if resolver == nil {
			resolver = dnsprobe.Resolve
		}
		result, dnsErr := resolver(dnsCtx, clk, ids, connectHost, dnsprobe.Options{Server: spec.Resolver, Family: spec.Family, Timeout: spec.DNSTimeout})
		cancel()
		hop.DNS = result
		addresses = result.Addrs
		if dnsErr != nil {
			end := clk.Now()
			phases[observe.PhaseDNS] = observe.Measured(ids.Next("obs"), observe.PhaseDNS, dnsStart, end)
			return failHop(clk, ids, phases, hop, observe.PhaseDNS, phaseError(dnsErr, ctx, ctx, observe.PhaseDNS), started), nil
		}
		end := clk.Now()
		phases[observe.PhaseDNS] = observe.Measured(ids.Next("obs"), observe.PhaseDNS, dnsStart, end)
		spec.phaseFinished(&hop, observe.PhaseDNS, end)
	}

	spec.phaseStarted(hop.ID, observe.PhaseTCPConnect, clk.Now())
	tcpCtx, cancelTCP := context.WithTimeout(ctx, spec.ConnectTimeout)
	conn, attempts, dialErr := tcpprobe.Dial(tcpCtx, clk, ids, addresses, connectPort, tcpprobe.Options{Family: spec.Family, Timeout: spec.ConnectTimeout})
	cancelTCP()
	hop.ConnectAttempts = attempts
	if len(attempts) > 0 {
		start, end := attempts[0].StartNS, attempts[len(attempts)-1].EndNS
		for _, a := range attempts {
			if a.Outcome == observe.ConnectConnected {
				end = a.EndNS
				break
			}
		}
		phases[observe.PhaseTCPConnect] = observe.Measured(ids.Next("obs"), observe.PhaseTCPConnect, start, end)
	} else {
		phases[observe.PhaseTCPConnect] = observe.Measured(ids.Next("obs"), observe.PhaseTCPConnect, clk.Now(), clk.Now())
	}
	if dialErr != nil {
		return failHop(clk, ids, phases, hop, observe.PhaseTCPConnect, phaseError(dialErr, ctx, ctx, observe.PhaseTCPConnect), started), nil
	}
	spec.phaseFinished(&hop, observe.PhaseTCPConnect, clk.Now())
	if proxyURL != nil && target.Scheme == "https" {
		proxyStart := clk.Now()
		spec.phaseStarted(hop.ID, observe.PhaseProxyConnect, proxyStart)
		pctx, cancel := context.WithTimeout(ctx, spec.ConnectTimeout)
		conn, status, err := proxyprobe.Connect(pctx, conn, proxyURL, net.JoinHostPort(target.Hostname(), strconv.Itoa(int(targetPort(target)))))
		cancel()
		if hop.Proxy != nil {
			hop.Proxy.ConnectStatus = &status
		}
		if err != nil {
			connClose(conn)
			end := clk.Now()
			phases[observe.PhaseProxyConnect] = observe.Measured(ids.Next("obs"), observe.PhaseProxyConnect, proxyStart, end)
			return failHop(clk, ids, phases, hop, observe.PhaseProxyConnect, &observe.ErrorInfo{Category: observe.ErrorProxyFailure, Phase: observe.PhaseProxyConnect, Message: err.Error()}, started), nil
		}
		phases[observe.PhaseProxyConnect] = observe.Measured(ids.Next("obs"), observe.PhaseProxyConnect, proxyStart, clk.Now())
	} else {
		phases[observe.PhaseProxyConnect] = observe.Unavailable(ids.Next("obs"), observe.PhaseProxyConnect, "no_proxy")
	}
	spec.phaseFinished(&hop, observe.PhaseProxyConnect, clk.Now())

	alpn := []string{"h2", "http/1.1"}
	if spec.ForceProto == "http1.1" {
		alpn = []string{"http/1.1"}
	} else if spec.ForceProto == "http2" {
		alpn = []string{"h2"}
	}
	if target.Scheme == "https" {
		spec.phaseStarted(hop.ID, observe.PhaseTLS, clk.Now())
		tlsCtx, cancel := context.WithTimeout(ctx, spec.TLSTimeout)
		serverName := spec.SNI
		if serverName == "" {
			serverName = target.Hostname()
		}
		tlsConn, info, start, end, tlsErr := tlsprobe.Handshake(tlsCtx, clk, conn, tlsprobe.Options{ServerName: serverName, ALPN: alpn, RootCAs: spec.RootCAs, ClientCert: spec.ClientCert, Insecure: spec.Insecure, Timeout: spec.TLSTimeout})
		cancel()
		if info != nil {
			hop.TLS = info
		}
		phases[observe.PhaseTLS] = observe.Measured(ids.Next("obs"), observe.PhaseTLS, start, end)
		if tlsErr != nil {
			return failHop(clk, ids, phases, hop, observe.PhaseTLS, phaseError(tlsErr, ctx, ctx, observe.PhaseTLS), started), nil
		}
		conn = tlsConn
		alpn = []string{tlsConn.ConnectionState().NegotiatedProtocol}
	} else {
		alpn = []string{"http/1.1"}
		phases[observe.PhaseTLS] = observe.Unavailable(ids.Next("obs"), observe.PhaseTLS, "plain_http")
	}
	spec.phaseFinished(&hop, observe.PhaseTLS, clk.Now())
	var proxyAbs *url.URL
	if target.Scheme == "http" && proxyURL != nil {
		proxyAbs = proxyURL
	}
	sess, err := httpprobe.NewSession(clk, conn, firstALPN(alpn), proxyAbs)
	if err != nil {
		_ = conn.Close()
		return failHop(clk, ids, phases, hop, observe.PhaseRequestWrite, &observe.ErrorInfo{Category: observe.ErrorHTTPProtocol, Phase: observe.PhaseRequestWrite, Message: err.Error()}, started), nil
	}
	hop.ConnectionID = ids.Next("conn")
	return runHTTP(ctx, clk, ids, spec, target, hop, sess)
}

func runHTTP(ctx context.Context, clk *observe.Clock, ids *observe.IDGen, spec RunSpec, target *url.URL, hop observe.Hop, sess httpprobe.Session) (observe.Hop, httpprobe.Session) {
	method := spec.Method
	if method == "" {
		method = http.MethodGet
	}
	headers := spec.Headers.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	req := &http.Request{Method: method, URL: target, Header: headers, Body: http.NoBody, Host: target.Host}
	if len(spec.Body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(spec.Body))
		req.ContentLength = int64(len(spec.Body))
	}
	ex := sess.RoundTrip(spec.httpPhaseContext(ctx, hop.ID), req, spec.MaxBody, spec.TTFBTimeout)
	if ex.Info.Status != 0 {
		hop.HTTP = &ex.Info
	}
	hop.Reused = hop.Reused || ex.Reused
	hop.Error = ex.Err
	if ex.WriteDone {
		hop.Phases[observe.PhaseRequestWrite] = observe.Measured(ids.Next("obs"), observe.PhaseRequestWrite, ex.WriteStart, ex.WriteEnd)
	}
	if ex.FirstByteSeen {
		hop.Phases[observe.PhaseTTFBWait] = observe.Measured(ids.Next("obs"), observe.PhaseTTFBWait, ex.WriteEnd, ex.FirstByte)
	}
	if ex.BodyDone {
		start := ex.FirstByte
		if !ex.FirstByteSeen {
			start = ex.WriteEnd
		}
		hop.Phases[observe.PhaseBodyDownload] = observe.Measured(ids.Next("obs"), observe.PhaseBodyDownload, start, ex.BodyEnd)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		phase := observe.PhaseTTFBWait
		if ex.FirstByteSeen {
			phase = observe.PhaseBodyDownload
		}
		ex.Err = &observe.ErrorInfo{Category: observe.ErrorTimeoutTotal, Phase: phase, Message: "overall timeout exceeded"}
		hop.Error = ex.Err
	}
	for _, p := range observe.PhaseOrder {
		if hop.Phases[p].UnavailableReason == "not_reached" && hop.Error != nil {
			hop.Phases[p] = observe.Unavailable(ids.Next("obs"), p, "not_reached")
		}
	}
	return hop, sess
}

func failHop(clk *observe.Clock, ids *observe.IDGen, phases map[observe.Phase]*observe.Observation, hop observe.Hop, phase observe.Phase, err *observe.ErrorInfo, started int64) observe.Hop {
	if err == nil {
		err = &observe.ErrorInfo{Category: observe.ErrorInternal, Phase: phase, Message: "operation failed"}
	}
	hop.Error = err
	for _, p := range observe.PhaseOrder {
		if phases[p].UnavailableReason == "not_reached" {
			phases[p] = observe.Unavailable(ids.Next("obs"), p, "not_reached")
		}
	}
	phases[observe.PhaseTotal] = observe.Measured(ids.Next("obs"), observe.PhaseTotal, started, clk.Now())
	return hop
}
func targetPort(u *url.URL) uint16 {
	if p := u.Port(); p != "" {
		n, _ := strconv.ParseUint(p, 10, 16)
		return uint16(n)
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}
func firstALPN(v []string) string {
	if len(v) == 0 {
		return ""
	}
	return v[0]
}
func connClose(c net.Conn) {
	if c != nil {
		_ = c.Close()
	}
}

func sanitizeHop(hop *observe.Hop, target *url.URL, redactor *security.Redactor) {
	if hop == nil || redactor == nil {
		return
	}
	if target != nil {
		hop.URL = redactor.URL(target)
	}
	if hop.Error != nil {
		hop.Error.Message = redactor.URLString(hop.Error.Message)
	}
	if hop.Proxy != nil {
		hop.Proxy.URL = redactor.Text(hop.Proxy.URL)
	}
	for i := range hop.ConnectAttempts {
		hop.ConnectAttempts[i].Error = redactor.URLString(hop.ConnectAttempts[i].Error)
	}
	if hop.DNS != nil {
		hop.DNS.Server = redactor.Text(hop.DNS.Server)
		for i := range hop.DNS.Queries {
			q := &hop.DNS.Queries[i]
			q.Server = redactor.Text(q.Server)
			if q.Error != nil {
				q.Error.Message = redactor.URLString(q.Error.Message)
			}
		}
	}
	if hop.TLS != nil {
		hop.TLS.ServerName = redactor.Text(hop.TLS.ServerName)
		for i := range hop.TLS.Chain {
			c := &hop.TLS.Chain[i]
			c.Subject = redactor.Text(c.Subject)
			c.Issuer = redactor.Text(c.Issuer)
			for j := range c.SANs {
				c.SANs[j] = redactor.Text(c.SANs[j])
			}
		}
		if hop.TLS.VerifyError != nil {
			hop.TLS.VerifyError.Detail = redactor.URLString(hop.TLS.VerifyError.Detail)
		}
	}
	if hop.HTTP != nil {
		hop.HTTP.StatusText = redactor.Text(hop.HTTP.StatusText)
		hop.HTTP.Location = redactLocation(redactor, target, hop.HTTP.Location)
		for k, v := range hop.HTTP.Headers {
			if http.CanonicalHeaderKey(k) == "Location" {
				hop.HTTP.Headers[k] = redactLocation(redactor, target, v)
			} else {
				hop.HTTP.Headers[k] = redactor.Text(v)
			}
		}
	}
}

func redactLocation(redactor *security.Redactor, base *url.URL, location string) string {
	if location == "" {
		return ""
	}
	u, err := url.Parse(location)
	if err != nil {
		return redactor.Text(location)
	}
	if base != nil {
		u = base.ResolveReference(u)
	}
	return redactor.URL(u)
}
func (s RunSpec) preloadRoots(target *url.URL) {
	if target != nil && target.Scheme == "https" && s.RootCAs == nil {
		tlsprobe.PreloadSystemRoots()
	}
}

func (s RunSpec) RedactorURL(u *url.URL) string {
	if s.Redactor != nil {
		return s.Redactor.URL(u)
	}
	return security.NewRedactor(nil, nil).URL(u)
}

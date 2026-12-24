package observe

import (
	"net/netip"
	"strconv"
	"sync"
	"time"
)

// IDGen generates run-scoped IDs with a separate counter for each prefix.
// Its zero value is ready to use and Next is safe for concurrent callers.
type IDGen struct {
	mu       sync.Mutex
	counters map[string]uint64
}

func (g *IDGen) Next(prefix string) string {
	g.mu.Lock()
	if g.counters == nil {
		g.counters = make(map[string]uint64)
	}
	g.counters[prefix]++
	n := g.counters[prefix]
	g.mu.Unlock()
	return prefix + "_" + strconv.FormatUint(n, 10)
}

type Phase string

const (
	PhaseDNS          Phase = "dns"
	PhaseTCPConnect   Phase = "tcp_connect"
	PhaseProxyConnect Phase = "proxy_connect"
	PhaseTLS          Phase = "tls"
	PhaseRequestWrite Phase = "request_write"
	PhaseTTFBWait     Phase = "ttfb_wait"
	PhaseBodyDownload Phase = "body_download"
	PhaseTotal        Phase = "total"
)

var PhaseOrder = []Phase{
	PhaseDNS, PhaseTCPConnect, PhaseProxyConnect, PhaseTLS,
	PhaseRequestWrite, PhaseTTFBWait, PhaseBodyDownload,
}

type Observation struct {
	ID                string `json:"id"`
	Phase             Phase  `json:"phase"`
	StartNS           *int64 `json:"start_ns"`
	DurationNS        *int64 `json:"duration_ns"`
	UnavailableReason string `json:"unavailable_reason,omitempty"`
}

func Measured(id string, p Phase, start, end int64) *Observation {
	duration := end - start
	return &Observation{ID: id, Phase: p, StartNS: &start, DurationNS: &duration}
}

func Unavailable(id string, p Phase, reason string) *Observation {
	return &Observation{ID: id, Phase: p, UnavailableReason: reason}
}

type ErrorCategory string

const (
	ErrorDNSNXDomain          ErrorCategory = "dns_nxdomain"
	ErrorDNSServfail          ErrorCategory = "dns_servfail"
	ErrorDNSTimeout           ErrorCategory = "dns_timeout"
	ErrorDNSNoAddress         ErrorCategory = "dns_no_address"
	ErrorDNSFailure           ErrorCategory = "dns_failure"
	ErrorDNSNoRecords         ErrorCategory = "dns_no_records"
	ErrorConnectRefused       ErrorCategory = "connect_refused"
	ErrorConnectTimeout       ErrorCategory = "connect_timeout"
	ErrorConnectUnreachable   ErrorCategory = "connect_unreachable"
	ErrorConnectFailure       ErrorCategory = "connect_failure"
	ErrorProxyFailure         ErrorCategory = "proxy_failure"
	ErrorTLSVerify            ErrorCategory = "tls_verify"
	ErrorTLSHandshake         ErrorCategory = "tls_handshake"
	ErrorTLSTimeout           ErrorCategory = "tls_timeout"
	ErrorHTTPProtocol         ErrorCategory = "http_protocol"
	ErrorHTTPTimeout          ErrorCategory = "http_timeout"
	ErrorRedirectLimit        ErrorCategory = "redirect_limit"
	ErrorUnsafeRedirectMethod ErrorCategory = "unsafe_redirect_method"
	ErrorTimeoutTotal         ErrorCategory = "timeout_total"
	ErrorCancelled            ErrorCategory = "cancelled"
	ErrorInternal             ErrorCategory = "internal"
)

type ErrorInfo struct {
	Category ErrorCategory `json:"category"`
	Phase    Phase         `json:"phase"`
	Message  string        `json:"message"`
}

type DNSQuery struct {
	ID         string     `json:"id"`
	Type       string     `json:"type"`
	Server     string     `json:"server"`
	StartNS    int64      `json:"start_ns"`
	DurationNS *int64     `json:"duration_ns"`
	Rcode      *string    `json:"rcode"`
	Answers    []string   `json:"answers"`
	Outcome    string     `json:"outcome"` // answered, failed, or abandoned
	Error      *ErrorInfo `json:"error"`
}

type DNSResult struct {
	Path       string       `json:"path"` // system or explicit
	Server     string       `json:"server"`
	Queries    []DNSQuery   `json:"queries"`
	CNAMEChain []string     `json:"cname_chain"`
	Addrs      []netip.Addr `json:"addrs"`
}

type ConnectOutcome string

const (
	ConnectConnected         ConnectOutcome = "connected"
	ConnectRefused           ConnectOutcome = "refused"
	ConnectTimeout           ConnectOutcome = "timeout"
	ConnectUnreachable       ConnectOutcome = "unreachable"
	ConnectCancelledLostRace ConnectOutcome = "cancelled_lost_race"
	ConnectError             ConnectOutcome = "error"
)

type ConnectAttempt struct {
	ID        string         `json:"id"`
	Address   netip.AddrPort `json:"address"`
	Family    string         `json:"family"` // ipv4 or ipv6
	StartNS   int64          `json:"start_ns"`
	EndNS     int64          `json:"end_ns"`
	Outcome   ConnectOutcome `json:"outcome"`
	LocalAddr string         `json:"local_addr"`
	Error     string         `json:"error"`
}

type CertSummary struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	SANs      []string  `json:"sans"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	SHA256    string    `json:"sha256"`
}

type VerifyError struct {
	Category string `json:"category"` // expired, not_yet_valid, hostname_mismatch, unknown_authority, or other
	Detail   string `json:"detail"`
}

type TLSInfo struct {
	Version       string        `json:"version"`
	Cipher        string        `json:"cipher"`
	ALPN          string        `json:"alpn"`
	ServerName    string        `json:"server_name"`
	Resumed       bool          `json:"resumed"`
	Verified      bool          `json:"verified"`
	Insecure      bool          `json:"insecure"`
	VerifyError   *VerifyError  `json:"verify_error"`
	Chain         []CertSummary `json:"chain"`
	DaysRemaining *int          `json:"days_remaining"`
	Revocation    string        `json:"revocation"` // unknown
}

type ProxyInfo struct {
	URL           string `json:"url"` // redacted
	ConnectStatus *int   `json:"connect_status"`
}

type HTTPInfo struct {
	Protocol         string            `json:"protocol"`
	Status           int               `json:"status"`
	StatusText       string            `json:"status_text"`
	InterimResponses int               `json:"interim_responses"`
	ResponseBytes    int64             `json:"response_bytes"`
	Truncated        bool              `json:"truncated"`
	Headers          map[string]string `json:"headers"`
	Location         string            `json:"location"`
}

type Hop struct {
	ID                     string                 `json:"id"`
	URL                    string                 `json:"url"`
	RedirectParent         *string                `json:"redirect_parent"`
	RetryIndex             int                    `json:"retry_index"`
	RetryReason            string                 `json:"retry_reason"`
	ConnectionID           string                 `json:"connection_id"`
	Reused                 bool                   `json:"reused"`
	ReuseUnavailableReason string                 `json:"reuse_unavailable_reason"`
	Proxy                  *ProxyInfo             `json:"proxy"`
	DNS                    *DNSResult             `json:"dns"`
	ConnectAttempts        []ConnectAttempt       `json:"connect_attempts"`
	TLS                    *TLSInfo               `json:"tls"`
	HTTP                   *HTTPInfo              `json:"http"`
	Phases                 map[Phase]*Observation `json:"phases"` // PhaseOrder and PhaseTotal, with Unavailable for skipped phases
	Error                  *ErrorInfo             `json:"error"`
}

type Sample struct {
	Index               int    `json:"index"`
	Status              string `json:"status"` // ok or failed
	Hops                []Hop  `json:"hops"`
	ExpectStatusMatched *bool  `json:"expect_status_matched"`
}

type Aggregate struct {
	Count    int    `json:"count"`
	MinNS    *int64 `json:"min_ns"`
	MedianNS *int64 `json:"median_ns"`
	MaxNS    *int64 `json:"max_ns"`
}

type Finding struct {
	ID          string   `json:"id"`
	RuleID      string   `json:"rule_id"`
	RuleVersion int      `json:"rule_version"`
	Severity    string   `json:"severity"`   // info, warning, or error
	Confidence  string   `json:"confidence"` // high, medium, or low
	Summary     string   `json:"summary"`
	Explanation string   `json:"explanation"`
	Evidence    []string `json:"evidence"`
	Limitations []string `json:"limitations"`
	Next        []string `json:"next"`
}

type Vantage struct {
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	HostnameHash string `json:"hostname_hash"`
}

type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Go      string `json:"go"`
}

type Run struct {
	SchemaVersion string              `json:"schema_version"` // 1
	Tool          ToolInfo            `json:"tool"`
	ID            string              `json:"id"`
	StartedAt     time.Time           `json:"started_at"`
	DurationNS    int64               `json:"duration_ns"`
	Target        string              `json:"target"` // redacted
	Method        string              `json:"method"`
	Status        string              `json:"status"` // ok, failed, or interrupted
	Insecure      bool                `json:"insecure"`
	Vantage       Vantage             `json:"vantage"`
	Environment   *Environment        `json:"environment,omitempty"`
	Samples       []Sample            `json:"samples"`
	Aggregates    map[Phase]Aggregate `json:"aggregates"`
	Findings      []Finding           `json:"findings"`
}

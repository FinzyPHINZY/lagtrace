package observe

import (
	"net/netip"
	"time"
)

type DNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	TTL   uint32 `json:"ttl"`
	Value string `json:"value"`
}

type DNSFlags struct {
	Authoritative      bool `json:"authoritative"`
	RecursionAvailable bool `json:"recursion_available"`
	AuthenticatedData  bool `json:"authenticated_data"`
}

// DNSMessage is one question sent to one server.
type DNSMessage struct {
	ID         string      `json:"id"`
	Name       string      `json:"name"`
	Type       string      `json:"type"`
	Server     string      `json:"server"`
	Transport  string      `json:"transport"` // udp or tcp
	Truncated  bool        `json:"truncated"` // the UDP answer was truncated, so TCP was tried
	StartNS    int64       `json:"start_ns"`
	DurationNS int64       `json:"duration_ns"`
	Rcode      *string     `json:"rcode"`
	Flags      *DNSFlags   `json:"flags"`
	Answer     []DNSRecord `json:"answer"`
	Authority  []DNSRecord `json:"authority"`
	Additional []DNSRecord `json:"additional"`
	Error      *ErrorInfo  `json:"error"`
}

// DNSLookup is the result for one requested record type.
type DNSLookup struct {
	Type       string       `json:"type"`
	Server     string       `json:"server"`
	Outcome    string       `json:"outcome"` // answered, no_records, nxdomain, servfail, refused, no_response, tcp_failed, cname_loop, cancelled, or failed
	CNAMEChain []DNSRecord  `json:"cname_chain"`
	Records    []DNSRecord  `json:"records"`
	Queries    []DNSMessage `json:"queries"`
	Error      *ErrorInfo   `json:"error"`
}

type DNSServer struct {
	Address string `json:"address"`
	Local   bool   `json:"local"` // a loopback address: a cache or forwarder on this computer
}

// SystemLookup is the address lookup that other programs on this computer use.
type SystemLookup struct {
	ID         string       `json:"id"`
	StartNS    int64        `json:"start_ns"`
	DurationNS int64        `json:"duration_ns"`
	Outcome    string       `json:"outcome"` // answered, not_found, no_response, cancelled, or failed
	Addresses  []netip.Addr `json:"addresses"`
	Error      *ErrorInfo   `json:"error"`
}

type DNSReport struct {
	SchemaVersion string        `json:"schema_version"` // 1
	Kind          string        `json:"kind"`           // dns
	Tool          ToolInfo      `json:"tool"`
	ID            string        `json:"id"`
	StartedAt     time.Time     `json:"started_at"`
	DurationNS    int64         `json:"duration_ns"`
	Target        string        `json:"target"`
	Name          string        `json:"name"`
	Status        string        `json:"status"` // ok, failed, or interrupted
	Source        string        `json:"source"` // configured, resolver, or compared
	Vantage       Vantage       `json:"vantage"`
	Servers       []DNSServer   `json:"servers"`
	Lookups       []DNSLookup   `json:"lookups"`
	SystemLookup  *SystemLookup `json:"system_lookup"` // null unless the configured servers were asked for addresses
	Notes         []string      `json:"notes"`
	Error         *ErrorInfo    `json:"error"`
	Findings      []Finding     `json:"findings"`
}

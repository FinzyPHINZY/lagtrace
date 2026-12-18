package observe

import "time"

type ClientCertificate struct {
	Requested bool   `json:"requested"`
	Provided  bool   `json:"provided"`
	Outcome   string `json:"outcome"` // not_requested, unknown, no_rejection_seen, rejected, or connection_closed
}

type TLSReport struct {
	SchemaVersion     string                 `json:"schema_version"` // 1
	Kind              string                 `json:"kind"`           // tls
	Tool              ToolInfo               `json:"tool"`
	ID                string                 `json:"id"`
	StartedAt         time.Time              `json:"started_at"`
	DurationNS        int64                  `json:"duration_ns"`
	Target            string                 `json:"target"`
	Status            string                 `json:"status"` // ok, failed, or interrupted
	Insecure          bool                   `json:"insecure"`
	Vantage           Vantage                `json:"vantage"`
	DNS               *DNSResult             `json:"dns"`
	ConnectAttempts   []ConnectAttempt       `json:"connect_attempts"`
	TLS               *TLSInfo               `json:"tls"`
	ClientCertificate ClientCertificate      `json:"client_certificate"`
	Phases            map[Phase]*Observation `json:"phases"` // dns, tcp_connect, tls, and total
	Notes             []string               `json:"notes"`
	Error             *ErrorInfo             `json:"error"`
	Findings          []Finding              `json:"findings"`
}

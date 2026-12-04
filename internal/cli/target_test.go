package cli

import (
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		assumed bool
		wantErr string
	}{
		{name: "HTTPS URL", raw: "https://api.example.com/x", want: "https://api.example.com/x"},
		{name: "HTTP URL", raw: "http://api.example.com", want: "http://api.example.com"},
		{name: "bare hostname", raw: "api.example.com", want: "https://api.example.com/", assumed: true},
		{name: "bare hostname with path and query", raw: "api.example.com/health?x=1", want: "https://api.example.com/health?x=1", assumed: true},
		{name: "scheme separator in query", raw: "api.example.com?next=http://web.example/", want: "https://api.example.com/?next=http://web.example/", assumed: true},
		{name: "ambiguous port", raw: "api.example.com:8443", wantErr: "ambiguous target: add a scheme, e.g. https://api.example.com:8443"},
		{name: "ambiguous port with query", raw: "api.example.com:8443?token=canary", wantErr: "ambiguous target: add a scheme, e.g. https://api.example.com:8443"},
		{name: "unsupported scheme", raw: "ftp://h/", wantErr: `unsupported scheme "ftp": use http:// or https://`},
		{name: "IDN", raw: "https://bücher.example/", want: "https://xn--bcher-kva.example/"},
		{name: "IDN with port", raw: "https://bücher.example:8443/", want: "https://xn--bcher-kva.example:8443/"},
		{name: "IPv6 literal with port", raw: "https://[::1]:8443/", want: "https://[::1]:8443/"},
		{name: "userinfo", raw: "https://user:pw@h/", want: "https://user:pw@h/"},
		{name: "missing target", wantErr: "missing target"},
		{name: "missing host", raw: "https:///path", wantErr: "missing target hostname"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, assumed, err := ParseTarget(tt.raw)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("ParseTarget() error = %v, want %q", err, tt.wantErr)
				}
				if strings.Contains(err.Error(), "canary") {
					t.Errorf("ParseTarget() error contains query value: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if u.String() != tt.want || assumed != tt.assumed {
				t.Errorf("ParseTarget() = %q, %t, want %q, %t", u, assumed, tt.want, tt.assumed)
			}
			if tt.name == "IPv6 literal with port" && (u.Hostname() != "::1" || u.Port() != "8443") {
				t.Errorf("parsed host = %q, port = %q, want ::1 and 8443", u.Hostname(), u.Port())
			}
			if tt.name == "userinfo" {
				pw, _ := u.User.Password()
				if u.User.Username() != "user" || pw != "pw" {
					t.Error("ParseTarget() lost URL userinfo")
				}
			}
		})
	}
}

func TestParseTargetAmbiguousHintUsesValidatedAuthority(t *testing.T) {
	const generic = "ambiguous target: add a scheme, e.g. https://example.com:8443"
	tests := []struct{ name, raw, want string }{
		{"hostname and port", "api.example.com:8443", "ambiguous target: add a scheme, e.g. https://api.example.com:8443"},
		{"IPv6 address and port", "[::1]:8443", "ambiguous target: add a scheme, e.g. https://[::1]:8443"},
		{"possible credentials", "user:canary", generic},
		{"raw controls", "api.example.com\x1b[31m:8443", generic},
		{"invalid hostname", "-example.com:8443", generic},
		{"invalid port", "api.example.com:65536", generic},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := ParseTarget(tt.raw)
			if err == nil || err.Error() != tt.want {
				t.Errorf("ParseTarget() error = %q, want %q", err, tt.want)
			}
		})
	}
}

package cli

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

var hintHostname = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.VerifyDNSLength(true))

// ParseTarget parses an HTTP(S) target and defaults bare hostnames to HTTPS.
func ParseTarget(raw string) (u *url.URL, assumedScheme bool, err error) {
	if raw == "" {
		return nil, false, errors.New("missing target")
	}

	// Check the initial component so a URL embedded in a path or query does
	// not count as an explicit target scheme.
	end := strings.IndexAny(raw, "/?#")
	if end == -1 {
		end = len(raw)
	}
	initial := raw[:end]
	explicitScheme := strings.HasSuffix(initial, ":") && strings.HasPrefix(raw[end:], "//")
	if !explicitScheme {
		if strings.Contains(initial, "@") {
			return nil, false, errors.New("target with userinfo requires http:// or https://")
		}
		if strings.Contains(initial, ":") {
			return nil, false, fmt.Errorf("ambiguous target: add a scheme, e.g. https://%s", targetExample(initial))
		}
		raw = "https://" + raw
	}

	u, err = url.Parse(raw)
	if err != nil {
		// A url.Parse error can include the original URL and its credentials.
		return nil, false, errors.New("invalid target URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, false, fmt.Errorf("unsupported scheme %q: use http:// or https://", u.Scheme)
	}
	hostname := u.Hostname()
	if hostname == "" {
		return nil, false, errors.New("missing target hostname")
	}
	if strings.HasPrefix(u.Host, "[") {
		addr, err := netip.ParseAddr(hostname)
		if err != nil || !addr.Is6() {
			return nil, false, errors.New("invalid target IPv6 address")
		}
	} else if strings.Contains(hostname, ":") {
		return nil, false, errors.New("target IPv6 addresses require brackets")
	} else if strings.IndexFunc(hostname, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 {
		ascii, err := idna.Lookup.ToASCII(hostname)
		if err != nil || ascii == "" {
			return nil, false, errors.New("invalid internationalized target hostname")
		}
		u.Host = ascii + strings.TrimPrefix(u.Host, hostname)
	}

	if !explicitScheme && u.Path == "" {
		u.Path = "/"
	}
	return u, !explicitScheme, nil
}

// targetExample returns a safe authority for the ambiguous-target hint.
func targetExample(authority string) string {
	const fallback = "example.com:8443"
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return fallback
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fallback
	}
	if strings.HasPrefix(authority, "[") {
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return fallback
		}
		return net.JoinHostPort(host, port)
	}
	ascii, err := hintHostname.ToASCII(host)
	if err != nil {
		return fallback
	}
	return net.JoinHostPort(ascii, port)
}

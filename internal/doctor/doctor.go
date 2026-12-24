package doctor

import (
	"fmt"
	"net/netip"
	"runtime"
	"strings"

	"github.com/FinzyPHINZY/lagtrace/internal/envinfo"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func Run(src envinfo.Sources, pool func() error) *observe.DoctorReport {
	env := envinfo.Collect(src, "", "")
	report := &observe.DoctorReport{Kind: "doctor", SchemaVersion: "1", Vantage: observe.Vantage{OS: src.GOOS, Arch: runtime.GOARCH}, Environment: env}
	report.Checks = []observe.DoctorCheck{
		dnsServers(env),
		dnsStub(env),
		dnsSearch(src.GOOS, env),
		hostsFile(src),
		proxy(src, env),
		routes(env),
		caStore(env, pool),
		capabilities(src.GOOS),
	}
	return report
}

func Failed(r *observe.DoctorReport) bool {
	for _, c := range r.Checks {
		if c.Status == "fail" {
			return true
		}
	}
	return false
}

func dnsServers(env observe.Environment) observe.DoctorCheck {
	c := observe.DoctorCheck{ID: "doctor.dns_servers"}
	switch {
	case env.DNSServers == nil && env.DNSServersUnavailableReason != "":
		c.Status, c.Summary, c.Detail = "fail", "Cannot read the DNS configuration", env.DNSServersUnavailableReason
	case len(env.DNSServers) == 0:
		c.Status, c.Summary, c.Detail = "fail", "No DNS servers are configured", "Name lookups through the system will fail. Pass --resolver to diagnose with a specific server."
	default:
		c.Status, c.Summary = "ok", "DNS servers: "+strings.Join(env.DNSServers, ", ")
	}
	return c
}

func dnsStub(env observe.Environment) observe.DoctorCheck {
	c := observe.DoctorCheck{ID: "doctor.dns_stub", Status: "ok", Summary: "No local DNS stub; lookups go straight to the configured servers"}
	for _, server := range env.DNSServers {
		addrPort, err := netip.ParseAddrPort(server)
		if err != nil || !addrPort.Addr().IsLoopback() {
			continue
		}
		name := "a local DNS service"
		switch addrPort.Addr().String() {
		case "127.0.0.53":
			name = "systemd-resolved"
		case "127.0.0.11":
			name = "Docker's embedded DNS"
		}
		c.Status = "info"
		c.Summary = fmt.Sprintf("%s answers DNS at %s", name, server)
		c.Detail = "It forwards lookups to other servers, so the answers depend on its own configuration, not only on this list."
		return c
	}
	return c
}

func dnsSearch(goos string, env observe.Environment) observe.DoctorCheck {
	c := observe.DoctorCheck{ID: "doctor.dns_search", Status: "info"}
	if goos == "windows" {
		c.Summary = "Search domains are not read on Windows"
		return c
	}
	ndots := 1
	if env.DNSNdots != nil {
		ndots = *env.DNSNdots
	}
	if len(env.DNSSearch) == 0 {
		c.Summary = fmt.Sprintf("No search domains (ndots %d)", ndots)
	} else {
		c.Summary = fmt.Sprintf("Search domains: %s (ndots %d)", strings.Join(env.DNSSearch, " "), ndots)
	}
	if ndots >= 5 && len(env.DNSSearch) > 0 {
		c.Status = "warn"
		c.Summary = fmt.Sprintf("ndots is %d with %d search domains", ndots, len(env.DNSSearch))
		c.Detail = fmt.Sprintf("Names with fewer than %d dots try every search domain before the name itself, which adds lookups. Kubernetes sets this by default. A trailing dot (example.com.) skips the search.", ndots)
	}
	return c
}

func hostsFile(src envinfo.Sources) observe.DoctorCheck {
	c := observe.DoctorCheck{ID: "doctor.hosts_file", Status: "info"}
	path, count, exists, err := envinfo.Hosts(src)
	switch {
	case err != nil:
		c.Status, c.Summary, c.Detail = "fail", "Cannot read "+path, err.Error()
	case !exists:
		c.Summary = "No hosts file at " + path
	default:
		c.Summary = fmt.Sprintf("%s has %d entries", path, count)
		c.Detail = "Entries here override DNS for those names."
	}
	return c
}

func proxy(src envinfo.Sources, env observe.Environment) observe.DoctorCheck {
	c := observe.DoctorCheck{ID: "doctor.proxy", Status: "ok", Summary: "No proxy variables set"}
	if len(env.ProxyEnv) == 0 {
		return c
	}
	c.Status = "info"
	parts := make([]string, 0, len(env.ProxyEnv))
	var warnings []string
	for _, v := range env.ProxyEnv {
		parts = append(parts, v.Name+"="+v.Value)
		upper := strings.ToUpper(v.Name)
		if upper == "ALL_PROXY" {
			warnings = append(warnings, v.Name+" is set, but lagtrace ignores it")
		}
		if (upper == "HTTP_PROXY" || upper == "HTTPS_PROXY") && strings.HasPrefix(strings.ToLower(v.Value), "socks") {
			warnings = append(warnings, v.Name+" is a SOCKS proxy, which lagtrace does not support")
		}
	}
	if src.GOOS != "windows" {
		for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} {
			upper, lower := src.Getenv(name), src.Getenv(strings.ToLower(name))
			if upper != "" && lower != "" && upper != lower {
				warnings = append(warnings, fmt.Sprintf("%s and %s differ; lagtrace uses %s", name, strings.ToLower(name), name))
			}
		}
	}
	c.Summary = "Proxy variables: " + strings.Join(parts, ", ")
	if len(warnings) > 0 {
		c.Status = "warn"
		c.Detail = strings.Join(warnings, ". ") + "."
	}
	return c
}

func routes(env observe.Environment) observe.DoctorCheck {
	c := observe.DoctorCheck{ID: "doctor.routes"}
	v4, v6 := env.IPv4Route, env.IPv6Route
	switch {
	case v4 == nil || v6 == nil:
		c.Status, c.Summary = "info", "Could not check the routes"
	case *v4 && *v6:
		c.Status, c.Summary = "ok", "IPv4 and IPv6 routes found"
	case *v4:
		c.Status, c.Summary, c.Detail = "warn", "No IPv6 route", "Connections will use IPv4 only. Names that resolve only to IPv6 addresses will not connect."
	case *v6:
		c.Status, c.Summary, c.Detail = "warn", "No IPv4 route", "Connections will use IPv6 only. Names that resolve only to IPv4 addresses will not connect."
	default:
		c.Status, c.Summary, c.Detail = "fail", "No IPv4 or IPv6 route", "This computer has no network route. Requests to other machines will fail."
	}
	return c
}

func caStore(env observe.Environment, pool func() error) observe.DoctorCheck {
	c := observe.DoctorCheck{ID: "doctor.ca_store", Status: "ok", Summary: "The system certificate store loads"}
	var notes []string
	if err := pool(); err != nil {
		c.Status, c.Summary = "fail", "The system certificate store cannot be loaded"
		notes = append(notes, err.Error()+". HTTPS checks will fail unless you pass --cacert")
	}
	if env.SSLCertFile != "" {
		notes = append(notes, "SSL_CERT_FILE="+env.SSLCertFile)
	}
	if env.SSLCertDir != "" {
		notes = append(notes, "SSL_CERT_DIR="+env.SSLCertDir)
	}
	c.Detail = strings.Join(notes, ". ")
	return c
}

func capabilities(goos string) observe.DoctorCheck {
	discovery := "/etc/resolv.conf"
	if goos == "windows" {
		discovery = "Windows network adapters"
	}
	return observe.DoctorCheck{ID: "doctor.capabilities", Status: "info",
		Summary: fmt.Sprintf("lagtrace on %s/%s", goos, runtime.GOARCH),
		Detail:  "DNS servers come from " + discovery + ". HTTP/1.1 and HTTP/2. HTTP CONNECT proxies; SOCKS proxies are not supported."}
}

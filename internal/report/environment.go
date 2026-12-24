package report

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func writeEnvironment(b *bytes.Buffer, env *observe.Environment) {
	if env == nil {
		return
	}
	b.WriteString("\nEnvironment\n")
	row := func(label, value string) { fmt.Fprintf(b, "  %-13s %s\n", label, clean(value)) }
	servers := strings.Join(env.DNSServers, ", ")
	switch {
	case env.DNSServers == nil && env.DNSServersUnavailableReason != "":
		servers = "unknown (" + env.DNSServersUnavailableReason + ")"
	case servers == "":
		servers = "none configured"
	}
	row("DNS servers", servers)
	search := strings.Join(env.DNSSearch, " ")
	if search == "" {
		search = "none"
	}
	if env.DNSNdots != nil {
		search += fmt.Sprintf(" (ndots %d)", *env.DNSNdots)
	}
	row("DNS search", search)
	if env.HostsEntry != nil {
		hosts := "no entry for the target"
		if len(env.HostsEntry) > 0 {
			hosts = "target → " + strings.Join(env.HostsEntry, ", ")
		}
		row("Hosts file", hosts)
	}
	proxies := make([]string, 0, len(env.ProxyEnv))
	for _, v := range env.ProxyEnv {
		proxies = append(proxies, v.Name+"="+v.Value)
	}
	if len(proxies) == 0 {
		proxies = append(proxies, "none")
	}
	row("Proxy env", strings.Join(proxies, ", "))
	row("Routes", "IPv4 "+yesNo(env.IPv4Route)+" · IPv6 "+yesNo(env.IPv6Route))
	ca := env.CASource
	if env.CASource == "file" {
		ca = "--cacert file"
	}
	for _, extra := range []struct{ name, value string }{{"SSL_CERT_FILE", env.SSLCertFile}, {"SSL_CERT_DIR", env.SSLCertDir}} {
		if extra.value != "" {
			ca += fmt.Sprintf(" (%s=%s)", extra.name, extra.value)
		}
	}
	row("Certificates", ca)
}

func yesNo(v *bool) string {
	switch {
	case v == nil:
		return "unknown"
	case *v:
		return "yes"
	default:
		return "no"
	}
}

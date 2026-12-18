package cli

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/cobra"
	"golang.org/x/net/idna"

	"github.com/FinzyPHINZY/lagtrace/internal/diagnose"
	"github.com/FinzyPHINZY/lagtrace/internal/inspect"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/report"
)

var dnsTypes = []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "PTR", "SRV", "CAA"}

func newDNSCmd(version string) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "dns <name>",
		Short:   "Show what DNS says about a name and which server said it",
		Example: "  lagtrace dns example.com\n  lagtrace dns example.com --type MX,TXT\n  lagtrace dns --reverse 192.0.2.10\n  lagtrace dns example.com --compare-resolvers 1.1.1.1,8.8.8.8",
		Args:    cobra.ExactArgs(1),
	}
	f := cmd.Flags()
	f.StringSlice("type", []string{"A", "AAAA"}, "record types: "+strings.Join(dnsTypes, ", "))
	f.Bool("reverse", false, "look up the name of an IP address")
	f.String("resolver", "", "ask this DNS server instead of the configured ones")
	f.StringSlice("compare-resolvers", nil, "ask 2 to 5 DNS servers and compare their answers")
	f.Duration("timeout", 5*time.Second, "overall timeout")
	cmd.RunE = func(cmd *cobra.Command, args []string) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = exitError{code: 3, message: "internal error"}
			}
		}()
		return runDNS(cmd, args[0], version)
	}
	return cmd
}

func runDNS(cmd *cobra.Command, raw, version string) error {
	f := cmd.Flags()
	invalid := func(message string) error { return exitError{code: 2, message: message} }

	reverse, _ := f.GetBool("reverse")
	name, err := ParseDNSTarget(raw, reverse)
	if err != nil {
		return invalid(err.Error())
	}
	requested, _ := f.GetStringSlice("type")
	if reverse {
		if f.Changed("type") {
			return invalid("--reverse always looks up PTR records and cannot be combined with --type")
		}
		requested = []string{"PTR"}
	}
	var types []string
	for _, value := range requested {
		value = strings.ToUpper(strings.TrimSpace(value))
		if !slices.Contains(dnsTypes, value) {
			return invalid("--type must be one of " + strings.Join(dnsTypes, ", "))
		}
		if !slices.Contains(types, value) {
			types = append(types, value)
		}
	}
	if len(types) == 0 {
		return invalid("--type must not be empty")
	}
	spec := inspect.DNSSpec{Target: raw, Name: name, Types: types, Tool: observe.ToolInfo{Name: "lagtrace", Version: version, Commit: Commit, Go: runtime.Version()}}
	if !reverse {
		spec.Target = name
	}
	if f.Changed("resolver") {
		value, _ := f.GetString("resolver")
		if spec.Resolver, err = dnsprobe.ParseServer(value); err != nil {
			return invalid("--resolver must be a DNS server address, with an optional port")
		}
	}
	if f.Changed("compare-resolvers") {
		if f.Changed("resolver") {
			return invalid("--compare-resolvers and --resolver conflict")
		}
		values, _ := f.GetStringSlice("compare-resolvers")
		for _, value := range values {
			server, err := dnsprobe.ParseServer(strings.TrimSpace(value))
			if err != nil {
				return invalid("--compare-resolvers must list DNS server addresses, with optional ports")
			}
			if !slices.Contains(spec.Compare, server) {
				spec.Compare = append(spec.Compare, server)
			}
		}
		if len(spec.Compare) < 2 || len(spec.Compare) > 5 {
			return invalid("--compare-resolvers needs 2 to 5 different DNS servers")
		}
	}
	if spec.Timeout, _ = f.GetDuration("timeout"); spec.Timeout <= 0 {
		return invalid("--timeout must be positive")
	}

	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	opts := readOutputOptions(cmd, false)
	result := inspect.DNS(ctx, spec)
	result.Findings = diagnose.EvaluateDNS(result)
	err = opts.write(cmd, func(w io.Writer) error {
		switch {
		case opts.Format == "json":
			return report.WriteDNSJSON(w, result)
		case opts.Mode == modePlain:
			return report.WriteDNSHuman(w, result, opts.human())
		default:
			return report.WriteDNSStyled(w, result, opts.styled())
		}
	})
	if err != nil {
		return err
	}
	return statusError(result.Status)
}

// ParseDNSTarget returns the ASCII name to look up.
func ParseDNSTarget(raw string, reverse bool) (string, error) {
	addr, err := netip.ParseAddr(raw)
	if reverse {
		if err != nil || addr.Zone() != "" {
			return "", errors.New("--reverse needs an IP address")
		}
		name, err := dns.ReverseAddr(addr.Unmap().String())
		if err != nil {
			return "", errors.New("--reverse needs an IP address")
		}
		return strings.TrimSuffix(name, "."), nil
	}
	if err == nil {
		return "", errors.New("the target is an IP address; add --reverse to look up its name")
	}
	if strings.ContainsAny(raw, "/:@") {
		return "", errors.New("dns accepts a plain name such as example.com, not a URL or port")
	}
	name := raw
	if strings.IndexFunc(raw, func(r rune) bool { return r > 127 }) >= 0 {
		if name, err = idna.Lookup.ToASCII(raw); err != nil {
			return "", errors.New("invalid internationalized name")
		}
	}
	if _, ok := dns.IsDomainName(name); !ok || name == "" || strings.IndexFunc(name, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._*", r))
	}) >= 0 {
		return "", errors.New("invalid DNS name")
	}
	return name, nil
}

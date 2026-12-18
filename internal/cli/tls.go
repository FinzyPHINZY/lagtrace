package cli

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/net/idna"

	"github.com/FinzyPHINZY/lagtrace/internal/diagnose"
	"github.com/FinzyPHINZY/lagtrace/internal/inspect"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/tlsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/report"
)

func newTLSCmd(version string) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "tls <host[:port]>",
		Short:   "Check a server's certificate and TLS settings without sending a request",
		Example: "  lagtrace tls example.com\n  lagtrace tls 192.0.2.10:8443 --sni api.example.com",
		Args:    cobra.ExactArgs(1),
	}
	f := cmd.Flags()
	f.Duration("timeout", 10*time.Second, "overall timeout")
	f.Bool("ipv4", false, "use IPv4 only")
	f.Bool("ipv6", false, "use IPv6 only")
	f.String("resolver", "", "explicit DNS resolver")
	f.String("connect-to", "", "connect to this address instead of resolving the target")
	f.String("sni", "", "TLS server name override")
	f.String("cacert", "", "CA certificate bundle")
	f.String("cert", "", "client certificate")
	f.String("key", "", "client private key")
	f.Bool("insecure", false, "report certificate problems without failing")
	cmd.RunE = func(cmd *cobra.Command, args []string) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = exitError{code: 3, message: "internal error"}
			}
		}()
		return runTLS(cmd, args[0], version)
	}
	return cmd
}

func runTLS(cmd *cobra.Command, raw, version string) error {
	f := cmd.Flags()
	getString := func(name string) string { v, _ := f.GetString(name); return v }
	getBool := func(name string) bool { v, _ := f.GetBool(name); return v }
	invalid := func(message string) error { return exitError{code: 2, message: message} }

	host, port, err := ParseTLSTarget(raw)
	if err != nil {
		return invalid(err.Error())
	}
	spec := inspect.TLSSpec{
		Host: host, Port: port, SNI: getString("sni"), Insecure: getBool("insecure"), Resolver: getString("resolver"), ConnectTo: getString("connect-to"),
		Tool: observe.ToolInfo{Name: "lagtrace", Version: version, Commit: Commit, Go: runtime.Version()},
	}
	if spec.Timeout, _ = f.GetDuration("timeout"); spec.Timeout <= 0 {
		return invalid("--timeout must be positive")
	}
	switch {
	case getBool("ipv4") && getBool("ipv6"):
		return invalid("--ipv4 and --ipv6 conflict")
	case getBool("ipv4"):
		spec.Family = dnsprobe.FamilyIPv4
	case getBool("ipv6"):
		spec.Family = dnsprobe.FamilyIPv6
	}
	if spec.ConnectTo != "" {
		if _, err := netip.ParseAddrPort(spec.ConnectTo); err != nil {
			return invalid("--connect-to must be an IP address and port")
		}
	}
	if (getString("cert") == "") != (getString("key") == "") {
		return invalid("--cert and --key must be provided together")
	}
	if path := getString("cacert"); path != "" {
		if spec.RootCAs, err = tlsprobe.LoadCAPool(path); err != nil {
			return invalid("cannot load --cacert")
		}
	}
	if path := getString("cert"); path != "" {
		if spec.ClientCert, err = tlsprobe.LoadClientCert(path, getString("key")); err != nil {
			return invalid("cannot load --cert/--key")
		}
	}

	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	opts := readOutputOptions(cmd, false)
	result := inspect.TLS(ctx, spec)
	result.Findings = diagnose.EvaluateTLS(result)
	err = opts.write(cmd, func(w io.Writer) error {
		switch {
		case opts.Format == "json":
			return report.WriteTLSJSON(w, result, nil)
		case opts.Mode == modePlain:
			return report.WriteTLSHuman(w, result, nil, opts.human())
		default:
			return report.WriteTLSStyled(w, result, nil, opts.styled())
		}
	})
	if err != nil {
		return err
	}
	return statusError(result.Status)
}

func ParseTLSTarget(raw string) (string, uint16, error) {
	if raw == "" {
		return "", 0, errors.New("missing target")
	}
	if scheme, _, ok := strings.Cut(raw, "://"); ok {
		if !strings.EqualFold(scheme, "https") {
			return "", 0, errors.New("tls accepts a host, host:port or https:// URL")
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return "", 0, errors.New("invalid target URL")
		}
		raw = u.Host
	}
	host, portText := raw, "443"
	if _, err := netip.ParseAddr(raw); err != nil {
		switch {
		case strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]"):
			host = raw[1 : len(raw)-1]
		case strings.Contains(raw, ":"):
			if host, portText, err = net.SplitHostPort(raw); err != nil {
				return "", 0, errors.New("invalid target: use host or host:port")
			}
		}
		if strings.HasPrefix(raw, "[") {
			if addr, err := netip.ParseAddr(host); err != nil || !addr.Is6() {
				return "", 0, errors.New("invalid target IPv6 address")
			}
		}
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return "", 0, errors.New("invalid target port")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host, uint16(port), nil
	}
	ascii := host
	if strings.IndexFunc(host, func(r rune) bool { return r > 127 }) >= 0 {
		if ascii, err = idna.Lookup.ToASCII(host); err != nil {
			return "", 0, errors.New("invalid internationalized target hostname")
		}
	}
	if ascii == "" || strings.IndexFunc(ascii, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_')
	}) >= 0 {
		return "", 0, errors.New("invalid target hostname")
	}
	return ascii, uint16(port), nil
}

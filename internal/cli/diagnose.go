package cli

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/diagnose"
	"github.com/FinzyPHINZY/lagtrace/internal/engine"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/proxyprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/tlsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/report"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
	"github.com/FinzyPHINZY/lagtrace/internal/ui"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

func newDiagnoseCmd(version string) *cobra.Command {
	cmd := &cobra.Command{Use: "diagnose <url>", Short: "Measure an HTTP(S) request and explain where time went", Args: cobra.ExactArgs(1)}
	f := cmd.Flags()
	f.StringP("method", "X", "GET", "HTTP method")
	f.StringArrayP("header", "H", nil, "request header (repeatable)")
	f.StringP("data", "d", "", "request body")
	f.String("data-file", "", "read request body from file")
	f.Duration("timeout", 30*time.Second, "overall timeout")
	f.Duration("connect-timeout", 10*time.Second, "TCP connection timeout")
	f.Duration("tls-timeout", 10*time.Second, "TLS handshake timeout")
	f.Duration("dns-timeout", 5*time.Second, "DNS lookup timeout")
	f.Duration("ttfb-timeout", 0, "first-byte timeout")
	f.Int("samples", 1, "number of samples (1-50)")
	f.Duration("interval", 0, "delay between samples")
	f.Bool("ipv4", false, "use IPv4 only")
	f.Bool("ipv6", false, "use IPv6 only")
	f.String("resolver", "", "explicit DNS resolver")
	f.String("connect-to", "", "connect to this address instead of resolving the target")
	f.String("sni", "", "TLS server name override")
	f.String("cacert", "", "CA certificate bundle")
	f.String("cert", "", "client certificate")
	f.String("key", "", "client private key")
	f.Bool("insecure", false, "disable TLS certificate verification")
	f.Bool("http1.1", false, "require HTTP/1.1")
	f.Bool("http2", false, "require HTTP/2")
	f.Int("max-redirects", 10, "maximum redirects")
	f.String("proxy", "", "HTTP proxy URL")
	f.String("no-proxy", "", "proxy bypass list")
	f.String("expect-status", "", "accepted status codes, e.g. 2xx,301")
	f.Int("retries", 0, "retry failed safe-method hops (0-5)")
	f.String("max-body", "100MB", "maximum response bytes")
	f.Bool("allow-unsafe", false, "allow methods that can change server state")
	f.Bool("keep-auth-on-redirect", false, "forward authorization on cross-origin redirects")
	f.StringArray("redact-param", nil, "additional sensitive query parameter (repeatable)")
	cmd.RunE = func(cmd *cobra.Command, args []string) (err error) {
		defer func() {
			if recovered := recover(); recovered != nil {
				err = exitError{code: 3, message: "internal error"}
			}
		}()
		return runDiagnose(cmd, args[0], version)
	}
	return cmd
}

func runDiagnose(cmd *cobra.Command, rawTarget, version string) error {
	f := cmd.Flags()
	getString := func(name string) string { v, _ := f.GetString(name); return v }
	getBool := func(name string) bool { v, _ := f.GetBool(name); return v }
	getInt := func(name string) int { v, _ := f.GetInt(name); return v }
	getDuration := func(name string) time.Duration { v, _ := f.GetDuration(name); return v }
	invalid := func(message string) error { return exitError{code: 2, message: message} }

	target, assumed, err := ParseTarget(rawTarget)
	if err != nil {
		return invalid(err.Error())
	}
	method := strings.ToUpper(getString("method"))
	if !f.Changed("method") && (f.Changed("data") || f.Changed("data-file")) {
		method = http.MethodPost
	}
	if method == "" || !validMethod(method) {
		return invalid("invalid HTTP method")
	}
	allowUnsafe := getBool("allow-unsafe")
	if !allowUnsafe && method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		return invalid(fmt.Sprintf("method %s may change server state; pass --allow-unsafe to send it", method))
	}
	if getBool("http1.1") && getBool("http2") {
		return invalid("--http1.1 and --http2 conflict")
	}
	if getBool("ipv4") && getBool("ipv6") {
		return invalid("--ipv4 and --ipv6 conflict")
	}
	if getInt("samples") < 1 || getInt("samples") > 50 {
		return invalid("--samples must be 1..50")
	}
	if getInt("retries") < 0 || getInt("retries") > 5 {
		return invalid("--retries must be 0..5")
	}
	if getInt("max-redirects") < 0 {
		return invalid("--max-redirects must be non-negative")
	}
	for _, name := range []string{"timeout", "connect-timeout", "tls-timeout", "dns-timeout"} {
		if getDuration(name) <= 0 {
			return invalid("--" + name + " must be positive")
		}
	}
	for _, name := range []string{"ttfb-timeout", "interval"} {
		if getDuration(name) < 0 {
			return invalid("--" + name + " must be non-negative")
		}
	}
	if (getString("cert") == "") != (getString("key") == "") {
		return invalid("--cert and --key must be provided together")
	}
	if f.Changed("data") && f.Changed("data-file") {
		return invalid("--data and --data-file conflict")
	}
	if connectTo := getString("connect-to"); connectTo != "" {
		if _, err := netip.ParseAddrPort(connectTo); err != nil {
			return invalid("--connect-to must be an IP address and port")
		}
	}
	if _, err := proxyprobe.Select(proxyprobe.Config{Proxy: getString("proxy"), NoProxy: getString("no-proxy")}, target); err != nil {
		return invalid(err.Error())
	}
	maxBody, err := parseByteSize(getString("max-body"))
	if err != nil {
		return invalid("invalid --max-body size")
	}
	var body []byte
	if f.Changed("data") {
		body = []byte(getString("data"))
	}
	if f.Changed("data-file") {
		body, err = os.ReadFile(getString("data-file"))
		if err != nil {
			return invalid("cannot read --data-file")
		}
	}
	var matcher engine.StatusMatcher
	if getString("expect-status") != "" {
		matcher, err = engine.ParseStatusMatcher(getString("expect-status"))
		if err != nil {
			return invalid(err.Error())
		}
	}
	var rootCAs *x509.CertPool
	if getString("cacert") != "" {
		rootCAs, err = tlsprobe.LoadCAPool(getString("cacert"))
		if err != nil {
			return invalid("cannot load --cacert")
		}
	}
	var clientCert *tls.Certificate
	if getString("cert") != "" {
		clientCert, err = tlsprobe.LoadClientCert(getString("cert"), getString("key"))
		if err != nil {
			return invalid("cannot load --cert/--key")
		}
	}
	values, _ := f.GetStringArray("header")
	headers := make(http.Header)
	secretValues := []string{}
	for _, entry := range values {
		name, value, ok := strings.Cut(entry, ":")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || !validHeaderName(name) || strings.ContainsAny(value, "\r\n") {
			return invalid("invalid --header")
		}
		if strings.HasPrefix(value, "$env:") {
			key := strings.TrimPrefix(value, "$env:")
			resolved, ok := os.LookupEnv(key)
			if !ok {
				return invalid("environment variable " + key + " is not set")
			}
			value = resolved
			secretValues = append(secretValues, resolved)
		}
		if strings.ContainsAny(value, "\r\n") {
			return invalid("invalid --header")
		}
		if sensitiveHeader(name) {
			secretValues = append(secretValues, value)
		}
		headers.Add(name, value)
	}
	params, _ := f.GetStringArray("redact-param")
	redactor := security.NewRedactor(params, secretValues)
	if assumed {
		fmt.Fprintf(cmd.ErrOrStderr(), "note: no scheme given, using %s\n", redactor.URL(target))
	}
	family := dnsprobe.FamilyAny
	if getBool("ipv4") {
		family = dnsprobe.FamilyIPv4
	}
	if getBool("ipv6") {
		family = dnsprobe.FamilyIPv6
	}
	proto := ""
	if getBool("http1.1") {
		proto = "http1.1"
	}
	if getBool("http2") {
		proto = "http2"
	}
	spec := engine.RunSpec{Target: target, Method: method, Headers: headers, Body: body, AllowUnsafe: allowUnsafe,
		Timeout: getDuration("timeout"), ConnectTimeout: getDuration("connect-timeout"), TLSTimeout: getDuration("tls-timeout"),
		DNSTimeout: getDuration("dns-timeout"), TTFBTimeout: getDuration("ttfb-timeout"), Samples: getInt("samples"),
		Interval: getDuration("interval"), Retries: getInt("retries"), MaxRedirects: getInt("max-redirects"),
		KeepAuthOnRedirect: getBool("keep-auth-on-redirect"), Family: family, Resolver: getString("resolver"),
		ConnectTo: getString("connect-to"), SNI: getString("sni"), Insecure: getBool("insecure"), ForceProto: proto,
		Proxy: proxyprobe.Config{Proxy: getString("proxy"), NoProxy: getString("no-proxy")}, MaxBody: maxBody,
		ExpectStatus: matcher, Redactor: redactor,
		Tool: observe.ToolInfo{Name: "lagtrace", Version: version, Commit: Commit, Go: runtime.Version()},
	}
	spec.RootCAs = rootCAs
	spec.ClientCert = clientCert
	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	format, _ := cmd.Flags().GetString("format")
	if format == "" {
		format, _ = cmd.Root().PersistentFlags().GetString("format")
	}
	verbose, _ := cmd.Root().PersistentFlags().GetBool("verbose")
	quiet, _ := cmd.Root().PersistentFlags().GetBool("quiet")
	noColor, _ := cmd.Root().PersistentFlags().GetBool("no-color")
	outputPath, _ := cmd.Root().PersistentFlags().GetString("output")
	tty, width := terminalOptions(cmd.OutOrStdout())
	mode := chooseMode(modeInput{TTY: tty, Term: os.Getenv("TERM"), NoColor: noColor, Quiet: quiet, Format: format, OutputPath: outputPath, Width: width}, true)
	evaluate := func(run *observe.Run) { run.Findings = diagnose.Evaluate(run, run.Target) }
	if mode == modeLive {
		run, _, err := runLive(ctx, cancel, spec, cmd.OutOrStdout(), cmd.InOrStdin(), ui.Options{Color: !noColor, Width: width, Verbose: verbose}, redactor, evaluate)
		if err != nil {
			return exitError{code: 3, message: "cannot write report"}
		}
		if code := ExitCode(run); code != 0 {
			return exitError{code: code}
		}
		return nil
	}
	run := engine.Run(ctx, spec)
	evaluate(run)
	var output []byte
	var buffer strings.Builder
	switch {
	case format == "json":
		err = report.WriteJSON(&buffer, run, redactor)
	case mode == modePlain:
		err = report.WriteHuman(&buffer, run, redactor, report.HumanOptions{Color: tty && !noColor, Bars: tty && width >= 70, Verbose: verbose, Quiet: quiet, Width: width})
	default:
		err = report.WriteStyled(&buffer, run, redactor, report.StyledOptions{Color: !noColor, Width: width, Verbose: verbose})
	}
	if err != nil {
		return exitError{code: 3, message: "cannot render report"}
	}
	output = []byte(buffer.String())
	path, _ := cmd.Root().PersistentFlags().GetString("output")
	if path != "" {
		if err := writeAtomic(path, output); err != nil {
			return exitError{code: 3, message: "cannot write report file"}
		}
	} else if _, err := cmd.OutOrStdout().Write(output); err != nil {
		return exitError{code: 3, message: "cannot write report"}
	}
	if code := ExitCode(run); code != 0 {
		return exitError{code: code}
	}
	return nil
}

func parseByteSize(raw string) (int64, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	multiplier := int64(1)
	for _, unit := range []struct {
		suffix string
		value  int64
	}{{"GB", 1_000_000_000}, {"MB", 1_000_000}, {"KB", 1_000}} {
		if strings.HasSuffix(s, unit.suffix) {
			s = strings.TrimSpace(strings.TrimSuffix(s, unit.suffix))
			multiplier = unit.value
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > (1<<63-1)/multiplier {
		return 0, errors.New("invalid byte size")
	}
	return n * multiplier, nil
}

func validMethod(s string) bool     { return validToken(s) }
func validHeaderName(s string) bool { return validToken(s) }
func validToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r <= 32 || r >= 127 || strings.ContainsRune(`()<>@,;:\"/[]?={}`, r) {
			return false
		}
	}
	return true
}
func sensitiveHeader(name string) bool {
	name = strings.ToLower(name)
	for _, word := range []string{"token", "secret", "key", "auth", "cookie", "session", "password"} {
		if strings.Contains(name, word) {
			return true
		}
	}
	return false
}

func terminalOptions(w io.Writer) (bool, int) {
	file, ok := w.(*os.File)
	if !ok {
		if wrapped, yes := w.(*outputWriter); yes {
			file, ok = wrapped.Writer.(*os.File)
		}
	}
	if !ok || !term.IsTerminal(int(file.Fd())) {
		return false, 0
	}
	width, _, err := term.GetSize(int(file.Fd()))
	if err != nil {
		width = 80
	}
	return true, width
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".lagtrace-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

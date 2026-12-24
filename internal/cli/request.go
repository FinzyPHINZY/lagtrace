package cli

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/engine"
	"github.com/FinzyPHINZY/lagtrace/internal/envinfo"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/proxyprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/tlsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var requestFlagNames []string

func addRequestFlags(target *pflag.FlagSet, defaultSamples int) {
	f := pflag.NewFlagSet("request", pflag.ContinueOnError)
	f.StringP("method", "X", "GET", "HTTP method")
	f.StringArrayP("header", "H", nil, "request header (repeatable)")
	f.StringP("data", "d", "", "request body")
	f.String("data-file", "", "read request body from file")
	f.Duration("timeout", 30*time.Second, "overall timeout")
	f.Duration("connect-timeout", 10*time.Second, "TCP connection timeout")
	f.Duration("tls-timeout", 10*time.Second, "TLS handshake timeout")
	f.Duration("dns-timeout", 5*time.Second, "DNS lookup timeout")
	f.Duration("ttfb-timeout", 0, "first-byte timeout")
	f.Int("samples", defaultSamples, "number of samples (1-50)")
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
	if requestFlagNames == nil {
		f.VisitAll(func(flag *pflag.Flag) { requestFlagNames = append(requestFlagNames, flag.Name) })
	}
	target.AddFlagSet(f)
}

func buildRunSpec(cmd *cobra.Command, f *pflag.FlagSet, target *url.URL, version string) (engine.RunSpec, *security.Redactor, error) {
	getString := func(name string) string { v, _ := f.GetString(name); return v }
	getBool := func(name string) bool { v, _ := f.GetBool(name); return v }
	getInt := func(name string) int { v, _ := f.GetInt(name); return v }
	getDuration := func(name string) time.Duration { v, _ := f.GetDuration(name); return v }
	invalid := func(message string) (engine.RunSpec, *security.Redactor, error) {
		return engine.RunSpec{}, nil, exitError{code: 2, message: message}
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
	env := envinfo.Collect(envinfo.Default(), target.Hostname(), getString("cacert"))
	spec.Environment = &env
	return spec, redactor, nil
}

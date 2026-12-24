package envinfo

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
	"github.com/FinzyPHINZY/lagtrace/internal/probe/dnsprobe"
	"github.com/FinzyPHINZY/lagtrace/internal/security"
)

type Sources struct {
	GOOS     string
	ReadFile func(string) ([]byte, error)
	Getenv   func(string) string
	Servers  func() ([]string, error)
	Route    func(network string) (bool, error)
}

func Default() Sources {
	return Sources{GOOS: runtime.GOOS, ReadFile: os.ReadFile, Getenv: os.Getenv, Servers: dnsprobe.ConfiguredServers, Route: hasRoute}
}

var proxyNames = []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"}

func Collect(src Sources, host string, caFile string) observe.Environment {
	env := observe.Environment{DNSSearch: []string{}, ProxyEnv: []observe.ProxyVar{}, CASource: "system"}
	servers, err := src.Servers()
	if err != nil {
		env.DNSServersUnavailableReason = "cannot read DNS configuration: " + err.Error()
	} else {
		env.DNSServers = append([]string{}, servers...)
	}
	if src.GOOS != "windows" {
		ndots := 1
		if data, err := src.ReadFile("/etc/resolv.conf"); err == nil {
			search, n := dnsprobe.ParseResolvOptions(bytes.NewReader(data))
			if search != nil {
				env.DNSSearch = search
			}
			ndots = n
		}
		env.DNSNdots = &ndots
	}
	if host != "" {
		env.HostsEntry = []string{}
		if data, err := src.ReadFile(HostsFilePath(src.GOOS, src.Getenv)); err == nil {
			byHost, _ := HostsEntries(data)
			if addrs, ok := byHost[strings.ToLower(strings.TrimSuffix(host, "."))]; ok {
				env.HostsEntry = addrs
			}
		}
	}
	for _, name := range proxyNames {
		keys := []string{name, strings.ToLower(name)}
		if src.GOOS == "windows" {
			keys = keys[:1]
		}
		for _, key := range keys {
			value := src.Getenv(key)
			if value == "" {
				continue
			}
			if name != "NO_PROXY" {
				value = security.ProxyValue(value)
			}
			env.ProxyEnv = append(env.ProxyEnv, observe.ProxyVar{Name: key, Value: value})
		}
	}
	for network, dst := range map[string]**bool{"udp4": &env.IPv4Route, "udp6": &env.IPv6Route} {
		if ok, err := src.Route(network); err == nil {
			*dst = &ok
		}
	}
	if caFile != "" {
		env.CASource = "file"
	}
	if src.GOOS != "windows" {
		env.SSLCertFile = src.Getenv("SSL_CERT_FILE")
		env.SSLCertDir = src.Getenv("SSL_CERT_DIR")
	}
	return env
}

func HostsFilePath(goos string, getenv func(string) string) string {
	if goos != "windows" {
		return "/etc/hosts"
	}
	root := getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return root + `\System32\drivers\etc\hosts`
}

func HostsEntries(data []byte) (map[string][]string, int) {
	byHost := map[string][]string{}
	count := 0
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		count++
		for _, name := range fields[1:] {
			name = strings.ToLower(name)
			byHost[name] = append(byHost[name], fields[0])
		}
	}
	return byHost, count
}

func Hosts(src Sources) (path string, count int, exists bool, err error) {
	path = HostsFilePath(src.GOOS, src.Getenv)
	data, err := src.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return path, 0, false, nil
	}
	if err != nil {
		return path, 0, true, err
	}
	_, count = HostsEntries(data)
	return path, count, true, nil
}

func SystemPool() error {
	_, err := x509.SystemCertPool()
	return err
}

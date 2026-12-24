package envinfo

import (
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func fakeSources(goos string, files, env map[string]string) Sources {
	return Sources{
		GOOS: goos,
		ReadFile: func(name string) ([]byte, error) {
			if data, ok := files[name]; ok {
				return []byte(data), nil
			}
			return nil, fs.ErrNotExist
		},
		Getenv:  func(key string) string { return env[key] },
		Servers: func() ([]string, error) { return []string{"10.0.0.2:53"}, nil },
		Route:   func(network string) (bool, error) { return network == "udp4", nil },
	}
}

func TestCollectLinux(t *testing.T) {
	src := fakeSources("linux", map[string]string{
		"/etc/resolv.conf": "nameserver 10.0.0.2\nsearch a.example b.example\noptions ndots:5\n",
		"/etc/hosts":       "127.0.0.1 localhost\n10.0.0.5 api.example.com other # comment\n# 10.9.9.9 api.example.com\n",
	}, map[string]string{"HTTPS_PROXY": "http://u:p@proxy:3128", "no_proxy": "localhost", "SSL_CERT_FILE": "/certs.pem"})
	env := Collect(src, "API.example.com", "")
	if !slices.Equal(env.DNSServers, []string{"10.0.0.2:53"}) || env.DNSServersUnavailableReason != "" {
		t.Errorf("servers %v %q", env.DNSServers, env.DNSServersUnavailableReason)
	}
	if !slices.Equal(env.DNSSearch, []string{"a.example", "b.example"}) || env.DNSNdots == nil || *env.DNSNdots != 5 {
		t.Errorf("search %v ndots %v", env.DNSSearch, env.DNSNdots)
	}
	if !slices.Equal(env.HostsEntry, []string{"10.0.0.5"}) {
		t.Errorf("hosts %v", env.HostsEntry)
	}
	want := []observe.ProxyVar{{Name: "HTTPS_PROXY", Value: "http://proxy:3128"}, {Name: "no_proxy", Value: "localhost"}}
	if !slices.Equal(env.ProxyEnv, want) {
		t.Errorf("proxy %v", env.ProxyEnv)
	}
	for _, v := range env.ProxyEnv {
		if strings.Contains(v.Value, "u:p") {
			t.Errorf("credentials leaked: %v", v)
		}
	}
	if env.IPv4Route == nil || !*env.IPv4Route || env.IPv6Route == nil || *env.IPv6Route {
		t.Errorf("routes %v %v", env.IPv4Route, env.IPv6Route)
	}
	if env.CASource != "system" || env.SSLCertFile != "/certs.pem" {
		t.Errorf("ca %q %q", env.CASource, env.SSLCertFile)
	}
	if Collect(src, "api.example.com", "ca.pem").CASource != "file" {
		t.Error("ca source with --cacert")
	}
}

func TestCollectWindows(t *testing.T) {
	src := fakeSources("windows", map[string]string{`C:\Windows\System32\drivers\etc\hosts`: "10.1.1.1 api.example.com\n"}, map[string]string{})
	env := Collect(src, "api.example.com", "")
	if env.DNSSearch == nil || len(env.DNSSearch) != 0 || env.DNSNdots != nil {
		t.Errorf("search %v ndots %v", env.DNSSearch, env.DNSNdots)
	}
	if !slices.Equal(env.HostsEntry, []string{"10.1.1.1"}) {
		t.Errorf("hosts %v", env.HostsEntry)
	}
	if got := HostsFilePath("windows", func(string) string { return `D:\Win` }); got != `D:\Win\System32\drivers\etc\hosts` {
		t.Errorf("hosts path %s", got)
	}
}

func TestCollectServerError(t *testing.T) {
	src := fakeSources("linux", nil, nil)
	src.Servers = func() ([]string, error) { return nil, errors.New("boom") }
	env := Collect(src, "x", "")
	if env.DNSServers != nil || env.DNSServersUnavailableReason == "" {
		t.Errorf("got %v %q", env.DNSServers, env.DNSServersUnavailableReason)
	}
	if env.DNSNdots == nil || *env.DNSNdots != 1 || env.DNSSearch == nil {
		t.Errorf("defaults without resolv.conf: %v %v", env.DNSSearch, env.DNSNdots)
	}
	if env.HostsEntry == nil {
		t.Error("diagnose hosts entry should be empty, not nil")
	}
}

func TestCollectDoctorOmitsHosts(t *testing.T) {
	if env := Collect(fakeSources("linux", nil, nil), "", ""); env.HostsEntry != nil {
		t.Errorf("hosts %v", env.HostsEntry)
	}
}

func TestDefaultRoutes(t *testing.T) {
	src := Default()
	for _, network := range []string{"udp4", "udp6"} {
		if _, err := src.Route(network); err != nil {
			t.Logf("%s: %v", network, err)
		}
	}
}

func TestCollectRouteUnknown(t *testing.T) {
	src := fakeSources("linux", nil, nil)
	src.Route = func(string) (bool, error) { return false, errors.New("no") }
	if env := Collect(src, "x", ""); env.IPv4Route != nil || env.IPv6Route != nil {
		t.Errorf("routes %v %v", env.IPv4Route, env.IPv6Route)
	}
}

func TestCollectWindowsProxyCaseInsensitive(t *testing.T) {
	src := fakeSources("windows", nil, nil)
	src.Getenv = func(key string) string {
		if strings.EqualFold(key, "HTTPS_PROXY") {
			return "http://proxy:3128"
		}
		return ""
	}
	env := Collect(src, "x", "")
	if want := []observe.ProxyVar{{Name: "HTTPS_PROXY", Value: "http://proxy:3128"}}; !slices.Equal(env.ProxyEnv, want) {
		t.Errorf("proxy %v", env.ProxyEnv)
	}
}

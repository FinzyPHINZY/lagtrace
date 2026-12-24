package doctor

import (
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/envinfo"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

type setup struct {
	goos    string
	files   map[string]string
	env     map[string]string
	servers []string
	serrErr error
	v4, v6  bool
	pool    error
}

func healthy() setup {
	return setup{goos: "linux", files: map[string]string{"/etc/resolv.conf": "nameserver 10.0.0.2\n", "/etc/hosts": "127.0.0.1 localhost\n::1 localhost\n"}, env: map[string]string{}, servers: []string{"10.0.0.2:53"}, v4: true, v6: true}
}

func (s setup) run() *observe.DoctorReport {
	src := envinfo.Sources{
		GOOS: s.goos,
		ReadFile: func(name string) ([]byte, error) {
			if data, ok := s.files[name]; ok {
				if data == "EACCES" {
					return nil, fs.ErrPermission
				}
				return []byte(data), nil
			}
			return nil, fs.ErrNotExist
		},
		Getenv:  func(key string) string { return s.env[key] },
		Servers: func() ([]string, error) { return s.servers, s.serrErr },
		Route: func(network string) (bool, error) {
			if network == "udp4" {
				return s.v4, nil
			}
			return s.v6, nil
		},
	}
	return Run(src, func() error { return s.pool })
}

func check(t *testing.T, r *observe.DoctorReport, id string) observe.DoctorCheck {
	t.Helper()
	for _, c := range r.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no check %s", id)
	return observe.DoctorCheck{}
}

func TestHealthyLinux(t *testing.T) {
	r := healthy().run()
	want := []string{"doctor.dns_servers", "doctor.dns_stub", "doctor.dns_search", "doctor.hosts_file", "doctor.proxy", "doctor.routes", "doctor.ca_store", "doctor.capabilities"}
	if len(r.Checks) != len(want) {
		t.Fatalf("checks %+v", r.Checks)
	}
	for i, c := range r.Checks {
		if c.ID != want[i] || c.Status == "warn" || c.Status == "fail" || c.Summary == "" {
			t.Errorf("check %+v", c)
		}
	}
	if r.Kind != "doctor" || r.SchemaVersion != "1" || r.Environment.HostsEntry != nil || Failed(r) {
		t.Fatalf("report %+v", r)
	}
	if c := check(t, r, "doctor.hosts_file"); !strings.Contains(c.Summary, "2 entries") {
		t.Errorf("hosts %+v", c)
	}
}

func TestNoServers(t *testing.T) {
	s := healthy()
	s.servers = nil
	r := s.run()
	if c := check(t, r, "doctor.dns_servers"); c.Status != "fail" || !Failed(r) {
		t.Fatalf("%+v", c)
	}
	s.serrErr = errors.New("boom")
	if c := check(t, s.run(), "doctor.dns_servers"); c.Status != "fail" || !strings.Contains(c.Detail, "boom") {
		t.Fatalf("%+v", c)
	}
}

func TestStubs(t *testing.T) {
	for server, want := range map[string]string{"127.0.0.11:53": "Docker", "127.0.0.53:53": "systemd-resolved", "127.0.0.1:53": "local DNS service", "[::1]:53": "local DNS service"} {
		s := healthy()
		s.servers = []string{server}
		if c := check(t, s.run(), "doctor.dns_stub"); c.Status != "info" || !strings.Contains(c.Summary, want) {
			t.Errorf("%s: %+v", server, c)
		}
	}
}

func TestNdots(t *testing.T) {
	s := healthy()
	s.files["/etc/resolv.conf"] = "nameserver 10.0.0.2\nsearch default.svc.cluster.local svc.cluster.local\noptions ndots:5\n"
	if c := check(t, s.run(), "doctor.dns_search"); c.Status != "warn" || !strings.Contains(c.Summary, "ndots") {
		t.Fatalf("%+v", c)
	}
}

func TestProxyWarnings(t *testing.T) {
	for _, tc := range []struct {
		env    map[string]string
		status string
		want   string
	}{
		{map[string]string{}, "ok", "No proxy"},
		{map[string]string{"HTTPS_PROXY": "http://u:hunter2@proxy:3128"}, "info", "HTTPS_PROXY"},
		{map[string]string{"ALL_PROXY": "http://proxy:3128"}, "warn", "ALL_PROXY"},
		{map[string]string{"HTTPS_PROXY": "socks5://proxy:1080"}, "warn", "SOCKS"},
		{map[string]string{"HTTP_PROXY": "http://a:3128", "http_proxy": "http://b:3128"}, "warn", "differ"},
	} {
		s := healthy()
		s.env = tc.env
		c := check(t, s.run(), "doctor.proxy")
		if c.Status != tc.status || !strings.Contains(c.Summary+c.Detail, tc.want) || strings.Contains(c.Summary+c.Detail, "hunter2") {
			t.Errorf("%v: %+v", tc.env, c)
		}
	}
}

func TestRoutes(t *testing.T) {
	for _, tc := range []struct {
		v4, v6 bool
		status string
	}{{true, true, "ok"}, {true, false, "warn"}, {false, true, "warn"}, {false, false, "fail"}} {
		s := healthy()
		s.v4, s.v6 = tc.v4, tc.v6
		if c := check(t, s.run(), "doctor.routes"); c.Status != tc.status {
			t.Errorf("%v/%v: %+v", tc.v4, tc.v6, c)
		}
	}
}

func TestCAStore(t *testing.T) {
	s := healthy()
	s.pool = errors.New("no certs")
	s.env["SSL_CERT_FILE"] = "/certs.pem"
	c := check(t, s.run(), "doctor.ca_store")
	if c.Status != "fail" || !strings.Contains(c.Detail, "no certs") || !strings.Contains(c.Detail, "SSL_CERT_FILE") {
		t.Fatalf("%+v", c)
	}
}

func TestHostsUnreadable(t *testing.T) {
	s := healthy()
	s.files["/etc/hosts"] = "EACCES"
	if c := check(t, s.run(), "doctor.hosts_file"); c.Status != "fail" {
		t.Fatalf("%+v", c)
	}
	delete(s.files, "/etc/hosts")
	if c := check(t, s.run(), "doctor.hosts_file"); c.Status != "info" {
		t.Fatalf("%+v", c)
	}
}

func TestWindows(t *testing.T) {
	s := healthy()
	s.goos = "windows"
	s.files = map[string]string{`C:\Windows\System32\drivers\etc\hosts`: "# comment only\n"}
	r := s.run()
	if Failed(r) {
		t.Fatalf("checks %+v", r.Checks)
	}
	if c := check(t, r, "doctor.capabilities"); !strings.Contains(c.Detail, "Windows network adapters") {
		t.Errorf("%+v", c)
	}
	if c := check(t, r, "doctor.dns_search"); c.Status != "info" {
		t.Errorf("%+v", c)
	}
}

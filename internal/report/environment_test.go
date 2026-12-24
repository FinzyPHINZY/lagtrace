package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func testEnvironment() *observe.Environment {
	yes, no, ndots := true, false, 5
	return &observe.Environment{
		DNSServers: []string{"10.0.0.2:53", "[fd00::1]:53"}, DNSSearch: []string{"corp.example"}, DNSNdots: &ndots,
		HostsEntry: []string{"10.0.0.5"},
		ProxyEnv:   []observe.ProxyVar{{Name: "HTTPS_PROXY", Value: "http://proxy:3128"}, {Name: "no_proxy", Value: "localhost"}},
		IPv4Route:  &yes, IPv6Route: &no, CASource: "system", SSLCertFile: "/etc/certs.pem",
	}
}

func TestJSONOmitsMissingEnvironment(t *testing.T) {
	var out bytes.Buffer
	if err := WriteJSON(&out, testRun(), nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "environment") {
		t.Fatal("report without environment should not have the key")
	}
}

func TestJSONIncludesEnvironment(t *testing.T) {
	run := testRun()
	run.Environment = testEnvironment()
	var out bytes.Buffer
	if err := WriteJSON(&out, run, nil); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Run struct {
			Environment observe.Environment `json:"environment"`
		} `json:"run"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if got := doc.Run.Environment; len(got.DNSServers) != 2 || *got.DNSNdots != 5 || got.HostsEntry[0] != "10.0.0.5" {
		t.Fatalf("environment %+v", got)
	}
}

func TestEnvironmentRedactsProxy(t *testing.T) {
	run := testRun()
	run.Environment = testEnvironment()
	run.Environment.ProxyEnv[0].Value = "http://user:hunter2@proxy:3128"
	run.Environment.ProxyEnv = append(run.Environment.ProxyEnv, observe.ProxyVar{Name: "HTTP_PROXY", Value: "http://proxy:3128/?token=abc"})
	var j, h, s bytes.Buffer
	if err := WriteJSON(&j, run, nil); err != nil {
		t.Fatal(err)
	}
	if err := WriteHuman(&h, run, nil, HumanOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	if err := WriteStyled(&s, run, nil, StyledOptions{Verbose: true, Width: 100}); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{"json": j.String(), "human": h.String(), "styled": s.String()} {
		if strings.Contains(out, "hunter2") || strings.Contains(out, "user:") || strings.Contains(out, "token=abc") {
			t.Errorf("%s leaks proxy credentials:\n%s", name, out)
		}
		if !strings.Contains(out, "proxy:3128") {
			t.Errorf("%s lost the proxy host", name)
		}
	}
	if run.Environment.ProxyEnv[0].Value != "http://user:hunter2@proxy:3128" {
		t.Error("rendering must not modify the caller's run")
	}
}

func TestHumanEnvironmentOnlyWhenVerbose(t *testing.T) {
	run := testRun()
	run.Environment = testEnvironment()
	var out bytes.Buffer
	if err := WriteHuman(&out, run, nil, HumanOptions{Bars: true, Width: 80}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "Environment") {
		t.Fatal("environment shown without --verbose")
	}
}

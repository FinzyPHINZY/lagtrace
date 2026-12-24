package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func testDoctor() *observe.DoctorReport {
	env := *testEnvironment()
	env.HostsEntry = nil
	env.ProxyEnv = []observe.ProxyVar{{Name: "HTTPS_PROXY", Value: "http://user:hunter2@proxy:3128"}}
	return &observe.DoctorReport{Kind: "doctor", SchemaVersion: "1", Tool: observe.ToolInfo{Name: "lagtrace", Version: "1.3.0", Commit: "abc123", Go: "go1.23.4"},
		Vantage: observe.Vantage{OS: "linux", Arch: "amd64"}, Environment: env,
		Checks: []observe.DoctorCheck{
			{ID: "doctor.dns_servers", Status: "ok", Summary: "DNS servers: 10.0.0.2:53"},
			{ID: "doctor.dns_stub", Status: "info", Summary: "Docker's embedded DNS answers DNS at 127.0.0.11:53", Detail: "It forwards lookups to other servers."},
			{ID: "doctor.proxy", Status: "warn", Summary: "Proxy variables: HTTPS_PROXY=http://user:hunter2@proxy:3128", Detail: "ALL_PROXY is set, but lagtrace ignores it."},
			{ID: "doctor.ca_store", Status: "fail", Summary: "The system certificate store cannot be loaded", Detail: "no certs"},
		}}
}

func TestDoctorGoldens(t *testing.T) {
	for _, tc := range []struct {
		golden string
		render func(*bytes.Buffer, *observe.DoctorReport) error
	}{
		{"doctor.human.golden", func(b *bytes.Buffer, r *observe.DoctorReport) error { return WriteDoctorHuman(b, r, HumanOptions{}) }},
		{"doctor_quiet.human.golden", func(b *bytes.Buffer, r *observe.DoctorReport) error {
			return WriteDoctorHuman(b, r, HumanOptions{Quiet: true})
		}},
		{"doctor.styled.golden", func(b *bytes.Buffer, r *observe.DoctorReport) error {
			return WriteDoctorStyled(b, r, StyledOptions{Color: true, Width: 100})
		}},
		{"doctor.json.golden", func(b *bytes.Buffer, r *observe.DoctorReport) error { return WriteDoctorJSON(b, r) }},
	} {
		t.Run(tc.golden, func(t *testing.T) {
			var b bytes.Buffer
			if err := tc.render(&b, testDoctor()); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(b.String(), "hunter2") {
				t.Fatal("proxy credentials leaked")
			}
			compareGolden(t, tc.golden, b.Bytes())
		})
	}
}

func TestDoctorJSONValidates(t *testing.T) {
	schema := compileSchemas(t, "doctor-v1.json")
	var b bytes.Buffer
	if err := WriteDoctorJSON(&b, testDoctor()); err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(doc); err != nil {
		t.Fatalf("schema: %v\n%s", err, b.String())
	}
}

func TestDoctorQuietWithoutProblems(t *testing.T) {
	r := testDoctor()
	r.Checks = r.Checks[:2]
	var b bytes.Buffer
	if err := WriteDoctorHuman(&b, r, HumanOptions{Quiet: true}); err != nil {
		t.Fatal(err)
	}
	if b.String() != "No problems found\n" {
		t.Fatalf("got %q", b.String())
	}
}

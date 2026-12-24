package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestDoctorCommand(t *testing.T) {
	setDefaultFlagEnv(t)
	t.Setenv("HTTPS_PROXY", "http://user:hunter2@proxy.invalid:3128")
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("test", &out, &errOut)
	cmd.SetArgs([]string{"doctor", "--format", "json"})
	code := execute(cmd)
	if code != 0 && code != 1 {
		t.Fatalf("code=%d stderr=%s", code, errOut.String())
	}
	if strings.Contains(out.String(), "hunter2") {
		t.Fatal("proxy credentials leaked")
	}
	var doc struct {
		Kind   string
		Checks []struct{ ID, Status string }
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.Kind != "doctor" || len(doc.Checks) != 8 {
		t.Fatalf("doc %+v err %v\n%s", doc, err, out.String())
	}
	failed := false
	for _, c := range doc.Checks {
		failed = failed || c.Status == "fail"
	}
	if failed != (code == 1) {
		t.Fatalf("exit %d with checks %+v", code, doc.Checks)
	}
}

func TestDoctorRejectsArgs(t *testing.T) {
	setDefaultFlagEnv(t)
	var out, errOut bytes.Buffer
	cmd := NewRootCmd("test", &out, &errOut)
	cmd.SetArgs([]string{"doctor", "example.com"})
	if code := execute(cmd); code != 2 {
		t.Fatalf("code=%d", code)
	}
}

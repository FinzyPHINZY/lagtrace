package integration

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDoctorCommand(t *testing.T) {
	cmd := binaryCommand("doctor", "--format", "json")
	output, _ := cmd.Output()
	if code := cmd.ProcessState.ExitCode(); code != 0 && code != 1 {
		t.Fatalf("exit %d\n%s", code, output)
	}
	var doc struct {
		Kind   string
		Checks []struct{ ID, Status string }
	}
	if err := json.Unmarshal(output, &doc); err != nil || doc.Kind != "doctor" || len(doc.Checks) == 0 {
		t.Fatalf("doc %+v err %v", doc, err)
	}
	human, _ := binaryCommand("doctor").Output()
	if !strings.HasPrefix(string(human), "lagtrace doctor") {
		t.Fatalf("human output %q", human)
	}
}

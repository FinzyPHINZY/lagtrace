package integration

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestDNSCommand(t *testing.T) {
	server := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"www.example.test": {CNAME: "origin.example.test"}, "origin.example.test": {A: []string{"192.0.2.1"}, Truncate: true}})
	for _, tc := range []struct {
		target, outcome string
		code            int
	}{{"www.example.test", "answered", 0}, {"gone.example.test", "nxdomain", 1}} {
		cmd := binaryCommand("dns", "--type", "A", "--resolver", server.Addr(), "--format", "json", tc.target)
		output, _ := cmd.Output()
		var doc struct {
			Kind    string
			Lookups []struct{ Outcome string }
		}
		if err := json.Unmarshal(output, &doc); err != nil || doc.Kind != "dns" || len(doc.Lookups) != 1 || doc.Lookups[0].Outcome != tc.outcome || cmd.ProcessState.ExitCode() != tc.code {
			t.Errorf("%s: exit %d error %v\n%s", tc.target, cmd.ProcessState.ExitCode(), err, output)
		}
	}
}

func TestDNSCommandUsesConfiguredServers(t *testing.T) {
	cmd := binaryCommand("dns", "--timeout", "2s", "--format", "json", "lagtrace-test.invalid")
	output, _ := cmd.Output()
	var doc struct {
		Source  string
		Servers []struct{ Address string }
		Error   *struct{ Message string }
	}
	if err := json.Unmarshal(output, &doc); err != nil || doc.Source != "configured" || cmd.ProcessState.ExitCode() != 1 || doc.Error == nil {
		t.Fatalf("exit %d error %v\n%s", cmd.ProcessState.ExitCode(), err, output)
	}
	if len(doc.Servers) == 0 && !strings.Contains(doc.Error.Message, "--resolver") {
		t.Fatalf("no servers and no hint\n%s", output)
	}
}

func TestDNSCommandInterrupted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Interrupt cannot be sent to a child process on Windows")
	}
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	cmd := binaryCommand("dns", "--timeout", "30s", "--resolver", silent.LocalAddr().String(), "www.example.test")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	kill := time.AfterFunc(9*time.Second, func() { _ = cmd.Process.Kill() })
	defer kill.Stop()
	_ = silent.SetReadDeadline(time.Now().Add(8 * time.Second))
	if _, _, err := silent.ReadFrom(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if cmd.ProcessState.ExitCode() != 130 || !strings.Contains(out.String(), "cancelled") {
		t.Fatalf("exit %d output\n%s", cmd.ProcessState.ExitCode(), out.String())
	}
}

func TestDNSCommandCompares(t *testing.T) {
	one := testfix.NewDNSServer(t, map[string]testfix.DNSAnswer{"www.example.test": {A: []string{"192.0.2.1"}}})
	two := testfix.NewDNSServer(t, nil)
	cmd := binaryCommand("dns", "--type", "A", "--compare-resolvers", one.Addr()+","+two.Addr(), "--format", "json", "www.example.test")
	output, _ := cmd.Output()
	var doc struct {
		Source   string
		Lookups  []struct{ Server, Outcome string }
		Findings []struct {
			RuleID string `json:"rule_id"`
		}
	}
	if err := json.Unmarshal(output, &doc); err != nil || doc.Source != "compared" || len(doc.Lookups) != 2 || doc.Lookups[0].Outcome != "answered" || doc.Lookups[1].Outcome != "nxdomain" || cmd.ProcessState.ExitCode() != 1 {
		t.Fatalf("exit %d error %v\n%s", cmd.ProcessState.ExitCode(), err, output)
	}
	for _, f := range doc.Findings {
		if f.RuleID == "dns.resolvers_disagree" {
			return
		}
	}
	t.Fatalf("no disagreement finding\n%s", output)
}

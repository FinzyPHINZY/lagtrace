//go:build integration

package integration

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLabScenarios(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the local scratch-image lab is built for the Linux host architecture")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("Docker not installed")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skip("Docker daemon unavailable")
	}
	labDir, err := filepath.Abs("../examples/lab")
	if err != nil {
		t.Fatal(err)
	}
	binDir := filepath.Join(labDir, "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	labBinary := filepath.Join(binDir, "lab")
	build := exec.Command("go", "build", "-o", labBinary, "./examples/lab/server")
	build.Dir = ".."
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build lab: %v\n%s", err, output)
	}
	t.Cleanup(func() { _ = os.Remove(labBinary) })
	clientBinary := filepath.Join(binDir, "lagtrace")
	buildClient := exec.Command("go", "build", "-o", clientBinary, "./cmd/lagtrace")
	buildClient.Dir = ".."
	buildClient.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := buildClient.CombinedOutput(); err != nil {
		t.Fatalf("build lagtrace for the client container: %v\n%s", err, output)
	}
	t.Cleanup(func() { _ = os.Remove(clientBinary) })
	compose := func(args ...string) *exec.Cmd {
		return exec.Command("docker", append([]string{"compose", "-f", filepath.Join(labDir, "docker-compose.yml")}, args...)...)
	}
	up := compose("up", "-d", "--build", "--pull", "never")
	if output, err := up.CombinedOutput(); err != nil {
		t.Fatalf("start lab: %v\n%s", err, output)
	}
	t.Cleanup(func() { _ = compose("down").Run() })
	caPath := filepath.Join(binDir, "ca.pem")
	t.Cleanup(func() { _ = os.Remove(caPath) })
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:18081", 100*time.Millisecond)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("lab did not become ready")
		}
		time.Sleep(100 * time.Millisecond)
	}
	for _, tc := range []struct {
		name string
		args []string
		rule string
	}{
		{"slow-ttfb", []string{"diagnose", "--cacert", caPath, "https://127.0.0.1:18081/"}, "ttfb.dominant"},
		{"slow-dns", []string{"diagnose", "--resolver", "127.0.0.1:15353", "--ipv4", "http://slow.lab:18082/"}, "dns.slow"},
		{"slow-tls", []string{"diagnose", "--cacert", caPath, "https://127.0.0.1:18083/"}, "tls.slow_vs_rtt"},
		{"expiring-cert", []string{"diagnose", "--cacert", caPath, "https://127.0.0.1:18084/"}, "tls.expiring"},
		{"wrong-host", []string{"diagnose", "--cacert", caPath, "https://127.0.0.1:18085/"}, "tls.verify_failed"},
		{"broken-ipv6", []string{"diagnose", "--resolver", "127.0.0.1:15353", "http://broken.lab:18086/"}, "ip.family_fallback"},
		{"redirect-chain", []string{"diagnose", "http://127.0.0.1:18087/"}, "redirect.overhead"},
		{"tls-expiring-cert", []string{"tls", "--cacert", caPath, "127.0.0.1:18084"}, "tls.expiring"},
		{"dns-missing", []string{"dns", "--resolver", "127.0.0.1:15353", "missing.lab"}, "dns.name_not_found"},
		{"dns-servfail", []string{"dns", "--resolver", "127.0.0.1:15353", "servfail.lab"}, "dns.server_failure"},
		{"dns-silent", []string{"dns", "--resolver", "127.0.0.1:15353", "--timeout", "1s", "silent.lab"}, "dns.no_response"},
		{"dns-loop", []string{"dns", "--resolver", "127.0.0.1:15353", "loop.lab"}, "dns.cname_loop"},
		{"dns-slow", []string{"dns", "--resolver", "127.0.0.1:15353", "--type", "A", "slow.lab"}, "dns.slow"},
		{"dns-no-records", []string{"dns", "--resolver", "127.0.0.1:15353", "--type", "MX", "broken.lab"}, "dns.no_records"},
		{"tls-wrong-host", []string{"tls", "--cacert", caPath, "127.0.0.1:18085"}, "tls.verify_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append(tc.args, "--format", "json")
			output, _ := binaryCommand(args...).CombinedOutput()
			var doc struct {
				Findings []struct {
					RuleID string `json:"rule_id"`
				} `json:"findings"`
			}
			if err := json.Unmarshal(output, &doc); err != nil {
				t.Fatalf("invalid JSON: %v\n%s", err, output)
			}
			for _, finding := range doc.Findings {
				if finding.RuleID == "tls.insecure" {
					t.Fatalf("unexpected tls.insecure finding\n%s", output)
				}
			}
			for _, finding := range doc.Findings {
				if finding.RuleID == tc.rule {
					return
				}
			}
			var found []string
			for _, finding := range doc.Findings {
				found = append(found, finding.RuleID)
			}
			t.Fatalf("wanted %s, got %s\n%s", tc.rule, strings.Join(found, ", "), output)
		})
	}
	t.Run("container-dns", func(t *testing.T) {
		hostReport := filepath.Join(binDir, "host.json")
		t.Cleanup(func() { _ = os.Remove(hostReport) })
		if output, err := binaryCommand("diagnose", "--resolver", "127.0.0.1:15353", "--samples", "3", "--format", "json", "-o", hostReport, "http://split.lab:18082/").CombinedOutput(); err != nil {
			t.Fatalf("diagnose on the host: %v\n%s", err, output)
		}
		if output, err := compose("--profile", "client", "build", "client").CombinedOutput(); err != nil {
			t.Fatalf("build the client image: %v\n%s", err, output)
		}
		run := compose("--profile", "client", "run", "--rm", "-T", "client", "compare", "--baseline", "/out/host.json", "--candidate", "http://split.lab:18082/", "--format", "json")
		output, _ := run.Output()
		if code := run.ProcessState.ExitCode(); code != 1 {
			t.Fatalf("compare in the container exited %d\n%s", code, output)
		}
		var doc struct {
			Findings []struct {
				RuleID string `json:"rule_id"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(output, &doc); err != nil {
			t.Fatalf("invalid JSON: %v\n%s", err, output)
		}
		found := map[string]bool{}
		for _, finding := range doc.Findings {
			found[finding.RuleID] = true
		}
		if !found["compare.dns_differs"] || !found["compare.environment_differs"] {
			t.Fatalf("findings %v\n%s", found, output)
		}
	})
}

package integration

import (
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestStartupAndRSS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux performance measurement")
	}
	var durations []time.Duration
	for i := 0; i < 10; i++ {
		cmd := binaryCommand("version")
		start := time.Now()
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("version: %v %s", err, output)
		}
		durations = append(durations, time.Since(start))
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	median := durations[4]
	t.Logf("lagtrace version startup median: %s", median)
	if os.Getenv("LAGTRACE_PERF_ENFORCE") == "1" && median >= 100*time.Millisecond {
		t.Errorf("startup median %s exceeds 100ms", median)
	}
	if _, err := os.Stat("/usr/bin/time"); err != nil {
		t.Skip("/usr/bin/time unavailable")
	}
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{BodyBytes: 1}, testfix.PlainHTTP)
	cmd := exec.Command("/usr/bin/time", "-v", binaryPath, "diagnose", "--format", "json", server.URL())
	cmd.Env = binaryCommand().Env
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("timed diagnose: %v %s", err, output)
	}
	var kb int64
	for _, line := range strings.Split(string(output), "\n") {
		if strings.Contains(line, "Maximum resident set size") {
			part := strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			kb, _ = strconv.ParseInt(part, 10, 64)
		}
	}
	if kb == 0 {
		t.Fatalf("RSS missing in /usr/bin/time output: %s", output)
	}
	t.Logf("lagtrace diagnose max RSS: %d KiB", kb)
	if os.Getenv("LAGTRACE_PERF_ENFORCE") == "1" && kb >= 64*1024 {
		t.Errorf("RSS %d KiB exceeds 64 MiB", kb)
	}
}

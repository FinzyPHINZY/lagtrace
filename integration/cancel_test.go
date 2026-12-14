package integration

import (
	"encoding/json"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestCancelWithin2s(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows uses context cancellation in the CLI unit test")
	}
	server := testfix.NewHTTPServer(t, testfix.HTTPOptions{HeaderDelay: 30 * time.Second, BodyBytes: 1}, testfix.PlainHTTP)
	cmd := binaryCommand("diagnose", "--format", "json", server.URL())
	output := &lockedBuffer{}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil || cmd.ProcessState.ExitCode() != 130 {
			t.Fatalf("exit = %v, code = %d, output = %s", err, cmd.ProcessState.ExitCode(), output.String())
		}
		var doc reportDoc
		if e := json.Unmarshal([]byte(output.String()), &doc); e != nil || doc.Run.Status != "interrupted" {
			t.Fatalf("partial report: %v %s", e, output.String())
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("cancellation took %s", elapsed)
		}
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("cancellation exceeded 2 seconds")
	}
}

type lockedBuffer struct {
	mu   sync.Mutex
	data []byte
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = append(b.data, p...)
	return len(p), nil
}
func (b *lockedBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return string(b.data) }

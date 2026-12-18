package integration

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

func TestTLSCommand(t *testing.T) {
	ca := testfix.NewCA(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, ca.PEM(), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		kind testfix.CertKind
		code int
	}{{"valid", testfix.CertValid, 0}, {"expired", testfix.CertExpired, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			cert := ca.Issue(tc.kind)
			server := testfix.NewHTTPServer(t, testfix.HTTPOptions{Cert: &cert}, testfix.TLSH2)
			cmd := binaryCommand("tls", "--format", "json", "--cacert", caPath, server.Addr().String())
			output, err := cmd.Output()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			var doc struct {
				Kind string
				TLS  struct{ Chain []any }
			}
			if err := json.Unmarshal(output, &doc); err != nil || doc.Kind != "tls" || len(doc.TLS.Chain) == 0 || cmd.ProcessState.ExitCode() != tc.code {
				t.Fatalf("exit %d error %v\n%s", cmd.ProcessState.ExitCode(), err, output)
			}
			if n := len(server.Requests()); n != 0 {
				t.Fatalf("%d HTTP requests were sent", n)
			}
		})
	}
}

func TestTLSCommandInterrupted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Interrupt cannot be sent to a child process on Windows")
	}
	silent, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	cmd := binaryCommand("tls", silent.Addr().String())
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	kill := time.AfterFunc(9*time.Second, func() { _ = cmd.Process.Kill() })
	defer kill.Stop()
	conn, err := silent.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	if cmd.ProcessState.ExitCode() != 130 || !bytes.Contains(out.Bytes(), []byte("interrupted")) || !bytes.Contains(out.Bytes(), []byte("TCP connect")) {
		t.Fatalf("exit %d output\n%s", cmd.ProcessState.ExitCode(), out.String())
	}
}

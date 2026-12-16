package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"go.uber.org/goleak"
)

var binaryPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "lagtrace-integration-")
	if err != nil {
		panic(err)
	}
	binaryPath = filepath.Join(dir, "lagtrace")
	if runtime.GOOS == "windows" {
		binaryPath += ".exe"
	}
	build := exec.Command("go", "build", "-o", binaryPath, "./cmd/lagtrace")
	build.Dir = ".."
	if output, err := build.CombinedOutput(); err != nil {
		panic(string(output) + ": " + err.Error())
	}
	goleak.VerifyTestMain(m)
}

func binaryCommand(args ...string) *exec.Cmd {
	cmd := exec.Command(binaryPath, args...)
	cmd.Env = append(os.Environ(), "HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=", "http_proxy=", "https_proxy=", "all_proxy=", "NO_PROXY=*")
	return cmd
}

//go:build integration

package integration

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInstallScript(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("unsupported install platform")
	}
	if runtime.GOOS == "windows" {
		if _, err := exec.LookPath("pwsh"); err != nil {
			t.Skip("pwsh not installed")
		}
	}
	data, err := os.ReadFile(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	arch := runtime.GOARCH
	name := fmt.Sprintf("lagtrace_0.0.0_%s_%s", runtime.GOOS, arch)
	var archive bytes.Buffer
	if runtime.GOOS == "windows" {
		name += ".zip"
		w := zip.NewWriter(&archive)
		f, err := w.Create("lagtrace.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		name += ".tar.gz"
		gz := gzip.NewWriter(&archive)
		tarWriter := tar.NewWriter(gz)
		if err := tarWriter.WriteHeader(&tar.Header{Name: "lagtrace", Mode: 0755, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tarWriter.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := tarWriter.Close(); err != nil {
			t.Fatal(err)
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(archive.Bytes()))
	for _, tc := range []struct {
		name            string
		corrupt, latest bool
	}{{"versioned", false, false}, {"latest", false, true}, {"corrupt", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			checksums := fmt.Sprintf("%s  %s\n", digest, name)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/latest" {
					http.Redirect(w, r, "/tag/v0.0.0", http.StatusFound)
					return
				}
				if r.URL.Path == "/tag/v0.0.0" {
					_, _ = io.WriteString(w, "latest release")
					return
				}
				if !strings.HasPrefix(r.URL.Path, "/download/v0.0.0/") {
					http.NotFound(w, r)
					return
				}
				switch filepath.Base(r.URL.Path) {
				case "checksums.txt":
					_, _ = io.WriteString(w, checksums)
				case name:
					if tc.corrupt {
						_, _ = w.Write([]byte("corrupted"))
					} else {
						_, _ = w.Write(archive.Bytes())
					}
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(server.Close)
			installDir := filepath.Join(t.TempDir(), "installed")
			var cmd *exec.Cmd
			if runtime.GOOS == "windows" {
				cmd = exec.Command("pwsh", "-NoProfile", "-File", "../install.ps1")
			} else {
				cmd = exec.Command("sh", "../install.sh")
			}
			cmd.Env = append(os.Environ(), "LAGTRACE_BASE_URL="+server.URL, "LAGTRACE_INSTALL_DIR="+installDir)
			if tc.latest {
				cmd.Env = append(cmd.Env, "LAGTRACE_VERSION=")
			} else {
				cmd.Env = append(cmd.Env, "LAGTRACE_VERSION=v0.0.0")
			}
			output, err := cmd.CombinedOutput()
			if tc.corrupt {
				if err == nil || !strings.Contains(string(output), "checksum mismatch") {
					t.Fatalf("corrupt install: %v %s", err, output)
				}
				return
			}
			if err != nil {
				t.Fatalf("install: %v\n%s", err, output)
			}
			binary := filepath.Join(installDir, "lagtrace")
			if runtime.GOOS == "windows" {
				binary += ".exe"
			}
			versionOutput, err := exec.Command(binary, "version").CombinedOutput()
			if err != nil || !strings.Contains(string(versionOutput), "lagtrace ") {
				t.Fatalf("installed binary: %v %s", err, versionOutput)
			}
		})
	}
}

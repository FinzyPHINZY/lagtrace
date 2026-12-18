//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/FinzyPHINZY/lagtrace/internal/testfix"
)

type timingValues struct{ tcp, tls, firstByte, total float64 }

func TestMatchesCurl(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not installed")
	}
	for _, tc := range []struct {
		name string
		opts testfix.HTTPOptions
		mode testfix.TLSMode
	}{
		{"plain h1", testfix.HTTPOptions{BodyBytes: 100}, testfix.PlainHTTP},
		{"TLS h1", testfix.HTTPOptions{BodyBytes: 100}, testfix.TLSH1},
		{"TLS h2", testfix.HTTPOptions{BodyBytes: 100}, testfix.TLSH2},
		{"delayed header", testfix.HTTPOptions{HeaderDelay: 200 * time.Millisecond, BodyBytes: 100}, testfix.PlainHTTP},
		{"five MB body", testfix.HTTPOptions{BodyBytes: 5_000_000}, testfix.PlainHTTP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			caFile := ""
			if tc.mode != testfix.PlainHTTP {
				ca := testfix.NewCA(t)
				cert := ca.Issue(testfix.CertValid)
				opts.Cert = &cert
				caFile = filepath.Join(t.TempDir(), "ca.pem")
				if err := os.WriteFile(caFile, ca.PEM(), 0600); err != nil {
					t.Fatal(err)
				}
			}
			server := testfix.NewHTTPServer(t, opts, tc.mode)
			u, err := url.Parse(server.URL())
			if err != nil {
				t.Fatal(err)
			}
			connectTo := u.Host
			u.Host = "localhost:" + u.Port()
			var curlSamples, lagSamples []timingValues
			runs, pick := 5, medianTiming
			if tc.opts.BodyBytes == 5_000_000 {
				runs, pick = 15, fastestTiming
			}
			for i := 0; i < runs; i++ {
				curlArgs := []string{"-sS", "-o", "/dev/null", "--noproxy", "*", "--resolve", "localhost:" + u.Port() + ":127.0.0.1", "-w", "%{time_namelookup} %{time_connect} %{time_appconnect} %{time_pretransfer} %{time_starttransfer} %{time_total}", u.String()}
				if caFile != "" {
					curlArgs = append([]string{"--cacert", caFile}, curlArgs...)
				}
				curl := exec.Command("curl", curlArgs...)
				curl.Env = binaryCommand().Env
				out, err := curl.CombinedOutput()
				if err != nil {
					t.Fatalf("curl: %v %s", err, out)
				}
				var lookup, connect, appconnect, pretransfer, first, total float64
				if _, err := fmt.Sscanf(strings.TrimSpace(string(out)), "%f %f %f %f %f %f", &lookup, &connect, &appconnect, &pretransfer, &first, &total); err != nil {
					t.Fatalf("curl timings: %v %s", err, out)
				}
				curlSamples = append(curlSamples, timingValues{tcp: connect - lookup, tls: appconnect - connect, firstByte: first - pretransfer, total: total})
				lagArgs := []string{"diagnose", "--format", "json", "--connect-to", connectTo}
				if caFile != "" {
					lagArgs = append(lagArgs, "--cacert", caFile)
				}
				lagArgs = append(lagArgs, u.String())
				cmd := binaryCommand(lagArgs...)
				out, err = cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("lagtrace: %v %s", err, out)
				}
				var report struct {
					Samples []struct {
						Hops []struct {
							Phases map[string]struct {
								DurationNS *int64 `json:"duration_ns"`
							} `json:"phases"`
						} `json:"hops"`
					} `json:"samples"`
				}
				if err := json.Unmarshal(out, &report); err != nil {
					t.Fatalf("lagtrace JSON: %v %s", err, out)
				}
				phases := report.Samples[0].Hops[0].Phases
				seconds := func(name string) float64 {
					if phases[name].DurationNS == nil {
						return 0
					}
					return float64(*phases[name].DurationNS) / 1e9
				}
				lagSamples = append(lagSamples, timingValues{tcp: seconds("tcp_connect"), tls: seconds("tls"), firstByte: seconds("request_write") + seconds("ttfb_wait"), total: seconds("total")})
			}
			for _, metric := range []struct {
				name string
				get  func(timingValues) float64
			}{
				{"tcp", func(v timingValues) float64 { return v.tcp }},
				{"tls", func(v timingValues) float64 { return v.tls }},
				{"request+first-byte", func(v timingValues) float64 { return v.firstByte }},
				{"total", func(v timingValues) float64 { return v.total }},
			} {
				if metric.name == "tls" && tc.mode == testfix.PlainHTTP {
					continue
				}
				a, b := pick(curlSamples, metric.get), pick(lagSamples, metric.get)
				tolerance := math.Max(0.005, 0.10*a)
				if tc.mode != testfix.PlainHTTP && (metric.name == "tls" || metric.name == "total") {
					tolerance = math.Max(0.010, 0.20*a)
				}
				if (tc.mode == testfix.TLSH2 && metric.name == "request+first-byte") || (tc.opts.BodyBytes == 5_000_000 && metric.name == "total") {
					tolerance = math.Max(0.015, 0.20*a)
				}
				if math.Abs(a-b) > tolerance {
					t.Errorf("%s: curl %.6fs, lagtrace %.6fs, tolerance %.6fs", metric.name, a, b, tolerance)
				}
			}
		})
	}
}

func fastestTiming(samples []timingValues, get func(timingValues) float64) float64 {
	fastest := math.Inf(1)
	for _, sample := range samples {
		fastest = math.Min(fastest, get(sample))
	}
	return fastest
}

func medianTiming(samples []timingValues, get func(timingValues) float64) float64 {
	values := make([]float64, len(samples))
	for i, sample := range samples {
		values[i] = get(sample)
	}
	sort.Float64s(values)
	return values[len(values)/2]
}

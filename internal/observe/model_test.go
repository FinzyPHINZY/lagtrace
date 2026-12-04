package observe

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestClockMonotonic(t *testing.T) {
	clock := NewClock()
	start := clock.Start()
	if start.IsZero() || start.Location() != time.UTC {
		t.Errorf("Clock.Start() = %v, want a wall-clock timestamp in UTC", start)
	}
	first, second := clock.Now(), clock.Now()
	if first < 0 || second < first {
		t.Errorf("Clock.Now() readings = %d, %d, want nonnegative and nondecreasing", first, second)
	}
}

func TestIDGenSequential(t *testing.T) {
	var ids IDGen
	for _, tt := range []struct{ prefix, want string }{
		{"obs", "obs_1"},
		{"obs", "obs_2"},
		{"hop", "hop_1"},
	} {
		if got := ids.Next(tt.prefix); got != tt.want {
			t.Errorf("Next(%q) = %q, want %q", tt.prefix, got, tt.want)
		}
	}
}

func TestIDGenConcurrent(t *testing.T) {
	var ids IDGen
	const count = 1000
	results := make(chan string, count)
	var wg sync.WaitGroup
	for range count {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- ids.Next("obs")
		}()
	}
	wg.Wait()
	close(results)

	seen := make(map[string]bool, count)
	for id := range results {
		if seen[id] {
			t.Fatalf("Next(\"obs\") returned duplicate %q", id)
		}
		seen[id] = true
	}
	if len(seen) != count {
		t.Errorf("generated %d distinct IDs, want %d", len(seen), count)
	}
}

func TestUnavailableMarshalsNull(t *testing.T) {
	got, err := json.Marshal(Unavailable("obs_1", PhaseDNS, "skipped_connect_to"))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"id":"obs_1","phase":"dns","start_ns":null,"duration_ns":null,"unavailable_reason":"skipped_connect_to"}`
	if string(got) != want {
		t.Errorf("unavailable DNS JSON = %s, want %s", got, want)
	}
}

func TestMeasuredMarshalsElapsedTime(t *testing.T) {
	got, err := json.Marshal(Measured("obs_2", PhaseTCPConnect, 5, 12))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"id":"obs_2","phase":"tcp_connect","start_ns":5,"duration_ns":7}`
	if string(got) != want {
		t.Errorf("measured TCP connect JSON = %s, want %s", got, want)
	}
}

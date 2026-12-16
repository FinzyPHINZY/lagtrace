package cli

import (
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func TestExitCode(t *testing.T) {
	for status, want := range map[string]int{"ok": 0, "failed": 1, "interrupted": 130, "unknown": 3} {
		if got := ExitCode(&observe.Run{Status: status}); got != want {
			t.Errorf("%s: got %d, want %d", status, got, want)
		}
	}
	if got := ExitCode(nil); got != 3 {
		t.Errorf("nil run: got %d", got)
	}
}

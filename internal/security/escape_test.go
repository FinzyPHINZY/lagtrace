package security

import (
	"testing"
	"unicode/utf8"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func TestEscapeTerminal(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"terminal controls", "ok\x1b[31mred\r\nx\a\tz", `ok\x1b[31mred\r\nx\x07` + "\t" + `z`},
		{"other controls", "\x00\x1f\x7f\u0080\u009b\u009f", `\x00\x1f\x7f\x80\x9b\x9f`},
		{"printable Unicode", "bücher", "bücher"},
		{"invalid UTF-8", "\xff", `\xff`},
		{"valid replacement character", "\ufffd", "\ufffd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EscapeTerminal(tt.input); got != tt.want {
				t.Errorf("EscapeTerminal() = %q, want %q", got, tt.want)
			}
		})
	}
}

func FuzzEscapeTerminal(f *testing.F) {
	for _, seed := range []string{"plain text", "\x1b[31m\x07\r\n\t", "\u0080\u009f\x7f", "bücher", "\xff"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		got := EscapeTerminal(input)
		if !utf8.ValidString(got) {
			t.Fatalf("output is invalid UTF-8: %q", got)
		}
		for _, r := range got {
			if r < 0x20 && r != '\t' || r >= 0x7f && r <= 0x9f {
				t.Errorf("output contains terminal control %U", r)
			}
		}
	})
}

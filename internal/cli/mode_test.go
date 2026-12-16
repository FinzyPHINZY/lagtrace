package cli

import "testing"

func TestChooseMode(t *testing.T) {
	cases := []struct {
		name string
		in   modeInput
		live bool
		want outputMode
	}{
		{"tty", modeInput{TTY: true, Term: "xterm-256color", Format: "human"}, true, modeLive},
		{"tty no color", modeInput{TTY: true, Term: "xterm-256color", NoColor: true, Format: "human"}, true, modeLive},
		{"dumb terminal", modeInput{TTY: true, Term: "dumb", Format: "human"}, true, modePlain},
		{"pipe", modeInput{TTY: false, Term: "xterm", Format: "human"}, true, modePlain},
		{"quiet", modeInput{TTY: true, Term: "xterm", Quiet: true, Format: "human"}, true, modePlain},
		{"json", modeInput{TTY: true, Term: "xterm", Format: "json"}, true, modePlain},
		{"output file", modeInput{TTY: true, Term: "xterm", Format: "human", OutputPath: "report.txt"}, true, modePlain},
		{"live disabled", modeInput{TTY: true, Term: "xterm", Format: "human"}, false, modeStyled},
		{"empty format is human", modeInput{TTY: true, Term: "xterm"}, true, modeLive},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := chooseMode(c.in, c.live); got != c.want {
				t.Fatalf("chooseMode(%+v, %v) = %v, want %v", c.in, c.live, got, c.want)
			}
		})
	}
}

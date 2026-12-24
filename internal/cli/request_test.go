package cli

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestBuildRunSpecMatchesDiagnoseValidation(t *testing.T) {
	target, _ := url.Parse("https://example.com/")
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--samples", "0"}, "--samples must be 1..50"},
		{[]string{"--ipv4", "--ipv6"}, "--ipv4 and --ipv6 conflict"},
		{[]string{"-X", "POST"}, "--allow-unsafe"},
		{[]string{"--cert", "a.pem"}, "--cert and --key must be provided together"},
	} {
		cmd := &cobra.Command{Use: "x"}
		addRequestFlags(cmd.Flags(), 1)
		if err := cmd.Flags().Parse(tc.args); err != nil {
			t.Fatal(err)
		}
		_, _, err := buildRunSpec(cmd, cmd.Flags(), target, "test")
		var exit exitError
		if !errors.As(err, &exit) || exit.code != 2 || !strings.Contains(exit.message, tc.want) {
			t.Errorf("%v: got %v, want exit 2 containing %q", tc.args, err, tc.want)
		}
	}
}

func TestAddRequestFlagsSamplesDefault(t *testing.T) {
	for _, want := range []string{"1", "3"} {
		cmd := &cobra.Command{Use: "x"}
		n := 1
		if want == "3" {
			n = 3
		}
		addRequestFlags(cmd.Flags(), n)
		if got := cmd.Flags().Lookup("samples").DefValue; got != want {
			t.Errorf("samples default %s, want %s", got, want)
		}
	}
	if len(requestFlagNames) < 25 {
		t.Errorf("requestFlagNames has %d names", len(requestFlagNames))
	}
}

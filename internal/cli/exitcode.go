package cli

import "github.com/FinzyPHINZY/lagtrace/internal/observe"

func ExitCode(run *observe.Run) int {
	if run == nil {
		return 3
	}
	return exitCodeForStatus(run.Status)
}

func exitCodeForStatus(status string) int {
	switch status {
	case "ok":
		return 0
	case "interrupted":
		return 130
	case "failed":
		return 1
	default:
		return 3
	}
}

type exitError struct {
	code    int
	message string
}

func (e exitError) Error() string { return e.message }

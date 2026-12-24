package tcpprobe

import (
	"testing"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func TestAggregateError(t *testing.T) {
	attempts := func(outcomes ...observe.ConnectOutcome) []observe.ConnectAttempt {
		var result []observe.ConnectAttempt
		for _, o := range outcomes {
			result = append(result, observe.ConnectAttempt{Outcome: o})
		}
		return result
	}
	for _, tc := range []struct {
		attempts []observe.ConnectAttempt
		want     observe.ErrorCategory
	}{
		{nil, observe.ErrorConnectFailure},
		{attempts(observe.ConnectTimeout), observe.ErrorConnectTimeout},
		{attempts(observe.ConnectTimeout, observe.ConnectTimeout), observe.ErrorConnectTimeout},
		{attempts(observe.ConnectRefused, observe.ConnectRefused), observe.ErrorConnectRefused},
		{attempts(observe.ConnectUnreachable), observe.ErrorConnectUnreachable},
		{attempts(observe.ConnectTimeout, observe.ConnectRefused), observe.ErrorConnectFailure},
		{attempts(observe.ConnectError), observe.ErrorConnectFailure},
	} {
		if got := aggregateError(tc.attempts); got != tc.want {
			t.Errorf("%v = %s, want %s", tc.attempts, got, tc.want)
		}
	}
}

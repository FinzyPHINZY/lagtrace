package report

import (
	"math"
	"strings"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

// waterfall places a measured phase on the run's elapsed-time axis. The
// phase's own offset is retained so overlapping phases occupy the same cells.
func waterfall(obs, total *observe.Observation, width int) string {
	if obs == nil || total == nil || obs.StartNS == nil || obs.DurationNS == nil || total.StartNS == nil || total.DurationNS == nil || *total.DurationNS <= 0 || width < 1 {
		return ""
	}
	start := float64(*obs.StartNS-*total.StartNS) / float64(*total.DurationNS)
	end := float64(*obs.StartNS+*obs.DurationNS-*total.StartNS) / float64(*total.DurationNS)
	left := int(math.Floor(start * float64(width)))
	right := int(math.Ceil(end * float64(width)))
	if left < 0 {
		left = 0
	}
	if left >= width {
		left = width - 1
	}
	if right <= left {
		right = left + 1
	}
	if right > width {
		right = width
	}
	return strings.Repeat(" ", left) + strings.Repeat("█", right-left)
}

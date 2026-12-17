package report

import (
	"math"
	"strings"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func waterfall(obs, total *observe.Observation, width int) string {
	if obs == nil || total == nil || obs.StartNS == nil || obs.DurationNS == nil || total.StartNS == nil || total.DurationNS == nil {
		return ""
	}
	return Bar(*obs.StartNS, *obs.DurationNS, *total.StartNS, *total.DurationNS, width)
}

func Bar(startNS, durationNS, axisStartNS, axisDurationNS int64, width int) string {
	if axisDurationNS <= 0 || width < 1 {
		return ""
	}
	start := float64(startNS-axisStartNS) / float64(axisDurationNS)
	end := float64(startNS+durationNS-axisStartNS) / float64(axisDurationNS)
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

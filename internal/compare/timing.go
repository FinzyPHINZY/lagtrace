package compare

import (
	"math"

	"github.com/FinzyPHINZY/lagtrace/internal/diagnose"
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func buildTiming(base, cand *observe.Run) []observe.CompareTiming {
	var out []observe.CompareTiming
	for _, phase := range append(append([]observe.Phase{}, observe.PhaseOrder...), observe.PhaseTotal) {
		b, bok := base.Aggregates[phase]
		c, cok := cand.Aggregates[phase]
		if !bok && !cok {
			continue
		}
		row := observe.CompareTiming{Phase: phase, Confidence: "not_measured"}
		if bok {
			row.BaselineMedianNS, row.BaselineMinNS, row.BaselineMaxNS = b.MedianNS, b.MinNS, b.MaxNS
		}
		if cok {
			row.CandidateMedianNS, row.CandidateMinNS, row.CandidateMaxNS = c.MedianNS, c.MinNS, c.MaxNS
		}
		if bok && cok && b.MedianNS != nil && c.MedianNS != nil {
			delta := *c.MedianNS - *b.MedianNS
			row.DeltaNS = &delta
			if *b.MedianNS > 0 {
				ratio := float64(*c.MedianNS) / float64(*b.MedianNS)
				row.Ratio = &ratio
			}
			row.Confidence = "high"
			single := b.Count < 2 || c.Count < 2
			if single {
				row.Confidence = "low"
			}
			row.Notable = notable(delta, row.Ratio, *b.MedianNS == 0) && (single || apart(b, c))
		}
		out = append(out, row)
	}
	return out
}

func notable(delta int64, ratio *float64, zeroBase bool) bool {
	if math.Abs(float64(delta)) < float64(diagnose.CompareMinDelta.Nanoseconds()) {
		return false
	}
	if zeroBase {
		return delta > 0
	}
	return *ratio >= diagnose.CompareMinRatio || *ratio <= 1/diagnose.CompareMinRatio
}

func apart(b, c observe.Aggregate) bool {
	if b.MinNS == nil || b.MaxNS == nil || c.MinNS == nil || c.MaxNS == nil {
		return false
	}
	return *c.MinNS > *b.MaxNS || *c.MaxNS < *b.MinNS
}

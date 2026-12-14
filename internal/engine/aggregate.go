package engine

import (
	"sort"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func aggregate(samples []observe.Sample) map[observe.Phase]observe.Aggregate {
	values := make(map[observe.Phase][]int64, len(observe.PhaseOrder)+1)
	for _, sample := range samples {
		if sample.Status != "ok" || len(sample.Hops) == 0 {
			continue
		}
		phases := sample.Hops[len(sample.Hops)-1].Phases
		for phase, observation := range phases {
			if observation != nil && observation.DurationNS != nil && observation.StartNS != nil {
				values[phase] = append(values[phase], *observation.DurationNS)
			}
		}
	}
	result := make(map[observe.Phase]observe.Aggregate, len(values))
	for phase, items := range values {
		sort.Slice(items, func(i, j int) bool { return items[i] < items[j] })
		min, max := items[0], items[len(items)-1]
		median := items[(len(items)-1)/2]
		result[phase] = observe.Aggregate{Count: len(items), MinNS: &min, MedianNS: &median, MaxNS: &max}
	}
	return result
}

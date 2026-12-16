package engine

import (
	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func (s RunSpec) emit(e observe.ProgressEvent) {
	if s.Progress != nil {
		s.Progress(e)
	}
}

func (s RunSpec) phaseStarted(hopID string, p observe.Phase, at int64) {
	s.emit(observe.ProgressEvent{Kind: observe.ProgressPhaseStarted, Sample: s.sampleIndex, HopID: hopID, Phase: p, AtNS: at})
}

func (s RunSpec) phaseFinished(hop *observe.Hop, p observe.Phase, at int64) {
	if s.Progress == nil || s.emitted == nil || s.emitted[p] {
		return
	}
	s.emitted[p] = true
	e := observe.ProgressEvent{Kind: observe.ProgressPhaseFinished, Sample: s.sampleIndex, HopID: hop.ID, Phase: p, AtNS: at}
	if obs := hop.Phases[p]; obs != nil {
		if obs.DurationNS != nil {
			d := *obs.DurationNS
			e.DurationNS = &d
			if obs.StartNS != nil {
				e.AtNS = *obs.StartNS + d
			}
		} else {
			e.Unavailable = obs.UnavailableReason
		}
	}
	if p == observe.PhaseTLS && hop.TLS != nil && hop.TLS.Version != "" {
		e.Detail = "TLS " + hop.TLS.Version
		if hop.TLS.ALPN != "" {
			e.Detail += " · " + hop.TLS.ALPN
		}
	}
	if hop.Error != nil && hop.Error.Phase == p {
		e.Error = hop.Error
	}
	s.emit(e)
}

func (s RunSpec) finishHop(hop *observe.Hop, at int64) {
	if s.Progress == nil {
		return
	}
	for _, p := range observe.PhaseOrder {
		s.phaseFinished(hop, p, at)
	}
	s.emit(observe.ProgressEvent{Kind: observe.ProgressHopFinished, Sample: s.sampleIndex, HopID: hop.ID, URL: hop.URL, RetryIndex: hop.RetryIndex, AtNS: at, Error: hop.Error})
}

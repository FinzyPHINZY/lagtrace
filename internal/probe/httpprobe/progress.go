package httpprobe

import (
	"context"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

type PhaseHook func(phase observe.Phase, started bool, atNS int64)

type phaseHookKey struct{}

func WithPhaseHook(ctx context.Context, hook PhaseHook) context.Context {
	if hook == nil {
		return ctx
	}
	return context.WithValue(ctx, phaseHookKey{}, hook)
}

func hookFrom(ctx context.Context) PhaseHook {
	if ctx == nil {
		return nil
	}
	hook, _ := ctx.Value(phaseHookKey{}).(PhaseHook)
	return hook
}

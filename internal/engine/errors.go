package engine

import (
	"context"
	"errors"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func phaseError(err *observe.ErrorInfo, ctx context.Context, total context.Context, fallback observe.Phase) *observe.ErrorInfo {
	if total != nil && errors.Is(total.Err(), context.DeadlineExceeded) {
		return &observe.ErrorInfo{Category: observe.ErrorTimeoutTotal, Phase: fallback, Message: "overall timeout exceeded"}
	}
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return &observe.ErrorInfo{Category: observe.ErrorCancelled, Phase: fallback, Message: "operation cancelled"}
	}
	if err != nil {
		return err
	}
	return &observe.ErrorInfo{Category: observe.ErrorInternal, Phase: fallback, Message: "operation failed"}
}

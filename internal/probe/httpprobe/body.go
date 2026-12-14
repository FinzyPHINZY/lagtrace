package httpprobe

import (
	"io"
	"net/http"

	"github.com/FinzyPHINZY/lagtrace/internal/observe"
)

func consumeBody(response *http.Response, maxBody int64, clk *observe.Clock) (int64, bool, int64, error) {
	var count int64
	var err error
	truncated := false
	switch {
	case maxBody < 0:
		count, err = io.Copy(io.Discard, response.Body)
	case maxBody == 0:
		truncated = response.ContentLength != 0
	default:
		count, err = io.Copy(io.Discard, io.LimitReader(response.Body, maxBody))
		if count == maxBody {
			truncated = response.ContentLength < 0 || response.ContentLength > maxBody
		}
	}
	return count, truncated, clk.Now(), err
}

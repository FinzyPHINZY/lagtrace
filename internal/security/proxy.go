package security

import (
	"net/url"
	"strings"
)

func ProxyValue(value string) string {
	withScheme := strings.Contains(value, "://")
	raw := value
	if !withScheme {
		raw = "http://" + value
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(invalid)"
	}
	u.User = nil
	if withScheme {
		return u.String()
	}
	return strings.TrimPrefix(u.String(), "http://")
}

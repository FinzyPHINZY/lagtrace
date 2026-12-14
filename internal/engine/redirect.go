package engine

import (
	"net/url"
	"strconv"
	"strings"
)

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		if number, err := strconv.Atoi(p); err == nil {
			return strconv.Itoa(number)
		}
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return strconv.Itoa(0)
}

func redirectStatus(code int) bool {
	return code == 301 || code == 302 || code == 303 || code == 307 || code == 308
}

func redirectMethod(code int, method string) (string, bool) {
	switch code {
	case 301, 302, 303:
		if method != "GET" && method != "HEAD" {
			return "GET", true
		}
	}
	return method, false
}

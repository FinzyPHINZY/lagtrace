package security

import "testing"

func TestRedactProxy(t *testing.T) {
	for in, want := range map[string]string{
		"http://u:p@proxy:3128":  "http://proxy:3128",
		"proxy.corp:8080":        "proxy.corp:8080",
		"socks5://a:b@s:1080/":   "socks5://s:1080/",
		"http://%zz":             "(invalid)",
		"user:secret@proxy:3128": "proxy:3128",
	} {
		if got := ProxyValue(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

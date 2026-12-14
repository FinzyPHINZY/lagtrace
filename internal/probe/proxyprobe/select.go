package proxyprobe

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"golang.org/x/net/http/httpproxy"
)

type Config struct {
	Proxy   string
	NoProxy string
	Env     func(string) string
}

func Select(cfg Config, target *url.URL) (*url.URL, error) {
	if target == nil {
		return nil, fmt.Errorf("target URL is nil")
	}
	// An explicit proxy flag takes precedence over environment and NO_PROXY.
	if cfg.Proxy != "" {
		proxy, err := url.Parse(cfg.Proxy)
		if err != nil || proxy.Host == "" {
			return nil, fmt.Errorf("invalid proxy configuration")
		}
		if strings.EqualFold(proxy.Scheme, "socks5") || strings.EqualFold(proxy.Scheme, "socks5h") {
			return nil, fmt.Errorf("SOCKS proxies are not supported in this release")
		}
		if !strings.EqualFold(proxy.Scheme, "http") {
			return nil, fmt.Errorf("only http:// proxy URLs are supported in this release")
		}
		return proxy, nil
	}
	env := cfg.Env
	if env == nil {
		env = os.Getenv
	}
	get := func(name string) string {
		if value := env(name); value != "" {
			return value
		}
		return env(strings.ToLower(name))
	}
	httpProxy, httpsProxy := get("HTTP_PROXY"), get("HTTPS_PROXY")
	noProxy := get("NO_PROXY")
	if cfg.NoProxy != "" {
		noProxy = cfg.NoProxy
	}
	config := &httpproxy.Config{HTTPProxy: httpProxy, HTTPSProxy: httpsProxy, NoProxy: noProxy, CGI: get("REQUEST_METHOD") != ""}
	proxy, err := config.ProxyFunc()(target)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy configuration")
	}
	if proxy == nil {
		return nil, nil
	}
	if strings.EqualFold(proxy.Scheme, "socks5") || strings.EqualFold(proxy.Scheme, "socks5h") {
		return nil, fmt.Errorf("SOCKS proxies are not supported in this release")
	}
	if !strings.EqualFold(proxy.Scheme, "http") {
		return nil, fmt.Errorf("only http:// proxy URLs are supported in this release")
	}
	return proxy, nil
}

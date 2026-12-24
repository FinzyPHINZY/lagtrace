package observe

type ProxyVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Environment struct {
	DNSServers                  []string   `json:"dns_servers"`
	DNSServersUnavailableReason string     `json:"dns_servers_unavailable_reason,omitempty"`
	DNSSearch                   []string   `json:"dns_search"`
	DNSNdots                    *int       `json:"dns_ndots"`
	HostsEntry                  []string   `json:"hosts_entry,omitempty"`
	ProxyEnv                    []ProxyVar `json:"proxy_env"`
	IPv4Route                   *bool      `json:"ipv4_route"`
	IPv6Route                   *bool      `json:"ipv6_route"`
	CASource                    string     `json:"ca_source"`
	SSLCertFile                 string     `json:"ssl_cert_file,omitempty"`
	SSLCertDir                  string     `json:"ssl_cert_dir,omitempty"`
}

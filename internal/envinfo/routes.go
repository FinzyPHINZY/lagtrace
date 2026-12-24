package envinfo

import "net"

func hasRoute(network string) (bool, error) {
	addr := "192.0.2.1:9"
	if network == "udp6" {
		addr = "[2001:db8::1]:9"
	}
	conn, err := net.Dial(network, addr)
	if err != nil {
		return false, nil
	}
	conn.Close()
	return true, nil
}

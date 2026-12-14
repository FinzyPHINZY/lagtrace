package dnsprobe

import (
	"context"
	"net"
	"net/netip"
)

type systemLookuper struct{}

func (systemLookuper) lookup(ctx context.Context, family, host string) ([]netip.Addr, *string, []string, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, family, host)
	return addrs, nil, nil, err
}

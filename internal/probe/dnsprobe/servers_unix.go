//go:build !windows

package dnsprobe

import (
	"errors"
	"io/fs"
	"os"
)

// ConfiguredServers returns this computer's DNS servers in the order they are used.
func ConfiguredServers() ([]string, error) {
	file, err := os.Open("/etc/resolv.conf")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return parseResolvConf(file), nil
}

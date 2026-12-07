//go:build linux

package tun

import (
	"fmt"
	"net"
)

// AddHostStealRoute installs a host route so packets to host egress via the TUN.
func AddHostStealRoute(host, tunName string) error {
	dest, err := resolveStealHostIP(host)
	if err != nil {
		return err
	}
	if err := linuxReplaceHostRoute(tunName, dest); err != nil {
		return fmt.Errorf("host route %s dev %s: %w", dest, tunName, err)
	}
	return nil
}

func resolveStealHostIP(host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
		return ip.String(), nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	return "", fmt.Errorf("no IPv4 address for %q", host)
}
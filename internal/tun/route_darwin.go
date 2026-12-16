package tun

import (
	"fmt"
	"net"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// AddUtunRoute adds a host or network route pointing to your utun interface
func AddUtunRoute(ifName string, dstIP, maskIP net.IP) error {
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return fmt.Errorf("interface %s not found: %w", ifName, err)
	}

	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("AF_ROUTE socket failed: %w", err)
	}
	defer unix.Close(fd)

	dst := &route.Inet4Addr{}
	copy(dst.IP[:], dstIP.To4())

	mask := &route.Inet4Addr{}
	copy(mask.IP[:], maskIP.To4())

	// LinkAddr binds the route directly to the utun interface index
	gw := &route.LinkAddr{Index: iface.Index}

	msg := &route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    unix.RTM_ADD,
		Flags:   unix.RTF_UP | unix.RTF_STATIC | unix.RTF_CLONING,
		Seq:     1,
		Addrs: []route.Addr{
			unix.RTAX_DST:     dst,
			unix.RTAX_GATEWAY: gw,
			unix.RTAX_NETMASK: mask,
		},
	}

	raw, err := msg.Marshal()
	if err != nil {
		return err
	}
	_, err = unix.Write(fd, raw)
	return err
}

func RouteAllTrafficToUtun(ifName string) error {
	// 1. 0.0.0.0/1
	if err := AddUtunRoute(ifName, net.IPv4(0, 0, 0, 0), net.IPv4(128, 0, 0, 0)); err != nil {
		return err
	}
	// 2. 128.0.0.0/1
	return AddUtunRoute(ifName, net.IPv4(128, 0, 0, 0), net.IPv4(128, 0, 0, 0))
}

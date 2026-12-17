//go:build darwin

package tun

import (
	"errors"
	"fmt"
	"net"
	"os"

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

// defaultGatewayForInterface finds the IPv4 default gateway currently used by
// iface by reading the routing table through the route socket.
func defaultGatewayForInterface(iface *net.Interface) ([4]byte, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return [4]byte{}, fmt.Errorf("interface %s addresses: %w", iface.Name, err)
	}
	var networks []*net.IPNet
	for _, addr := range addrs {
		ipNet, ok := addr.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipNet.IP.To4()
		if ip4 == nil {
			continue
		}
		networks = append(networks, &net.IPNet{IP: ip4, Mask: ipNet.Mask})
	}

	rib, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return [4]byte{}, fmt.Errorf("fetch IPv4 routing table: %w", err)
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return [4]byte{}, fmt.Errorf("parse IPv4 routing table: %w", err)
	}

	var zero [4]byte
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok {
			continue
		}
		if rm.Flags&unix.RTF_UP == 0 || rm.Flags&unix.RTF_GATEWAY == 0 || rm.Flags&unix.RTF_IFSCOPE != 0 {
			continue
		}
		if len(rm.Addrs) <= unix.RTAX_GATEWAY {
			continue
		}
		dst, ok := rm.Addrs[unix.RTAX_DST].(*route.Inet4Addr)
		if !ok || dst.IP != zero {
			continue
		}
		if len(rm.Addrs) > unix.RTAX_NETMASK {
			if mask, ok := rm.Addrs[unix.RTAX_NETMASK].(*route.Inet4Addr); ok && mask.IP != zero {
				continue
			}
		}
		gw, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr)
		if !ok {
			continue
		}
		for _, n := range networks {
			if n.Contains(net.IP(gw.IP[:])) {
				return gw.IP, nil
			}
		}
	}
	return [4]byte{}, fmt.Errorf("no IPv4 default gateway found on %s", iface.Name)
}

func scopedDefaultRouteMessage(ifName string, typ int, gateway [4]byte) (*route.RouteMessage, error) {
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return nil, fmt.Errorf("interface %s: %w", ifName, err)
	}
	return &route.RouteMessage{
		Version: unix.RTM_VERSION,
		Type:    typ,
		Flags:   unix.RTF_UP | unix.RTF_STATIC | unix.RTF_GATEWAY | unix.RTF_IFSCOPE,
		Index:   iface.Index,
		ID:      uintptr(os.Getpid()),
		Seq:     1,
		Addrs: []route.Addr{
			unix.RTAX_DST:     &route.Inet4Addr{},
			unix.RTAX_GATEWAY: &route.Inet4Addr{IP: gateway},
			unix.RTAX_NETMASK: &route.Inet4Addr{},
		},
	}, nil
}

func sendRouteMessage(msg *route.RouteMessage) error {
	raw, err := msg.Marshal()
	if err != nil {
		return err
	}
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return fmt.Errorf("AF_ROUTE socket: %w", err)
	}
	defer unix.Close(fd)
	if _, err := unix.Write(fd, raw); err != nil {
		return err
	}
	return nil
}

func deleteScopedDefaultRoute(ifName string) error {
	msg, err := scopedDefaultRouteMessage(ifName, unix.RTM_DELETE, [4]byte{})
	if err != nil {
		return err
	}
	if err := sendRouteMessage(msg); err != nil &&
		!errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("delete scoped default route on %s: %w", ifName, err)
	}
	return nil
}

// AddScopedDefaultRoute installs an RTF_IFSCOPE default route for the physical
// interface. This keeps IP_BOUND_IF lookups working after the /1 utun capture
// routes are installed (0.0.0.0/1 otherwise shadows the gateway fallback).
func AddScopedDefaultRoute(ifName string) error {
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return fmt.Errorf("interface %s: %w", ifName, err)
	}
	gateway, err := defaultGatewayForInterface(iface)
	if err != nil {
		return err
	}

	// Replace any scoped default left behind by an earlier run or stale gateway.
	if err := deleteScopedDefaultRoute(ifName); err != nil {
		return fmt.Errorf("replace scoped default route on %s: %w", ifName, err)
	}

	msg, err := scopedDefaultRouteMessage(ifName, unix.RTM_ADD, gateway)
	if err != nil {
		return err
	}
	if err := sendRouteMessage(msg); err != nil {
		return fmt.Errorf("add scoped default route on %s via %s: %w", ifName, net.IP(gateway[:]), err)
	}
	return nil
}

func RemoveScopedDefaultRoute(ifName string) error {
	return deleteScopedDefaultRoute(ifName)
}

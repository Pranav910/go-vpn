//go:build linux

package tun

import (
	"encoding/binary"
	"fmt"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

type ifreqFlags struct {
	Name  [unix.IFNAMSIZ]byte
	Flags int16
	_     [22]byte
}

func linuxIfIndex(name string) (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)

	type ifreqIndex struct {
		Name  [unix.IFNAMSIZ]byte
		Index int32
		_     [20]byte
	}
	var idx ifreqIndex
	copy(idx.Name[:], name)

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCGIFINDEX), uintptr(unsafe.Pointer(&idx)))
	if errno != 0 {
		return 0, fmt.Errorf("SIOCGIFINDEX %s: %w", name, errno)
	}
	if idx.Index <= 0 {
		return 0, fmt.Errorf("invalid ifindex for %s", name)
	}
	return int(idx.Index), nil
}

func linuxLinkUp(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	var ifr ifreqFlags
	copy(ifr.Name[:], name)

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCGIFFLAGS), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		return fmt.Errorf("SIOCGIFFLAGS %s: %w", name, errno)
	}
	ifr.Flags |= int16(unix.IFF_UP)

	_, _, errno = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCSIFFLAGS), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		return fmt.Errorf("SIOCSIFFLAGS %s: %w", name, errno)
	}
	return nil
}

func linuxLinkUpUsingRtNetLink(name string) error {
	idx, err := linuxIfIndex(name)
	if err != nil {
		return err
	}

	bodyLen := 16
	headerSize := 16
	buf := make([]byte, headerSize+bodyLen)

	nlPutHdr(buf, unix.RTM_NEWLINK, unix.NLM_F_REQUEST|unix.NLM_F_ACK, bodyLen)

	nl := buf[headerSize:]
	nl[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint16(nl[2:4], 0)
	binary.NativeEndian.PutUint32(nl[4:8], uint32(idx))
	binary.NativeEndian.PutUint32(nl[8:12], uint32(unix.IFF_UP))
	binary.NativeEndian.PutUint32(nl[12:16], uint32(unix.IFF_UP))

	if err := netlinkRouteTransact(buf); err != nil {
		return err
	}

	return nil
}

func linuxSetTunMTU(name string) error {
	idx, err := linuxIfIndex(name)
	if err != nil {
		return err
	}

	attrs := make([]byte, 8)
	off := nlPutU32Attr(attrs, 0, unix.IFLA_MTU, uint32(1420))

	msgLen := 16
	bodyLen := msgLen + off
	headerSize := 16
	buf := make([]byte, headerSize+bodyLen)

	nlPutHdr(buf, unix.RTM_NEWLINK, unix.NLM_F_REQUEST|unix.NLM_F_ACK, bodyLen)

	nl := buf[headerSize:]
	nl[0] = unix.AF_UNSPEC
	binary.NativeEndian.PutUint16(nl[2:4], 0)
	binary.NativeEndian.PutUint32(nl[4:8], uint32(idx))
	binary.NativeEndian.PutUint32(nl[8:12], uint32(0))
	binary.NativeEndian.PutUint32(nl[12:16], uint32(0))
	copy(nl[msgLen:], attrs[:off])

	return netlinkRouteTransact(buf)
}

func linuxSetIPv4(name, ip string, prefixLen int) error {
	idx, err := linuxIfIndex(name)
	if err != nil {
		return err
	}
	ip4 := net.ParseIP(ip).To4()
	if ip4 == nil {
		return fmt.Errorf("invalid IPv4 %q", ip)
	}

	attrs := make([]byte, 16)
	off := nlPutU32Attr(attrs, 0, unix.IFA_ADDRESS, ip4)
	off = nlPutU32Attr(attrs, off, unix.IFA_LOCAL, ip4)

	const rtmNewAddr = 0x14
	const ifaddrmsgLen = 8
	body := ifaddrmsgLen + off
	buf := make([]byte, 16+body)
	nlPutHdr(buf, rtmNewAddr, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_REPLACE, body)
	iam := buf[16:]
	iam[0] = unix.AF_INET
	iam[1] = byte(prefixLen)
	iam[2] = 0
	iam[3] = 0
	binary.LittleEndian.PutUint32(iam[4:], uint32(idx))
	copy(iam[ifaddrmsgLen:], attrs[:off])
	return netlinkRouteTransact(buf)
}

func linuxReplaceHostRoute(dev, host string) error {
	idx, err := linuxIfIndex(dev)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return fmt.Errorf("invalid IPv4 host %q", host)
	}

	attrs := make([]byte, 16)
	attrOff := 0
	attrOff = nlPutU32Attr(attrs, attrOff, unix.RTA_DST, ip)
	attrOff = nlPutU32Attr(attrs, attrOff, unix.RTA_OIF, uint32(idx))

	const rtmNewRoute = 0x18
	const nlHdr = 16
	const rtmsgLen = 12
	body := rtmsgLen + attrOff
	buf := make([]byte, nlHdr+body)

	nlPutHdr(buf, rtmNewRoute, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_REPLACE, body)
	rt := buf[nlHdr:]
	rt[0] = unix.AF_INET
	rt[1] = 32
	rt[2] = 0
	rt[3] = 0
	rt[4] = unix.RT_TABLE_MAIN
	rt[5] = unix.RTPROT_BOOT
	rt[6] = unix.RT_SCOPE_LINK
	rt[7] = unix.RTN_UNICAST
	copy(rt[rtmsgLen:], attrs[:attrOff])

	return netlinkRouteTransact(buf)
}

func nlPutHdr(buf []byte, typ, flags, bodyLen int) {
	binary.LittleEndian.PutUint32(buf[0:4], uint32(16+bodyLen))
	binary.LittleEndian.PutUint16(buf[4:6], uint16(typ))
	binary.LittleEndian.PutUint16(buf[6:8], uint16(flags))
	binary.LittleEndian.PutUint32(buf[8:12], 1)
	binary.LittleEndian.PutUint32(buf[12:16], 0)
}

func nlPutU32Attr(buf []byte, off, rtaType int, v interface{}) int {
	var data [4]byte
	switch x := v.(type) {
	case net.IP:
		copy(data[:], x.To4())
	case uint32:
		binary.LittleEndian.PutUint32(data[:], x)
	default:
		panic("nlPutU32Attr: bad type")
	}
	binary.LittleEndian.PutUint16(buf[off:], 8)
	buf[off+2] = byte(rtaType)
	buf[off+3] = 0
	copy(buf[off+4:], data[:])
	return off + 8
}

func netlinkRouteTransact(req []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Bind(fd, sa); err != nil {
		return err
	}
	if err := unix.Sendto(fd, req, 0, sa); err != nil {
		return err
	}

	reply := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, reply, 0)
	if err != nil {
		return err
	}
	if n < 20 {
		return fmt.Errorf("short netlink reply")
	}
	if binary.LittleEndian.Uint16(reply[4:6]) != unix.NLMSG_ERROR {
		return nil
	}
	ackErr := int32(binary.LittleEndian.Uint32(reply[16:20]))
	if ackErr == 0 {
		return nil
	}
	if ackErr < 0 {
		errno := unix.Errno(-ackErr)
		if errno == unix.EEXIST {
			return nil
		}
		return fmt.Errorf("netlink: %w", errno)
	}
	return nil
}

package tun

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"unsafe"

	"github.com/pranav/vpn/internal/packet"
	"golang.org/x/sys/unix"
)

type DarwinTUN struct {
	name    string
	tunFile *os.File
}

const (
	utunControlName = "com.apple.net.utun_control"
	utunOptIfname   = 2 // UTUN_OPT_IFNAME from <net/if_utun.h>
)

// ctlInfo mirrors struct ctl_info from <sys/kern_control.h>
type ctlInfo struct {
	ctlID   uint32
	ctlName [96]byte
}

// Constants for macOS ioctl
const (
	// SIOCAIFADDR: _IOW('i', 26, struct ifaliasreq)
	// sizeof(struct ifaliasreq) on 64-bit macOS is 64 bytes
	siocaifaddr = 0x8040691a
)

// RawSockaddrInet4 matches C's struct sockaddr_in on Darwin
type RawSockaddrInet4 struct {
	Len    uint8
	Family uint8
	Port   uint16
	Addr   [4]byte
	Zero   [8]byte
}

// IfAliasReq matches C's struct ifaliasreq on Darwin
type IfAliasReq struct {
	Name    [unix.IFNAMSIZ]byte
	Addr    RawSockaddrInet4
	DstAddr RawSockaddrInet4
	Mask    RawSockaddrInet4
}

func SetUtunIP(ifaceName string, localIP, peerIP, mask net.IP) error {
	// Open a dummy IPv4 UDP socket to issue the ioctl command
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("failed to open socket: %w", err)
	}
	defer unix.Close(fd)

	var req IfAliasReq
	copy(req.Name[:], ifaceName)

	req.Addr = toSockaddrInet4(localIP)
	req.DstAddr = toSockaddrInet4(peerIP)
	req.Mask = toSockaddrInet4(mask)

	// Issue SIOCAIFADDR to assign the IP and bring the address up
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(siocaifaddr),
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		return fmt.Errorf("ioctl SIOCAIFADDR failed: %w", errno)
	}

	return nil
}

func toSockaddrInet4(ip net.IP) RawSockaddrInet4 {
	ip4 := ip.To4()
	var sa RawSockaddrInet4
	sa.Len = 16 // sizeof(sockaddr_in)
	sa.Family = unix.AF_INET
	copy(sa.Addr[:], ip4)
	return sa
}

func CreateTUN(sourceIp, destIp string) (TUNDevice, error) {
	// 1. Open a kernel control socket
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2)
	if err != nil {
		return nil, fmt.Errorf("socket: %w", err)
	}

	// Ensure fd is closed if setup fails
	success := false
	defer func() {
		if !success {
			unix.Close(fd)
		}
	}()

	// 2. Look up the control ID for com.apple.net.utun_control
	var info ctlInfo
	copy(info.ctlName[:], utunControlName)

	// CTLIOCGINFO = _IOWR('N', 3, struct ctl_info) = 0xc0644e03 on macOS
	const ctlIOCGInfo = 0xc0644e03
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(ctlIOCGInfo),
		uintptr(unsafe.Pointer(&info)),
	)
	if errno != 0 {
		return nil, fmt.Errorf("ioctl CTLIOCGINFO: %w", errno)
	}

	// 3. Connect to the utun control socket
	// Unit: 0 lets the kernel pick the next available utunX device.
	// To request utun5 specifically, set Unit: 6 (index + 1).
	addr := &unix.SockaddrCtl{
		ID:   info.ctlID,
		Unit: 0,
	}
	if err := unix.Connect(fd, addr); err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}

	ifname, err := unix.GetsockoptString(fd, 2, utunOptIfname)
	if err != nil {
		return nil, fmt.Errorf("getsockopt UTUN_OPT_IFNAME: %w", err)
	}

	// 5. Set non-blocking mode so os.NewFile integrates with Go's netpoller
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("setnonblock: %w", err)
	}

	if err := SetUtunIP(ifname, net.ParseIP(sourceIp), net.ParseIP(destIp), net.IP(net.IPv4Mask(255, 255, 255, 255))); err != nil {
		return nil, fmt.Errorf("assign %s addresses: %w", ifname, err)
	}

	success = true

	tunFile := os.NewFile(uintptr(fd), ifname)
	tun := DarwinTUN{
		tunFile: tunFile,
		name:    ifname,
	}

	return tun, nil
}

func (dt DarwinTUN) File() *os.File {
	return dt.tunFile
}

func (dt DarwinTUN) Name() string {
	return dt.name
}

func (dt DarwinTUN) Read(buf []byte) (int, error) {
	raw := make([]byte, len(buf)+4)
	n, err := dt.tunFile.Read(raw)
	if err != nil {
		return 0, err
	}
	if n <= 4 {
		return 0, fmt.Errorf("short utun packet: %d bytes", n)
	}

	copied := copy(buf, raw[:n])
	return copied, nil
}

func (dt DarwinTUN) Write(buf []byte) error {
	if len(buf) == 0 {
		return fmt.Errorf("empty packet")
	}

	ip := buf
	if len(buf) >= 8 {
		fam := binary.BigEndian.Uint32(buf[:4])
		if fam == packet.UtunAFInet || fam == packet.UtunAFInet6 || fam == unix.AF_INET || fam == unix.AF_INET6 {
			ip = buf[4:]
		}
	}
	if len(ip) == 0 {
		return fmt.Errorf("empty ip payload")
	}

	family, err := packet.UtunFamilyPrefix(ip)
	if err != nil {
		return err
	}

	raw := make([]byte, 4+len(ip))
	binary.BigEndian.PutUint32(raw[:4], family)
	copy(raw[4:], ip)

	_, err = dt.tunFile.Write(raw)
	return err
}


func (dt DarwinTUN) Close() error {
	err := dt.tunFile.Close()
	return err
}

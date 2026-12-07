package tun

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"github.com/pranav/vpn/internal/packet"
	"golang.org/x/sys/unix"
)

const (
	linuxTunDev = "/dev/net/tun"
	iffTun       = 0x0001
	iffNoPI      = 0x1000
)

type tunIfReq struct {
	Name  [unix.IFNAMSIZ]byte
	Flags int16
	_     [22]byte
}

type LinuxTUN struct {
	name    string
	tunFile *os.File
}

func CreateTUN(sourceIP, destIP string) (TUNDevice, error) {
	fd, err := unix.Open(linuxTunDev, unix.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", linuxTunDev, err)
	}

	ok := false
	defer func() {
		if !ok {
			_ = unix.Close(fd)
		}
	}()

	var ifr tunIfReq
	copy(ifr.Name[:], "tun%d")
	ifr.Flags = iffTun | iffNoPI

	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.TUNSETIFF),
		uintptr(unsafe.Pointer(&ifr)),
	)
	if errno != 0 {
		return nil, fmt.Errorf("ioctl TUNSETIFF: %w", errno)
	}

	name := unix.ByteSliceToString(ifr.Name[:unix.IFNAMSIZ])
	if name == "" {
		return nil, fmt.Errorf("TUNSETIFF returned empty name")
	}

	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, fmt.Errorf("setnonblock: %w", err)
	}

	if err := configureLinuxAddrs(name, sourceIP, destIP); err != nil {
		return nil, err
	}
	tuneLinuxTunSysctl(name)

	ok = true
	return LinuxTUN{name: name, tunFile: os.NewFile(uintptr(fd), name)}, nil
}

func configureLinuxAddrs(name, localIP, peerIP string) error {
	if err := linuxLinkUpUsingRtNetLink(name); err != nil {
		return err
	}
	if err := linuxSetIPv4(name, localIP, 24); err != nil {
		return err
	}
	if err := linuxReplaceHostRoute(name, peerIP); err != nil {
		return err
	}
	if err := linuxSetTunMTU(name); err != nil {
		return err
	}
	return nil
}

func tuneLinuxTunSysctl(tunName string) {
	optional := map[string]string{
		"net.ipv4.conf." + tunName + ".accept_local":   "1",
		"net.ipv4.conf." + tunName + ".rp_filter":      "0",
		"net.ipv4.conf." + tunName + ".route_localnet": "1",
		"net.ipv4.conf.all.accept_local":               "1",
	}
	for k, v := range optional {
		_ = linuxSysctlWrite(k, v)
	}
}

func linuxSysctlWrite(name, value string) error {
	path := filepath.Join("/proc/sys", strings.ReplaceAll(name, ".", "/"))
	return os.WriteFile(path, []byte(value), 0o644)
}

func (t LinuxTUN) File() *os.File { return t.tunFile }

func (t LinuxTUN) Name() string { return t.name }

func (t LinuxTUN) Read(buf []byte) (int, error) {
	if len(buf) < 8 {
		return 0, fmt.Errorf("read buffer too small")
	}
	n, err := t.tunFile.Read(buf[4:])
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}

	var family uint32
	switch buf[4] >> 4 {
	case 4:
		family = packet.UtunAFInet
	case 6:
		family = packet.UtunAFInet6
	default:
		return 0, fmt.Errorf("unknown IP version: %d", buf[4]>>4)
	}
	binary.BigEndian.PutUint32(buf[:4], family)
	return 4 + n, nil
}

func (t LinuxTUN) Write(buf []byte) error {
	if len(buf) == 0 {
		return fmt.Errorf("empty packet")
	}
	start := 0
	if len(buf) >= 8 {
		fam := binary.BigEndian.Uint32(buf[:4])
		if fam == packet.UtunAFInet || fam == packet.UtunAFInet6 || fam == unix.AF_INET || fam == unix.AF_INET6 {
			start = 4
		}
	}
	ver := buf[start] >> 4
	if ver != 4 && ver != 6 {
		return fmt.Errorf("unknown IP version: %d", ver)
	}
	_, err := t.tunFile.Write(buf[start:])
	return err
}

func (t LinuxTUN) Close() error {
	return t.tunFile.Close()
}
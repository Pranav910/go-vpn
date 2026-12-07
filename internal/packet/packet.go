package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

const (
	UtunAFInet  uint32 = 2
	UtunAFInet6 uint32 = 30
	// linuxAFInet6 is Linux socket AF_INET6; may appear on TUN read before normalization.
	linuxAFInet6 uint32 = 10
)

const (
	afInet  = UtunAFInet
	afInet6 = UtunAFInet6
)

type TCPHeader struct {
	SrcPort   uint16
	DstPort   uint16
	SeqNum    uint32
	AckNum    uint32
	HeaderLen int
	Window    uint16
	Checksum  uint16
	UrgentPtr uint16
}

type PacketHeader struct {
	Version     uint8
	SrcIP       net.IP
	DstIP       net.IP
	IPHeaderLen int
	PacketLen   int
	HopLimit    uint8
	TCP         TCPHeader
}

func parseTCP(b []byte) (TCPHeader, error) {
	if len(b) < 20 {
		return TCPHeader{}, errors.New("TCP header too short")
	}

	headerLen := int(b[12]>>4) * 4

	if headerLen < 20 || headerLen > len(b) {
		return TCPHeader{}, errors.New("invalid TCP header length")
	}

	return TCPHeader{
		SrcPort:   binary.BigEndian.Uint16(b[0:2]),
		DstPort:   binary.BigEndian.Uint16(b[2:4]),
		SeqNum:    binary.BigEndian.Uint32(b[4:8]),
		AckNum:    binary.BigEndian.Uint32(b[8:12]),
		HeaderLen: headerLen,
		Window:    binary.BigEndian.Uint16(b[14:16]),
		Checksum:  binary.BigEndian.Uint16(b[16:18]),
		UrgentPtr: binary.BigEndian.Uint16(b[18:20]),
	}, nil
}

func parseIPv4(b []byte) (*PacketHeader, error) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return nil, errors.New("invalid IPv4 packet")
	}

	ipHeaderLen := int(b[0]&0x0F) * 4

	if ipHeaderLen < 20 || ipHeaderLen > len(b) {
		return nil, errors.New("invalid IPv4 header length")
	}

	packetLen := int(binary.BigEndian.Uint16(b[2:4]))

	if packetLen < ipHeaderLen || packetLen > len(b) {
		return nil, errors.New("invalid IPv4 packet length")
	}

	b = b[:packetLen]

	if b[9] != 6 {
		return nil, errors.New("not TCP")
	}

	if binary.BigEndian.Uint16(b[6:8])&0x1FFF != 0 {
		return nil, errors.New("IPv4 fragment requires reassembly")
	}

	tcp, err := parseTCP(b[ipHeaderLen:])
	if err != nil {
		return nil, err
	}

	return &PacketHeader{
		Version:     4,
		SrcIP:       append(net.IP(nil), b[12:16]...),
		DstIP:       append(net.IP(nil), b[16:20]...),
		IPHeaderLen: ipHeaderLen,
		PacketLen:   packetLen,
		HopLimit:    b[8],
		TCP:         tcp,
	}, nil
}

func parseIPv6(b []byte) (*PacketHeader, error) {
	if len(b) < 40 || b[0]>>4 != 6 {
		return nil, errors.New("invalid IPv6 packet")
	}

	packetLen := 40 + int(binary.BigEndian.Uint16(b[4:6]))

	if packetLen > len(b) {
		return nil, errors.New("incomplete IPv6 packet")
	}

	b = b[:packetLen]

	nextHeader := b[6]
	offset := 40

	for {
		switch nextHeader {
		case 0, 43, 60, 135, 139, 140:
			if len(b)-offset < 2 {
				return nil, errors.New("incomplete IPv6 extension header")
			}

			extLen := (int(b[offset+1]) + 1) * 8

			if extLen > len(b)-offset {
				return nil, errors.New("invalid IPv6 extension header")
			}

			nextHeader = b[offset]
			offset += extLen

		case 44:
			if len(b)-offset < 8 {
				return nil, errors.New("incomplete IPv6 fragment header")
			}

			fragmentOffset := binary.BigEndian.Uint16(
				b[offset+2:offset+4],
			) & 0xFFF8

			if fragmentOffset != 0 {
				return nil, errors.New("IPv6 fragment requires reassembly")
			}

			nextHeader = b[offset]
			offset += 8

		case 51:
			if len(b)-offset < 2 {
				return nil, errors.New("incomplete IPv6 authentication header")
			}

			extLen := (int(b[offset+1]) + 2) * 4

			if extLen > len(b)-offset {
				return nil, errors.New("invalid IPv6 authentication header")
			}

			nextHeader = b[offset]
			offset += extLen

		case 6:
			tcp, err := parseTCP(b[offset:])
			if err != nil {
				return nil, err
			}

			return &PacketHeader{
				Version:     6,
				SrcIP:       append(net.IP(nil), b[8:24]...),
				DstIP:       append(net.IP(nil), b[24:40]...),
				IPHeaderLen: offset,
				PacketLen:   packetLen,
				HopLimit:    b[7],
				TCP:         tcp,
			}, nil

		default:
			return nil, errors.New("not TCP")
		}
	}
}

func IPPayload(packet []byte) ([]byte, error) {
	if len(packet) == 0 {
		return nil, fmt.Errorf("empty packet")
	}

	switch packet[0] >> 4 {
	case 4, 6:
		return packet, nil
	}

	if len(packet) < 8 {
		return nil, fmt.Errorf("packet too short")
	}

	family := binary.BigEndian.Uint32(packet[:4])
	switch family {
	case afInet, afInet6, linuxAFInet6:
		return packet[4:], nil
	default:
		return nil, fmt.Errorf("unsupported utun family %d", family)
	}
}

// UtunFamilyPrefix returns the 4-byte utun family header for an IP datagram (wire format).
func UtunFamilyPrefix(ip []byte) (uint32, error) {
	if len(ip) == 0 {
		return 0, errors.New("empty ip datagram")
	}
	switch ip[0] >> 4 {
	case 4:
		return UtunAFInet, nil
	case 6:
		return UtunAFInet6, nil
	default:
		return 0, fmt.Errorf("unknown IP version: %d", ip[0]>>4)
	}
}

func ParseUTUNPacket(b []byte) (*PacketHeader, error) {
	if len(b) < 4 {
		return nil, errors.New("invalid utun packet")
	}

	family := binary.BigEndian.Uint32(b[:4])

	switch family {
	case afInet:
		return parseIPv4(b[4:])
	case afInet6, linuxAFInet6:
		return parseIPv6(b[4:])
	default:
		return nil, errors.New("unsupported address family")
	}
}

// LogPacket prints TCP flows in detail; other IPv4/IPv6 protocols get a one-line summary.
func LogPacket(raw []byte) {
	if h, err := ParseUTUNPacket(raw); err == nil {
		PrintHeader(h)
		return
	}

	ip, err := IPPayload(raw)
	if err != nil {
		fmt.Printf("tun: %v\n", err)
		return
	}

	if len(ip) < 20 {
		fmt.Printf("tun: short IP (%d bytes)\n", len(ip))
		return
	}

	ver := ip[0] >> 4
	switch ver {
	case 4:
		ihl := int(ip[0]&0x0F) * 4
		if ihl < 20 || len(ip) < ihl+4 {
			fmt.Printf("tun: invalid IPv4 header\n")
			return
		}
		proto := ip[9]
		src := net.IP(ip[12:16])
		dst := net.IP(ip[16:20])
		fmt.Printf("IPv4 %s -> %s proto=%d len=%d", src, dst, proto, len(ip))
		if proto == 17 && len(ip) >= ihl+4 {
			sp := binary.BigEndian.Uint16(ip[ihl : ihl+2])
			dp := binary.BigEndian.Uint16(ip[ihl+2 : ihl+4])
			fmt.Printf(" UDP %d -> %d", sp, dp)
		}
		fmt.Println()
	case 6:
		if len(ip) < 40 {
			fmt.Printf("tun: short IPv6\n")
			return
		}
		proto := ip[6]
		src := net.IP(ip[8:24])
		dst := net.IP(ip[24:40])
		fmt.Printf("IPv6 %s -> %s proto=%d len=%d\n", src, dst, proto, len(ip))
	default:
		fmt.Printf("tun: unknown IP version %d\n", ver)
	}
}

func PrintHeader(p *PacketHeader) {
	fmt.Printf(
		"Source: %s:%d -> Destination: %s:%d\n",
		p.SrcIP,
		p.TCP.SrcPort,
		p.DstIP,
		p.TCP.DstPort,
	)

	fmt.Printf(
		"IP: IPv%d | Length: %d | Header: %d | TTL/HopLimit: %d\n",
		p.Version,
		p.PacketLen,
		p.IPHeaderLen,
		p.HopLimit,
	)

	fmt.Printf(
		"TCP: Seq: %d | Ack: %d | Header: %d | Window: %d | Checksum: 0x%04X | Urgent: %d\n\n",
		p.TCP.SeqNum,
		p.TCP.AckNum,
		p.TCP.HeaderLen,
		p.TCP.Window,
		p.TCP.Checksum,
		p.TCP.UrgentPtr,
	)
}

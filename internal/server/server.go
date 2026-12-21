package server

import (
	"errors"
	"fmt"
	"log"

	"github.com/pranav/vpn/internal/packet"
	"github.com/pranav/vpn/internal/tun"
)

var errNoTunnelClient = errors.New("no tunnel client connected")

// VPNServer is a VPN data-channel transport.
type VPNServer interface {
	Start(address string) error
	Close() error
}

// NewServer creates a VPN server for the requested data-channel protocol.
func NewServer(protocol string) (VPNServer, error) {
	switch protocol {
	case "tcp":
		return &TCPServer{}, nil
	case "udp":
		return &UDPServer{}, nil
	default:
		return nil, fmt.Errorf("unsupported protocol %q (use tcp or udp)", protocol)
	}
}

// packetWriter sends one complete tunnel packet to the active client.
type packetWriter interface {
	WritePacket(packet []byte) error
}

func handleTUNPackets(tunDev tun.TUNDevice, tunnel packetWriter) {
	buf := make([]byte, packet.MaxPacketSize)

	for {
		n, err := tunDev.Read(buf)
		if err != nil {
			log.Printf("TUN read error: %v", err)
			continue
		}

		rawPacket := buf[:n]

		encrypted := packet.Encrypt(rawPacket)

		if err := tunnel.WritePacket(encrypted); err != nil {
			if errors.Is(err, errNoTunnelClient) {
				continue
			}
			log.Printf("Failed to write packet to client: %v", err)
		}
	}
}

func writePacketToTUN(tunDev tun.TUNDevice, rawPacket []byte) error {
	ipPacket, err := packet.IPPayload(rawPacket)

	decrypted := packet.Decrypt(ipPacket)

	if err != nil {
		return fmt.Errorf("parse packet: %w", err)
	}
	if err := tunDev.Write(decrypted); err != nil {
		return fmt.Errorf("write packet to TUN: %w", err)
	}
	return nil
}

package server

import (
	"encoding/binary"
	"log"

	"github.com/pranav/vpn/internal/packet"
	"github.com/pranav/vpn/internal/tun"
)

type VPNServer interface {
	Start(string, string) error

	Close() error
}

func NewServer(protocol string) (VPNServer, error) {
	if protocol == "tcp" {
		return TCPServer{}, nil
	}

	return UPDServer{}, nil
}

func handleTUNPackets(tunDev tun.TUNDevice, tunnel *tcpClientTunnel) {
	buf := make([]byte, 65535)

	for {
		n, err := tunDev.Read(buf)
		if err != nil {
			log.Printf("TUN read error: %v", err)
			continue
		}

		rawPacket := buf[:n]

		// if _, err := packet.IPPayload(rawPacket); err != nil {
		// 	continue
		// }

		log.Println("Handling tun0 packets:")
		packet.LogPacket(rawPacket)

		conn := tunnel.get()
		if conn == nil {
			log.Println("WARNING: tunnel connection is nil, dropping packet")
			continue
		}

		framed := make([]byte, 2+len(rawPacket))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(rawPacket)))
		copy(framed[2:], rawPacket)
		if _, err = conn.Write(framed); err != nil {
			log.Printf("Failed to write packet to client: %v", err)
		}
	}
}

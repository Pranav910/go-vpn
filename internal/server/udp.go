package server

import (
	"log"
	"net"

	"github.com/pranav/vpn/internal/tun"
)

type UPDServer struct{}

func (udpServer UPDServer) Start(protocol, address string) error {
	pc, err := net.ListenPacket(protocol, ":"+address)
	if err != nil {
		return err
	}

	buf := make([]byte, 65527)

	tun, err := tun.CreateTUN("10.0.0.1", "10.0.0.2")
	if err != nil {
		return err
	}

	var tunnel tcpClientTunnel
	go handleTUNPackets(tun, &tunnel)

	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			log.Fatalf("failed to read udp packet due to: %v\n", err)
		}

		rawPacket := buf[:n]
		log.Printf("received message %s from udp client with address %s \n", rawPacket, addr.String())
	}
}

func (udpServer UPDServer) Close() error {
	return nil
}

package server

import (
	"errors"
	"log"
	"net"
	"sync"

	"github.com/pranav/vpn/internal/packet"
	"github.com/pranav/vpn/internal/tun"
)

// UDPServer carries one complete tunnel packet per UDP datagram.
type UDPServer struct {
	mu         sync.RWMutex
	conn       *net.UDPConn
	clientAddr *net.UDPAddr
	tunDev     tun.TUNDevice
}

func (s *UDPServer) Start(address string) error {
	udpAddr, err := net.ResolveUDPAddr("udp", address)
	if err != nil {
		return err
	}

	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return err
	}

	tunDev, err := tun.CreateTUN("10.0.0.1", "10.0.0.2")
	if err != nil {
		_ = conn.Close()
		return err
	}

	s.mu.Lock()
	s.conn = conn
	s.tunDev = tunDev
	s.mu.Unlock()

	go handleTUNPackets(tunDev, s)

	buf := make([]byte, packet.MaxPacketSize)

	log.Println("Server started...")

	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("UDP read error: %v", err)
			continue
		}

		rawPacket := buf[:n]

		decrypted := packet.Decrypt(rawPacket)

		packet.LogPacket(decrypted)

		ipPacket, err := packet.IPPayload(decrypted)
		if err != nil {
			log.Printf("Packet parse error from %s: %v", addr, err)
			continue
		}

		// Remember the most recent valid sender so return packets can be
		// routed back over the same UDP socket.
		s.setClientAddr(addr)
		if err := tunDev.Write(ipPacket); err != nil {
			log.Printf("Packet write error for %s: %v", addr, err)
		}
	}
}

func (s *UDPServer) Close() error {
	s.mu.Lock()
	conn := s.conn
	tunDev := s.tunDev
	s.conn = nil
	s.clientAddr = nil
	s.tunDev = nil
	s.mu.Unlock()

	var errs []error
	if conn != nil {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	if tunDev != nil {
		if err := tunDev.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *UDPServer) setClientAddr(addr *net.UDPAddr) {
	client := &net.UDPAddr{
		IP:   append(net.IP(nil), addr.IP...),
		Port: addr.Port,
		Zone: addr.Zone,
	}

	s.mu.Lock()
	s.clientAddr = client
	s.mu.Unlock()
}

// WritePacket sends one datagram to the active UDP client.
func (s *UDPServer) WritePacket(rawPacket []byte) error {
	s.mu.RLock()
	conn := s.conn
	clientAddr := s.clientAddr
	s.mu.RUnlock()

	if conn == nil || clientAddr == nil {
		return errNoTunnelClient
	}

	encrypted := packet.Encrypt(rawPacket)

	log.Println("sending encrypted packets...")

	if _, err := conn.WriteToUDP(encrypted, clientAddr); err != nil {
		return err
	}
	return nil
}

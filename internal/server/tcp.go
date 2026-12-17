package server

import (
	"errors"
	"io"
	"log"
	"net"
	"sync"

	"github.com/pranav/vpn/internal/packet"
	"github.com/pranav/vpn/internal/tun"
)

// TCPServer carries tunnel packets as length-prefixed frames over TCP.
type TCPServer struct {
	mu       sync.RWMutex
	listener net.Listener
	tunDev   tun.TUNDevice
	conn     packet.Conn
}

func (s *TCPServer) Start(address string) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}

	tunDev, err := tun.CreateTUN("10.0.0.1", "10.0.0.2")
	if err != nil {
		_ = listener.Close()
		return err
	}

	s.mu.Lock()
	s.listener = listener
	s.tunDev = tunDev
	s.mu.Unlock()

	go handleTUNPackets(tunDev, s)

	for {
		conn, err := listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			log.Printf("Error accepting connection: %v", err)
			continue
		}

		log.Printf("Client connected: %s", conn.RemoteAddr())
		go handleTCPConnection(conn, tunDev, s)
	}
}

func (s *TCPServer) Close() error {
	s.mu.Lock()
	listener := s.listener
	tunDev := s.tunDev
	conn := s.conn
	s.listener = nil
	s.tunDev = nil
	s.conn = nil
	s.mu.Unlock()

	var errs []error
	if listener != nil {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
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

func (s *TCPServer) setConn(conn packet.Conn) {
	s.mu.Lock()
	s.conn = conn
	s.mu.Unlock()
}

func (s *TCPServer) clearConn(conn packet.Conn) {
	s.mu.Lock()
	if s.conn == conn {
		s.conn = nil
	}
	s.mu.Unlock()
}

// WritePacket sends one framed packet to the active TCP client.
func (s *TCPServer) WritePacket(rawPacket []byte) error {
	s.mu.RLock()
	conn := s.conn
	s.mu.RUnlock()

	if conn == nil {
		return errNoTunnelClient
	}
	return conn.WritePacket(rawPacket)
}

func handleTCPConnection(rawConn net.Conn, tunDev tun.TUNDevice, server *TCPServer) {
	conn := packet.NewStreamConn(rawConn)
	defer conn.Close()

	server.setConn(conn)
	defer server.clearConn(conn)

	clientAddr := rawConn.RemoteAddr().String()
	for {
		rawPacket, err := conn.ReadPacket()
		if err != nil {
			if errors.Is(err, io.EOF) {
				log.Printf("Client disconnected: %s", clientAddr)
			} else {
				log.Printf("Read error from %s: %v", clientAddr, err)
			}
			return
		}

		if err := writePacketToTUN(tunDev, rawPacket); err != nil {
			log.Printf("Packet error from %s: %v", clientAddr, err)
		}
	}
}

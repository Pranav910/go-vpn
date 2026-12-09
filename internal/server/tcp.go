package server

import (
	"io"
	"log"
	"net"
	"sync"

	"github.com/pranav/vpn/internal/packet"
	"github.com/pranav/vpn/internal/tun"
)

type TCPServer struct {
	addr string
	listener *net.Listener
}

type tcpClientTunnel struct {
	mu   sync.Mutex
	conn net.Conn
}

func (tcpServer TCPServer) Start(protocol, address string) error {
	listener, err := net.Listen(protocol, address)
	if err != nil {
		return err
	}

	tun, err := tun.CreateTUN("10.0.0.1", "10.0.0.2")
	if err != nil {
		return err
	}

	var tunnel tcpClientTunnel
	go handleTUNPackets(tun, &tunnel)

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Error accepting connection: %v", err)
			continue
		}
		
		go handleConnection(conn, tun, &tunnel)
	}
}

func (tcpServer TCPServer) Close() error {

	return nil
}

func (c *tcpClientTunnel) set(conn net.Conn) {
	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()
}

func (c *tcpClientTunnel) clear(conn net.Conn) {
	c.mu.Lock()
	if c.conn == conn {
		c.conn = nil
	}
	c.mu.Unlock()
}

func (c *tcpClientTunnel) get() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn
}

func handleConnection(conn net.Conn, tunDev tun.TUNDevice, tunnel *tcpClientTunnel) {
	defer conn.Close()

	tunnel.set(conn)
	defer tunnel.clear(conn)

	clientAddr := conn.RemoteAddr().String()
	log.Printf("Client connected: %s", clientAddr)

	for {
		continue
		rawPacket, err := packet.ReadFramedPacket(conn)
		if err != nil {
			if err == io.EOF {
				log.Printf("Client disconnected: %s", clientAddr)
			} else {
				log.Printf("Read error from %s: %v", clientAddr, err)
			}
			return
		}

		ipPacket, err := packet.IPPayload(rawPacket)
		if err != nil {
			log.Printf("Packet parse error: %v", err)
			continue
		}
		// packet.LogPacket(rawPacket)
		if err := tunDev.Write(ipPacket); err != nil {
			log.Printf("Packet write error: %v", err)
			continue
		}
	}
}

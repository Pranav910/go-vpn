package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"syscall"

	"github.com/pranav/vpn/internal/packet"
	"github.com/pranav/vpn/internal/tun"
	"github.com/pranav/vpn/internal/vpn/dns"
	"golang.org/x/sys/unix"
)

func dialViaInterface(network, serverAddr, ifName string) (net.Conn, error) {
	iface, err := net.InterfaceByName(ifName) // e.g., "en0"
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				// Force this socket to exit via en0, ignoring utun routes
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, iface.Index)
			})
			if err != nil {
				return err
			}
			return sockErr
		},
	}

	return dialer.DialContext(context.Background(), network, serverAddr)
}

func main() {
	relay := flag.String("relay", envOr("VPN_RELAY", "127.0.0.1:8080"), "server data channel (host:port)")
	protocol := flag.String("protocol", envOr("VPN_PROTOCOL", "udp"), "data channel protocol (tcp or udp)")
	serverIP := flag.String("server-ip", envOr("VPN_SERVER_IP", "10.0.0.1"), "gateway peer address")
	clientIP := flag.String("client-ip", envOr("VPN_CLIENT_IP", "10.0.0.2"), "client tunnel address")
	flag.Parse()

	network, err := relayNetwork(*protocol)
	if err != nil {
		log.Fatal(err)
	}

	tunDev, err := tun.CreateTUN(*clientIP, *serverIP)
	if err != nil {
		log.Fatalf("Failed to create utun: %v", err)
	}
	defer tunDev.Close()
	fmt.Printf("client tun: %s local=%s peer=%s relay=%s protocol=%s\n", tunDev.Name(), *clientIP, *serverIP, *relay, *protocol)

	if err := dns.Set([]string{"1.1.1.1", "1.0.0.1"}); err != nil {
		log.Fatalf("Failed to configure DNS: %v", err)
	}
	defer dns.Clear()

	rawConn, err := dialViaInterface(network, *relay, "en0")
	if err != nil {
		log.Fatalf("Failed to connect to server: %v", err)
	}
	conn, err := newRelayConn(*protocol, rawConn)
	if err != nil {
		_ = rawConn.Close()
		log.Fatal(err)
	}

	if err := tun.AddScopedDefaultRoute("en0"); err != nil {
		_ = conn.Close()
		log.Fatalf("Failed to add scoped default route on en0: %v", err)
	}
	defer tun.RemoveScopedDefaultRoute("en0")
	defer conn.Close()

	if err := tun.RouteAllTrafficToUtun(tunDev.Name()); err != nil {
		_ = conn.Close()
		_ = tun.RemoveScopedDefaultRoute("en0")
		log.Fatalf("Routing all traffic to utun failed: %v", err)
	}

	go readIncomingPacket(conn, tunDev)

	buf := make([]byte, packet.MaxPacketSize)

	for {
		n, err := tunDev.Read(buf)
		if err != nil {
			log.Printf("Read error: %v", err)
			continue
		}

		rawPacket := buf[:n]

		if _, err := packet.IPPayload(rawPacket); err != nil {
			log.Printf("tun read %d bytes: %v", n, err)
			continue
		}

		encrypted := packet.Encrypt(rawPacket)

		if err := conn.WritePacket(encrypted); err != nil {
			log.Printf("Send error: %v", err)
			return
		}
	}
}

func relayNetwork(protocol string) (string, error) {
	switch protocol {
	case "tcp":
		return "tcp4", nil
	case "udp":
		return "udp4", nil
	default:
		return "", fmt.Errorf("unsupported protocol %q (use tcp or udp)", protocol)
	}
}

func newRelayConn(protocol string, conn net.Conn) (packet.Conn, error) {
	switch protocol {
	case "tcp":
		return packet.NewStreamConn(conn), nil
	case "udp":
		return packet.NewDatagramConn(conn), nil
	default:
		return nil, fmt.Errorf("unsupported protocol %q (use tcp or udp)", protocol)
	}
}

func readIncomingPacket(conn packet.Conn, tunDev tun.TUNDevice) {
	for {
		rawPacket, err := conn.ReadPacket()

		decrypted := packet.Decrypt(rawPacket)

		packet.LogPacket(rawPacket)

		if err != nil {
			if err == io.EOF {
				log.Printf("Server closed connection")
			} else {
				log.Printf("Read error: %v", err)
			}
			return
		}

		if err := tunDev.Write(decrypted); err != nil {
			log.Printf("Write error: %v", err)
			continue
		}
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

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
	serverIP := flag.String("server-ip", envOr("VPN_SERVER_IP", "10.0.0.1"), "gateway peer address")
	clientIP := flag.String("client-ip", envOr("VPN_CLIENT_IP", "10.0.0.2"), "client tunnel address")
	stealHost := flag.String("steal-host", envOr("VPN_STEAL_HOST", ""), "optional destination IP/hostname to route via the TUN for testing")
	flag.Parse()

	tunDev, err := tun.CreateTUN(*clientIP, *serverIP)
	if err != nil {
		log.Fatalf("Failed to create utun: %v", err)
	}
	defer tunDev.Close()
	fmt.Printf("client tun: %s local=%s peer=%s relay=%s\n", tunDev.Name(), *clientIP, *serverIP, *relay)

	if *stealHost != "" {
		if err := tun.RouteAllTrafficToUtun(tunDev.Name()); err != nil {
			log.Fatalf("steal route %s: %v", *stealHost, err)
		}
		fmt.Printf("steal route: %s -> %s\n", *stealHost, tunDev.Name())
	}

	if err := dns.Set([]string{"1.1.1.1", "1.0.0.1"}); err != nil {
		panic(err)
	}
	defer dns.Clear()

	conn, err := dialViaInterface("tcp", *relay, tunDev.Name())
	if err != nil {
		log.Fatalf("Failed to connect to server: %v", err)
	}
	defer conn.Close()

	go readIncomingPacket(conn, tunDev)

	buf := make([]byte, 65535)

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

		packet.LogPacket(rawPacket)

		if err := packet.WrapAndSendPacket(rawPacket, conn); err != nil {
			log.Printf("Send error: %v", err)
			return
		}
	}
}

func readIncomingPacket(conn net.Conn, tunDev tun.TUNDevice) {
	for {
		rawPacket, err := packet.ReadFramedPacket(conn)
		if err != nil {
			if err == io.EOF {
				log.Printf("Server closed connection")
			} else {
				log.Printf("Read error: %v", err)
			}
			return
		}

		// if _, err := packet.IPPayload(rawPacket); err != nil {
		// 	log.Printf("Packet parse error: %v", err)
		// 	continue
		// }

		// packet.LogPacket(rawPacket)

		// ip, err := packet.IPPayload(rawPacket)
		// if err == nil {
		// 	_ = packet.RepairIPv4TCPChecksum(ip)
		// }

		if err := tunDev.Write(rawPacket); err != nil {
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

package main

import (
	"flag"
	"log"
	"os"

	"github.com/pranav/vpn/internal/server"
)

func main() {
	addr := flag.String("addr", envOr("VPN_LISTEN", ":8080"), "data channel listen address")
	protocol := flag.String("protocol", "udp", "data channel listen address")
	flag.Parse()

	server, err := server.NewServer(*protocol)
	if err != nil {
		log.Fatalf("failed to create server due to: %v\n", err)
		os.Exit(1)
	}

	err = server.Start(*protocol, *addr)
	if err != nil {
		log.Fatalf("failed to create server due to: %v\n", err)
		os.Exit(1)
	}

	defer server.Close()
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

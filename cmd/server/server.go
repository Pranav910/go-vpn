package main

import (
	"flag"
	"log"
	"os"

	"github.com/pranav/vpn/internal/server"
)

func main() {
	addr := flag.String("addr", envOr("VPN_LISTEN", ":8080"), "data channel listen address")
	protocol := flag.String("protocol", "udp", "data channel protocol (tcp or udp)")
	flag.Parse()

	srv, err := server.NewServer(*protocol)
	if err != nil {
		log.Fatalf("failed to create server: %v", err)
	}

	if err := srv.Start(*addr); err != nil {
		log.Fatalf("server failed: %v", err)
	}

	log.Println("Server started...")

	defer srv.Close()
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

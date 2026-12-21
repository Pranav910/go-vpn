# Go VPN

A small userspace VPN written in Go.

- **Client:** macOS (`utun` TUN device), routes all IPv4 traffic through the tunnel.
- **Server:** Linux VM (`tun0` TUN device), forwards and NATs client traffic to the internet.
- **Transport:** TCP (length-prefixed stream) or UDP (one complete packet per datagram).
- **Encryption:** ChaCha20-Poly1305 (`XChaCha20-Poly1305`) for packets in both directions.

The client and server must use the same `-protocol` value.

## Requirements

### Client (macOS)

- macOS with a working IPv4 connection on `en0` (Wi-Fi). The client currently assumes the physical interface is named `en0`.
- Go 1.26.3 or newer.
- `sudo` (the client creates a `utun` device, changes routes, and configures DNS).

### Server (Linux VM)

> **Important:** The server must run on a Linux VM or cloud instance such as AWS EC2, Google Cloud Compute Engine, Microsoft Azure, DigitalOcean, or any other provider that gives you a Linux machine with a public IP. It cannot run on serverless/static hosting because it needs the kernel TUN device (`/dev/net/tun`), IP forwarding, and NAT.

- Linux VM with a public IPv4 address.
- Go 1.26.3 or newer.
- Root access (`sudo`).
- `/dev/net/tun` available.
- Cloud firewall / security group allowing inbound traffic on the VPN port (default `8080`) for the chosen protocol:
  - TCP `8080` when using `-protocol=tcp`
  - UDP `8080` when using `-protocol=udp`
- SSH access (port 22) for setup.

## Build

From the repository root:

```sh
go mod download

# Server binary (build on the Linux VM or cross-compile)
go build -o vpn-server ./cmd/server

# Client binary (build on macOS)
go build -o vpn-client ./cmd/client
```

## Run the Server

SSH into your cloud VM, then copy/clone the repository and run:

```sh
cd /path/to/vpn
```

### 1. Enable IPv4 forwarding

```sh
sudo sysctl -w net.ipv4.ip_forward=1
```

To make it persistent across reboots:

```sh
echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/99-vpn.conf
sudo sysctl --system
```

### 2. Configure NAT

The VPN client uses `10.0.0.2/24` and the server TUN uses `10.0.0.1/24`. Masquerade traffic from the VPN subnet out of the VM's default interface:

```sh
WAN_IF="$(ip -4 route show default | awk '{print $5; exit}')"

sudo iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -o "$WAN_IF" -j MASQUERADE
sudo iptables -A FORWARD -i tun0 -o "$WAN_IF" -j ACCEPT
sudo iptables -A FORWARD -i "$WAN_IF" -o tun0 -j ACCEPT
```

Make sure your cloud firewall/security group allows inbound traffic on the data-channel port (`8080` by default).

### 3. Start the server

UDP (default):

```sh
sudo go run ./cmd/server -protocol=udp -addr=:8080
```

Or TCP:

```sh
sudo go run ./cmd/server -protocol=tcp -addr=:8080
```

If you built the binary, use `sudo ./vpn-server ...` instead of `go run`.

## Run the Client

On your Mac, from the repository root:

### UDP (default)

```sh
sudo go run ./cmd/client -protocol=udp -relay=<SERVER_PUBLIC_IP>:8080
```

### TCP

```sh
sudo go run ./cmd/client -protocol=tcp -relay=<SERVER_PUBLIC_IP>:8080
```

Replace `<SERVER_PUBLIC_IP>` with the public IPv4 address of your cloud VM. The protocol must match the server.

The client creates a `utun` device, configures DNS (`1.1.1.1` / `1.0.0.1`), and routes all IPv4 traffic through the tunnel. Run it in the foreground with `sudo`.

## Flags

### Client

| Flag | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `-relay` | `VPN_RELAY` | `127.0.0.1:8080` | Server data-channel address (`host:port`) |
| `-protocol` | `VPN_PROTOCOL` | `udp` | Data-channel protocol: `tcp` or `udp` |
| `-server-ip` | `VPN_SERVER_IP` | `10.0.0.1` | Tunnel peer/gateway address |
| `-client-ip` | `VPN_CLIENT_IP` | `10.0.0.2` | Client tunnel address |

### Server

| Flag | Environment variable | Default | Description |
| --- | --- | --- | --- |
| `-addr` | `VPN_LISTEN` | `:8080` | Data-channel listen address |
| `-protocol` | — | `udp` | Data-channel protocol: `tcp` or `udp` |

## Verify

While the client is running, check from another terminal:

```sh
ping 1.1.1.1
curl https://ifconfig.me
```

`ifconfig` should show a `utun` interface with `10.0.0.2`, and `curl https://ifconfig.me` should return the public IP of the server VM.

## Notes

- The server TUN interface uses MTU `1380`; the client's TUN MTU should be at or below that value for best results.
- The client is macOS-only. The server is intended for Linux.
- This is a learning/demo VPN; it uses a fixed encryption key from `internal/packet/crypto.go` and is not hardened for production use.

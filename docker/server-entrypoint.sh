#!/bin/sh
set -eu

if [ -w /proc/sys/net/ipv4/ip_forward ]; then
	echo 1 > /proc/sys/net/ipv4/ip_forward
fi

WAN_IF="$(ip -4 route show default | awk '{print $5; exit}')"
if [ -z "$WAN_IF" ]; then
	echo "no default route; NAT not configured" >&2
else
	if ! iptables -t nat -C POSTROUTING -s 10.0.0.0/24 -o "$WAN_IF" -j MASQUERADE 2>/dev/null; then
		iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -o "$WAN_IF" -j MASQUERADE
	fi
	if ! iptables -C FORWARD -i tun0 -o "$WAN_IF" -j ACCEPT 2>/dev/null; then
		iptables -A FORWARD -i tun0 -o "$WAN_IF" -j ACCEPT
	fi
	if ! iptables -C FORWARD -i "$WAN_IF" -o tun0 -j ACCEPT 2>/dev/null; then
		iptables -A FORWARD -i "$WAN_IF" -o tun0 -j ACCEPT
	fi
	echo "NAT 10.0.0.0/24 -> $WAN_IF"
fi

# exec /usr/local/bin/vpn-server -addr=:8080 -protocol=tcp "$@"
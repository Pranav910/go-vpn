FROM golang:1.23-bookworm AS build

ENV GOTOOLCHAIN=auto
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/vpn-server ./cmd/server
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/vpn-client ./cmd/client

FROM debian:bookworm-slim

RUN apt-get update \
	&& apt-get install -y --no-install-recommends iproute2 iptables ethtool ca-certificates \
	&& rm -rf /var/lib/apt/lists/*

COPY --from=build /out/vpn-server /out/vpn-client /usr/local/bin/
COPY docker/server-entrypoint.sh docker/client-entrypoint.sh /docker/
RUN chmod +x /docker/server-entrypoint.sh /docker/client-entrypoint.sh
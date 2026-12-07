package packet

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

func WrapAndSendPacket(payload []byte, conn net.Conn) error {
	framed := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(payload)))
	copy(framed[2:], payload)

	_, err := conn.Write(framed)
	if err != nil {
		return fmt.Errorf("write framed packet: %w", err)
	}
	return nil
}

func ReadFramedPacket(conn net.Conn) ([]byte, error) {
	var packetLen uint16
	if err := binary.Read(conn, binary.BigEndian, &packetLen); err != nil {
		return nil, err
	}

	rawPacket := make([]byte, packetLen)
	if _, err := io.ReadFull(conn, rawPacket); err != nil {
		return nil, err
	}
	return rawPacket, nil
}

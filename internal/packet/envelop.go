package packet

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

// MaxPacketSize is the largest tunnel packet accepted by the transports.
const MaxPacketSize = 65535

// Conn reads and writes complete tunnel packets, independent of whether the
// underlying transport is stream-oriented or datagram-oriented.
type Conn interface {
	ReadPacket() ([]byte, error)
	WritePacket(packet []byte) error
	Close() error
}

type streamConn struct {
	conn net.Conn
}

// NewStreamConn wraps a stream connection with length-prefixed framing.
func NewStreamConn(conn net.Conn) Conn {
	return &streamConn{conn: conn}
}

func (c *streamConn) ReadPacket() ([]byte, error) {
	return ReadFramedPacket(c.conn)
}

func (c *streamConn) WritePacket(packet []byte) error {
	return WrapAndSendPacket(packet, c.conn)
}

func (c *streamConn) Close() error {
	return c.conn.Close()
}

type datagramConn struct {
	conn net.Conn
}

// NewDatagramConn wraps a datagram connection; each read and write carries one
// complete tunnel packet.
func NewDatagramConn(conn net.Conn) Conn {
	return &datagramConn{conn: conn}
}

func (c *datagramConn) ReadPacket() ([]byte, error) {
	buf := make([]byte, MaxPacketSize)
	n, err := c.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (c *datagramConn) WritePacket(packet []byte) error {
	if _, err := c.conn.Write(packet); err != nil {
		return fmt.Errorf("write datagram packet: %w", err)
	}
	return nil
}

func (c *datagramConn) Close() error {
	return c.conn.Close()
}

// WrapAndSendPacket writes one length-prefixed packet to conn.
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

// ReadFramedPacket reads one length-prefixed packet from conn.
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

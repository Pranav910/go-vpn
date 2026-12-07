package tun

import "os"

type TUNDevice interface {
	File() *os.File

	Name() string

	Read([]byte) (int, error)

	Write([]byte) error

	Close() error
}

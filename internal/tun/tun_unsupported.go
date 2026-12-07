//go:build !linux && !darwin

package tun

import (
	"fmt"
	"runtime"
)

func CreateTUN(_, _ string) (TUNDevice, error) {
	return nil, fmt.Errorf("tun: CreateTUN is not supported on %s/%s", runtime.GOOS, runtime.GOARCH)
}
//go:build !linux && !darwin

package tun

func AddHostStealRoute(host, tunName string) error {
	return nil
}
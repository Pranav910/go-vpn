// //go:build darwin

// package tun

// import (
// 	"bytes"
// 	"fmt"
// 	"net"
// 	"os/exec"
// )

// // AddHostStealRoute installs a host route so locally originated traffic to host uses tunName (requires root).
// func AddHostStealRoute(host, tunName string) error {
// 	dest, err := stealRouteDest(host)
// 	if err != nil {
// 		return err
// 	}

// 	if err := flushDarwinHostRoute(dest, tunName); err != nil {
// 		return err
// 	}

// 	add := exec.Command("/sbin/route", "-n", "add", "-inet", "-host", dest, "-interface", tunName)
// 	if out, err := add.CombinedOutput(); err != nil {
// 		if bytes.Contains(out, []byte("already in table")) || bytes.Contains(out, []byte("File exists")) {
// 			chg := exec.Command("/sbin/route", "-n", "change", "-inet", "-host", dest, "-interface", tunName)
// 			if out2, err2 := chg.CombinedOutput(); err2 != nil {
// 				return fmt.Errorf("route change %s -> %s: %w: %s", dest, tunName, err2, out2)
// 			}
// 		} else {
// 			return fmt.Errorf("route add %s -> %s: %w: %s", dest, tunName, err, out)
// 		}
// 	}

// 	if err := verifyDarwinStealRoute(dest, tunName); err != nil {
// 		return err
// 	}

// 	// Browsers often hit Cloudflare DNS anycast IPv6 when the bar says 1.1.1.1.
// 	if dest == "1.1.1.1" {
// 		const v6 = "2606:4700:4700::1111"
// 		if err := addDarwinInet6HostRoute(v6, tunName); err != nil {
// 			return fmt.Errorf("companion IPv6 steal %s: %w", v6, err)
// 		}
// 	}
// 	return nil
// }

// func addDarwinInet6HostRoute(dest, tunName string) error {
// 	if err := flushDarwinInet6HostRoute(dest, tunName); err != nil {
// 		return err
// 	}
// 	add := exec.Command("/sbin/route", "-n", "add", "-inet6", "-host", dest, "-interface", tunName)
// 	if out, err := add.CombinedOutput(); err != nil {
// 		if bytes.Contains(out, []byte("already in table")) || bytes.Contains(out, []byte("File exists")) {
// 			chg := exec.Command("/sbin/route", "-n", "change", "-inet6", "-host", dest, "-interface", tunName)
// 			if out2, err2 := chg.CombinedOutput(); err2 != nil {
// 				return fmt.Errorf("route change %s -> %s: %w: %s", dest, tunName, err2, out2)
// 			}
// 		} else {
// 			return fmt.Errorf("route add %s -> %s: %w: %s", dest, tunName, err, out)
// 		}
// 	}
// 	return nil
// }

// func flushDarwinInet6HostRoute(dest, wantTun string) error {
// 	for range 8 {
// 		out, _ := exec.Command("/sbin/route", "-n", "get", "-inet6", dest).CombinedOutput()
// 		if bytes.Contains(out, []byte("not in table")) {
// 			return nil
// 		}
// 		if iface, ok := parseRouteInterface(out); ok && iface == wantTun {
// 			return nil
// 		}
// 		_ = exec.Command("/sbin/route", "-n", "delete", "-inet6", "-host", dest).Run()
// 	}
// 	return nil
// }

// func flushDarwinHostRoute(dest, wantTun string) error {
// 	for range 8 {
// 		out, _ := exec.Command("/sbin/route", "-n", "get", dest).CombinedOutput()
// 		if bytes.Contains(out, []byte("not in table")) {
// 			return nil
// 		}
// 		if iface, ok := parseRouteInterface(out); ok && iface == wantTun {
// 			return nil
// 		}
// 		if err := exec.Command("/sbin/route", "-n", "delete", "-inet", "-host", dest).Run(); err != nil {
// 			_ = exec.Command("/sbin/route", "-n", "delete", "-host", dest).Run()
// 		}
// 	}
// 	return nil
// }

// func verifyDarwinStealRoute(dest, tunName string) error {
// 	out, err := exec.Command("/sbin/route", "-n", "get", dest).CombinedOutput()
// 	if err != nil {
// 		return fmt.Errorf("route get %s: %w", dest, err)
// 	}
// 	iface, ok := parseRouteInterface(out)
// 	if !ok {
// 		return fmt.Errorf("route get %s: no interface in:\n%s", dest, out)
// 	}
// 	if iface != tunName {
// 		return fmt.Errorf("route get %s still uses %s, wanted %s (delete stale en0 routes and retry):\n%s",
// 			dest, iface, tunName, out)
// 	}
// 	return nil
// }

// func parseRouteInterface(routeGetOut []byte) (string, bool) {
// 	for _, line := range bytes.Split(routeGetOut, []byte{'\n'}) {
// 		line = bytes.TrimSpace(line)
// 		if !bytes.HasPrefix(line, []byte("interface:")) {
// 			continue
// 		}
// 		fields := bytes.Fields(line)
// 		if len(fields) < 2 {
// 			continue
// 		}
// 		return string(fields[1]), true
// 	}
// 	return "", false
// }

// func stealRouteDest(host string) (string, error) {
// 	if ip := net.ParseIP(host); ip != nil {
// 		if v4 := ip.To4(); v4 != nil {
// 			return v4.String(), nil
// 		}
// 		return ip.String(), nil
// 	}
// 	ips, err := net.LookupIP(host)
// 	if err != nil {
// 		return "", fmt.Errorf("resolve %q: %w", host, err)
// 	}
// 	for _, ip := range ips {
// 		if v4 := ip.To4(); v4 != nil {
// 			return v4.String(), nil
// 		}
// 	}
// 	return "", fmt.Errorf("no IPv4 address for %q", host)
// }

//go:build darwin

package tun

import (
	"bytes"
	"fmt"
	"net"
	"os/exec"
)

// AddHostStealRoute installs host routes for all IPv4 addresses of host so traffic uses tunName (requires root).
func AddHostStealRoute(host, tunName string) error {
	dests, err := stealRouteDests(host)
	if err != nil {
		return err
	}

	for _, dest := range dests {
		if err := flushDarwinHostRoute(dest, tunName); err != nil {
			return err
		}

		add := exec.Command("/sbin/route", "-n", "add", "-inet", "-host", dest, "-interface", tunName)
		if out, err := add.CombinedOutput(); err != nil {
			if bytes.Contains(out, []byte("already in table")) || bytes.Contains(out, []byte("File exists")) {
				chg := exec.Command("/sbin/route", "-n", "change", "-inet", "-host", dest, "-interface", tunName)
				if out2, err2 := chg.CombinedOutput(); err2 != nil {
					return fmt.Errorf("route change %s -> %s: %w: %s", dest, tunName, err2, out2)
				}
			} else {
				return fmt.Errorf("route add %s -> %s: %w: %s", dest, tunName, err, out)
			}
		}

		if err := verifyDarwinStealRoute(dest, tunName); err != nil {
			return err
		}
	}

	return nil
}

func flushDarwinHostRoute(dest, wantTun string) error {
	for range 8 {
		out, _ := exec.Command("/sbin/route", "-n", "get", dest).CombinedOutput()
		if bytes.Contains(out, []byte("not in table")) {
			return nil
		}
		if iface, ok := parseRouteInterface(out); ok && iface == wantTun {
			return nil
		}
		if err := exec.Command("/sbin/route", "-n", "delete", "-inet", "-host", dest).Run(); err != nil {
			_ = exec.Command("/sbin/route", "-n", "delete", "-host", dest).Run()
		}
	}
	return nil
}

func verifyDarwinStealRoute(dest, tunName string) error {
	out, err := exec.Command("/sbin/route", "-n", "get", dest).CombinedOutput()
	if err != nil {
		return fmt.Errorf("route get %s: %w", dest, err)
	}
	iface, ok := parseRouteInterface(out)
	if !ok {
		return fmt.Errorf("route get %s: no interface in:\n%s", dest, out)
	}
	if iface != tunName {
		return fmt.Errorf("route get %s still uses %s, wanted %s (delete stale en0 routes and retry):\n%s",
			dest, iface, tunName, out)
	}
	return nil
}

func parseRouteInterface(routeGetOut []byte) (string, bool) {
	for _, line := range bytes.Split(routeGetOut, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if !bytes.HasPrefix(line, []byte("interface:")) {
			continue
		}
		fields := bytes.Fields(line)
		if len(fields) < 2 {
			continue
		}
		return string(fields[1]), true
	}
	return "", false
}

func stealRouteDests(host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return []string{v4.String()}, nil
		}
		return nil, fmt.Errorf("IPv6 addresses are not supported by IPv4 tunnel: %q", host)
	}

	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}

	seen := make(map[string]struct{})
	var dests []string
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			s := v4.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				dests = append(dests, s)
			}
		}
	}

	if len(dests) == 0 {
		return nil, fmt.Errorf("no IPv4 address for %q", host)
	}
	return dests, nil
}

//go:build darwin

package dns

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

const dnsServiceKey = "State:/Network/Service/custom-go-vpn/DNS"

func Set(servers []string) error {
	serverList := strings.Join(servers, " ")

	script := fmt.Sprintf(`d.init
d.add ServerAddresses * %s
d.add SupplementalMatchDomains * ""
set %s
quit
`, serverList, dnsServiceKey)

	cmd := exec.Command("scutil")
	cmd.Stdin = bytes.NewBufferString(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("scutil set DNS failed: %v (output: %s)", err, string(out))
	}
	return nil
}

func Clear() error {
	script := fmt.Sprintf(`remove %s
quit
`, dnsServiceKey)

	cmd := exec.Command("scutil")
	cmd.Stdin = bytes.NewBufferString(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("scutil remove DNS failed: %v (output: %s)", err, string(out))
	}
	return nil
}

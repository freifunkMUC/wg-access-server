package serve

import (
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/freifunkMUC/wg-access-server/internal/config"
	"github.com/freifunkMUC/wg-access-server/internal/network"
)

// A tunnel MTU the device would refuse, or that no packet fits in, is a typo
// and is rejected in words: the kernel's WireGuard interface takes 0 and 70000
// alike, and only fails later - with 0 by routing nothing through the tunnel.
func TestValidateTunnelMTU(t *testing.T) {
	for _, tc := range []struct {
		mtu  int
		want string // empty: accepted
	}{
		{-5, "must not be negative"},
		{-1, "must not be negative"},
		{0, "must be at least 1"},
		{1, ""}, // legal to the device, if not to any network
		{1250, ""},
		{1420, ""},
		{network.MaxTunnelMTU, ""},
		{network.MaxTunnelMTU + 1, "must not exceed"},
		{70000, "must not exceed"},
	} {
		err := validateTunnelMTU(config.WireGuardConfig{Enabled: true, MTU: tc.mtu})
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("mtu %d was rejected: %v", tc.mtu, err)
		case tc.want == "":
		case err == nil:
			t.Errorf("mtu %d was accepted, want it rejected with %q", tc.mtu, tc.want)
		case !strings.Contains(err.Error(), tc.want):
			t.Errorf("mtu %d: got %q, want it to say %q", tc.mtu, err, tc.want)
		}
	}
}

// Without the embedded WireGuard there is no tunnel, so its MTU is never
// applied and is not worth stopping the server for.
func TestValidateTunnelMTUSkippedWithoutWireGuard(t *testing.T) {
	for _, mtu := range []int{-5, 0, 70000} {
		if err := validateTunnelMTU(config.WireGuardConfig{MTU: mtu}); err != nil {
			t.Errorf("mtu %d was rejected with WireGuard disabled: %v", mtu, err)
		}
	}
}

// A broken configuration file must be reported without the secrets next to
// the problem.
func TestConfigFileErrorLeavesOutTheFile(t *testing.T) {
	for _, doc := range []string{
		"adminPassword: hunter2-secret\nadminPassword: other-secret\n",
		"adminPassword: hunter2-secret\nport: 80x0\n",
		"auth:\n  sessionStore:\n    secret: hunter2-secret\n   bad: [\n",
		"adminPassword: [hunter2-secret\n",
	} {
		var conf config.AppConfig
		err := yaml.Unmarshal([]byte(doc), &conf)
		if err == nil {
			t.Fatalf("%q was accepted", doc)
		}
		message := configFileError(err).Error()
		if strings.Contains(message, "secret") {
			t.Errorf("the error quotes the file: %s", message)
		}
		if !strings.Contains(message, "[") {
			t.Errorf("the error does not say where the problem is: %s", message)
		}
	}
}

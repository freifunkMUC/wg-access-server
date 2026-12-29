package serve

import (
	"strings"
	"testing"

	"github.com/alecthomas/kingpin/v2"
)

// The help gave "https://mydomain.com" as the example. The setting is a host
// name: with a scheme in it the client configurations get an endpoint no
// WireGuard client accepts, and passkeys cannot be registered.
func TestTheHelpForTheExternalHostShowsAHostName(t *testing.T) {
	app := kingpin.New("wg-access-server", "")
	Register(app)

	for _, command := range app.Model().Commands {
		for _, flag := range command.Flags {
			if flag.Name != "external-host" {
				continue
			}
			if strings.Contains(flag.Help, "://") {
				t.Errorf("the help shows a URL: %q", flag.Help)
			}
			return
		}
	}
	t.Fatal("no --external-host flag was found - this test is looking in the wrong place")
}

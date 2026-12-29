package serve

import (
	"reflect"
	"testing"

	"github.com/freifunkMUC/wg-access-server/internal/web"
)

// The environment variable holds one string. The documentation says the
// networks are separated by commas; the server took the whole string for one
// network and did not start.
func TestTrustedProxiesFromTheEnvironmentAreSplitAtCommas(t *testing.T) {
	cmd := adminConfig(t, nil)
	cmd.AppConfig.TrustedProxies = []string{"127.0.0.1, ::1,172.16.0.0/12"}
	conf, fataled, _ := runReadConfig(t, cmd)
	if fataled {
		t.Fatal("the configuration was refused")
	}
	want := []string{"127.0.0.1", "::1", "172.16.0.0/12"}
	if !reflect.DeepEqual(conf.TrustedProxies, want) {
		t.Errorf("trusted proxies are %q, want %q", conf.TrustedProxies, want)
	}
	if _, err := web.ParseTrustedProxies(conf.TrustedProxies); err != nil {
		t.Errorf("they are not accepted: %v", err)
	}
}

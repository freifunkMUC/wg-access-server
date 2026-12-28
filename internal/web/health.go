package web

import (
	"fmt"
	"net/http"

	"github.com/freifunkMUC/wg-access-server/internal/devices"
)

// HealthEndpoint says whether this server can do its work: storage and the
// WireGuard interface answer. Meant for readiness.
func HealthEndpoint(d *devices.DeviceManager) http.Handler {
	return pingEndpoint(d.Ping)
}

// LiveEndpoint leaves storage out. Meant for liveness, so that a database
// outage does not restart the server and drop the tunnels.
func LiveEndpoint(d *devices.DeviceManager) http.Handler {
	return pingEndpoint(d.PingInterface)
}

func pingEndpoint(ping func() error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := ping(); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprintf(w, "ping failed")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "ok")
	})
}

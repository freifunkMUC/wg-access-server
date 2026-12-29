package api

import (
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/freifunkMUC/wg-access-server/proto/proto"
)

// A device that does not exist is "not found", not a failure of the server:
// a script that deletes a device twice, or a browser tab that is behind, must
// be able to tell the two apart, and the log should not fill with errors.
func TestAnUnknownDeviceIsNotFound(t *testing.T) {
	service, _ := deviceServiceWith(t)
	admin := userContext("admin", true)
	blocked := true

	for name, call := range map[string]func() error{
		"delete": func() error {
			_, err := service.DeleteDevice(admin, connect.NewRequest(&proto.DeleteDeviceReq{Name: "gone"}))
			return err
		},
		"rename": func() error {
			_, err := service.RenameDevice(admin, connect.NewRequest(&proto.RenameDeviceReq{Name: "gone", NewName: "still-gone"}))
			return err
		},
		"rotate": func() error {
			_, err := service.RotateDeviceKey(admin, connect.NewRequest(&proto.RotateDeviceKeyReq{Name: "gone", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}))
			return err
		},
		"access": func() error {
			_, err := service.SetDeviceAccess(admin, connect.NewRequest(&proto.SetDeviceAccessReq{Name: "gone", Disabled: wrapperspb.Bool(blocked)}))
			return err
		},
		"routes": func() error {
			_, err := service.SetDeviceRoutes(admin, connect.NewRequest(&proto.SetDeviceRoutesReq{Name: "gone", Routes: []string{"192.168.5.0/24"}}))
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := call(); connect.CodeOf(err) != connect.CodeNotFound {
				t.Errorf("got %v, want the code %v", err, connect.CodeNotFound)
			}
		})
	}
}

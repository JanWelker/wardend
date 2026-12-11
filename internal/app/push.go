package app

import (
	"context"

	"github.com/JanWelker/wardend/internal/model"
)

// DevicePush is the device side of the mobile push relay (package push
// implements it). Every method is best-effort and never fails the calling
// request: errors are logged by the implementation. All of them are no-ops
// when push is not configured.
type DevicePush interface {
	// RegisterDevice registers a mobile device that has a push token with
	// the relay (generating and storing its push id first). Other device
	// types and devices without a token are ignored.
	RegisterDevice(ctx context.Context, dev *model.Device)
	// UnregisterDevice removes a device from the relay by its push id.
	UnregisterDevice(ctx context.Context, pushID string)
	// LogoutUser tells the user's mobile devices to log out without looking
	// at the devices table: used after the account (and with it every
	// device row) was deleted. Callers check beforehand that the user had
	// push devices.
	LogoutUser(ctx context.Context, userID string)
}

// NopPush is the DevicePush used while push is off.
type NopPush struct{}

// RegisterDevice does nothing.
func (NopPush) RegisterDevice(context.Context, *model.Device) {}

// UnregisterDevice does nothing.
func (NopPush) UnregisterDevice(context.Context, string) {}

// LogoutUser does nothing.
func (NopPush) LogoutUser(context.Context, string) {}

// PushDevices returns d.Push, or a no-op when push is not installed.
func (d *Deps) PushDevices() DevicePush {
	if d.Push == nil {
		return NopPush{}
	}
	return d.Push
}

// IsPushDevice reports whether the device type receives pushes through the
// relay (vaultwarden: Android and iOS only).
func IsPushDevice(deviceType int) bool {
	return deviceType == model.DeviceAndroid || deviceType == model.DeviceIOS
}

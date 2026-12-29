package devices

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/freifunkMUC/wg-access-server/internal/audit"
	"github.com/freifunkMUC/wg-access-server/internal/storage"
)

// accessCheckInterval is how often devices are checked for an expiry date that
// has passed. A var so tests can shorten it.
var accessCheckInterval = time.Minute

// resyncRetryDelay is how long a failed sync waits before it is tried again.
// A var so tests can shorten it.
var resyncRetryDelay = 5 * time.Second

// retryLogInterval is how often a failure that lasts is logged.
const retryLogInterval = time.Minute

// accessLoop takes the WireGuard peer away from devices whose access has run
// out. An expiry needs this pass: nothing is written when a date passes, so no
// storage event announces it, and a device would keep its peer until the next
// restart. A device that is disabled loses its peer right away through the
// update event - this pass only has to catch what it missed, which is why the
// interval can be this coarse.
func accessLoop(ctx context.Context, d *DeviceManager) {
	ticker := time.NewTicker(accessCheckInterval)
	defer ticker.Stop()
	for {
		removeBlockedPeers(ctx, d)
		select {
		case <-ctx.Done():
			logrus.Debug("stopping the device access check")
			return
		case <-ticker.C:
		}
	}
}

// removeBlockedPeers removes the peer of every device that may no longer
// connect. The peers are read only when there is a device to look for, so the
// usual pass - nothing expired, nothing disabled - costs one query.
func removeBlockedPeers(ctx context.Context, d *DeviceManager) {
	logrus.Debug("Device access check executing")

	devices, err := d.ListAllDevices()
	if err != nil {
		logrus.Warn(fmt.Errorf("failed to list devices - expired devices keep their access: %w", err))
		return
	}

	now := time.Now()
	blocked := map[string]*storage.Device{}
	for _, device := range devices {
		if !device.AccessAllowed(now) {
			blocked[device.PublicKey] = device
		}
	}
	if len(blocked) == 0 {
		return
	}

	peers, err := d.wg.ListPeers()
	if err != nil {
		logrus.Warn(fmt.Errorf("failed to list peers - expired devices keep their access: %w", err))
		return
	}

	// The rules are built from the devices that may connect, and no storage
	// event follows a date that passes: ask for them to be rebuilt.
	removed := false
	defer func() {
		if removed {
			d.Resync()
		}
	}()

	for _, peer := range peers {
		device, ok := blocked[peer.PublicKey.String()]
		if !ok {
			continue
		}

		logrus.Infof("Device '%s' of user '%s' may no longer connect - removing its peer", device.Name, device.Owner)
		if err := d.wg.RemovePeer(device.PublicKey); err != nil {
			logrus.Error(fmt.Errorf("failed to remove the peer of device %s/%s: %w", device.Owner, device.Name, err))
			continue
		}
		removed = true

		// An expiry that has passed is a change nobody asked for, so it is
		// recorded as one by the server itself. This is reached once per
		// device: the peer is gone afterwards, so the next pass finds nothing
		// to remove. A device that is disabled was recorded when the admin
		// disabled it and needs no second entry.
		if device.Expired(now) {
			audit.Log(ctx, audit.DeviceExpire, logrus.Fields{
				"device": device.Name,
				"owner":  device.Owner,
			})
		}
	}
}

// resyncLoop brings the interface back in line with storage whenever the
// backend says events may have been missed. See StartSync for why the changes
// are coalesced rather than counted.
func resyncLoop(ctx context.Context, d *DeviceManager, resync <-chan struct{}) {
	for {
		select {
		case <-ctx.Done():
			logrus.Debug("stopping the device resynchronization")
			return
		case <-resync:
			if err := d.sync(); err != nil {
				// Nothing announces the change a second time. Left at that, a
				// database that was away for a moment would leave the peer of
				// a deleted device, or of a replaced key, in place until
				// something else changes.
				d.retryLater(fmt.Errorf("device sync failed: %w", err))
			}
		}
	}
}

// retryState is what retryLater has to remember.
type retryState struct {
	// delay is resyncRetryDelay as it was when the manager was made.
	delay   time.Duration
	mu      sync.Mutex
	pending bool
	// logged is when a failure was last written to the log.
	logged time.Time
}

// retryLater asks for another sync a little later because one failed with
// cause. There is never more than one waiting: every reminder of the storage
// and every change runs a sync of its own, and if each that fails added a
// retry that fails and adds the next, they would pile up for as long as the
// cause lasts. The log gets the first failure, and then one a minute.
func (d *DeviceManager) retryLater(cause error) {
	d.retry.mu.Lock()
	defer d.retry.mu.Unlock()

	if now := time.Now(); d.retry.logged.IsZero() || now.Sub(d.retry.logged) >= retryLogInterval {
		d.retry.logged = now
		logrus.Error(fmt.Errorf("trying again every %s: %w", d.retry.delay, cause))
	}
	if d.retry.pending {
		return
	}
	d.retry.pending = true
	time.AfterFunc(d.retry.delay, func() {
		d.retry.mu.Lock()
		d.retry.pending = false
		d.retry.mu.Unlock()
		// after the end of the loop that reads it this does nothing
		d.Resync()
	})
}

// syncSucceeded makes the next failure one that is logged at once.
func (d *DeviceManager) syncSucceeded() {
	d.retry.mu.Lock()
	defer d.retry.mu.Unlock()
	if !d.retry.logged.IsZero() {
		d.retry.logged = time.Time{}
		logrus.Info("The devices are in sync with the storage again")
	}
}

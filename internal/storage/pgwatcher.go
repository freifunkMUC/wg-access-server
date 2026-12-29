package storage

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/freifunkMUC/pg-events/pkg/pgevents"
	"github.com/sirupsen/logrus"
)

// updateTriggerSuffix names the trigger that reports the updates that matter.
// pg-events installs its own trigger for inserts and deletes; this one sits
// next to it.
const updateTriggerSuffix = "_update_events"

// legacyRenameTriggerSuffix is what the same trigger was called while it only
// reported renames. It is dropped, so an upgraded database does not end up
// notifying twice per rename.
const legacyRenameTriggerSuffix = "_rename_events"

// setupTimeout bounds connecting to Postgres and installing the trigger. The
// storage backend is opened without a context of its own, and a database that
// does not answer should fail the start rather than hold it open forever.
const setupTimeout = 30 * time.Second

type PgWatcher struct {
	*pgevents.Listener
	// tables are the ones whose events mean that devices have to be read again
	tables map[string]bool
}

func NewPgWatcher(db *sql.DB, connectionString string, table string, usersTable string) (*PgWatcher, error) {
	logrus.Debug("creating postgres watcher")

	// The context is for getting started only: once the listener is open it
	// runs until it is closed, whatever becomes of this one.
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()

	listener, err := pgevents.OpenListener(ctx, connectionString)
	if err != nil {
		return nil, fmt.Errorf("failed to open pg listener: %w", err)
	}

	// Inserts and deletes are reported through pg-events. Without UPDATE in
	// its trigger, the metadata sync - one UPDATE per
	// active device every 30s on every replica - no longer broadcasts each
	// row to all replicas.
	//
	// Without the row: a notification reaches every connection that listens,
	// and Postgres applies no table privileges to it, so any user who may
	// connect to this database would otherwise read every device as it is
	// written - addresses, owner identities, pre-shared keys. The replicas
	// are told that something changed and read the devices themselves, as
	// the user this server connects as.
	if err := listener.AttachWithoutRow(ctx, table, pgevents.Insert, pgevents.Delete); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("failed to attach listener to table: %s: %w", table, err)
	}

	// Who is in which access policy is written when somebody signs in, and it
	// decides what their devices may reach. A replica that took no part in
	// that sign-in has to hear about it, or it would keep building the
	// firewall rules from what it knew before. Without the row, like the
	// devices: the reader looks the users up itself.
	if err := listener.AttachWithoutRow(ctx, usersTable, pgevents.Insert, pgevents.Update, pgevents.Delete); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("failed to attach listener to table: %s: %w", usersTable, err)
	}

	if err := attachUpdateTrigger(db, table); err != nil {
		_ = listener.Close()
		return nil, err
	}

	return &PgWatcher{
		Listener: listener,
		tables:   map[string]bool{table: true, usersTable: true},
	}, nil
}

// attachUpdateTrigger reports the updates that matter: a device that was
// renamed, one whose access changed, one whose routes changed, and one that
// was given new key material - the last of those decides which peer reaches
// the VPN, so a replica that misses it keeps the replaced key working.
// "AFTER UPDATE OF ..." fires only when a statement assigns one of those
// columns, so the metadata sync - which writes the traffic counters and the
// handshake time - stays silent. The trigger reuses the function and the
// channel pg-events set up, so the events arrive through the same listener.
//
// It is dropped and created again on every start, so an installation upgraded
// from a version whose trigger named fewer columns gets the new one.
func attachUpdateTrigger(db *sql.DB, table string) error {
	trigger := table + updateTriggerSuffix

	for _, name := range []string{trigger, table + legacyRenameTriggerSuffix} {
		if _, err := db.Exec(fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON %s", name, table)); err != nil {
			return fmt.Errorf("failed to drop the update trigger on %s: %w", table, err)
		}
	}
	statement := fmt.Sprintf(
		"CREATE TRIGGER %s AFTER UPDATE OF name, disabled, expires_at, routes, public_key, preshared_key "+
			"ON %s FOR EACH ROW EXECUTE FUNCTION %s('norow')",
		trigger, table, pgevents.NotifyFunction)
	if _, err := db.Exec(statement); err != nil {
		return fmt.Errorf("failed to create the update trigger on %s: %w", table, err)
	}

	return nil
}

// OnAdd, OnUpdate and OnDelete never report anything on Postgres. A
// notification is a hint that something changed, not a statement of what:
// whoever may connect to the database can send one on the channel, with any
// row they like, and table privileges do not apply to it. A device taken from
// a notification would be a WireGuard peer the database never stored. Every
// change is acted on by reading the devices from the database instead, see
// OnReconnect.
func (w *PgWatcher) OnAdd(cb Callback) {}

func (w *PgWatcher) OnUpdate(cb Callback) {}

func (w *PgWatcher) OnDelete(cb Callback) {}

// OnReconnect registers what reads everything again: after a reconnect that
// may have missed events, and for every event about the devices or the users.
// What an event says beyond naming its table is not looked at, and neither is
// a row it may carry - the triggers this version installs send none, and one
// that arrives anyway came from an older version's trigger or from somebody
// else. The callbacks are coalesced by whoever registers them, so a burst of
// events costs a few readings, not one per event.
func (w *PgWatcher) OnReconnect(cb func()) {
	w.Listener.OnReconnect(cb)

	w.OnEvent(func(event *pgevents.TableEvent) {
		if !w.tables[event.Table] {
			return
		}
		logrus.Debugf("a %s on %s was reported; resynchronizing devices", event.Action, event.Table)
		cb()
	})
}

func (w *PgWatcher) EmitAdd(device *Device) {
	// noop because we rely on postgres channels
}

func (w *PgWatcher) EmitUpdate(device *Device) {
	// noop because the database trigger tells every replica, including this one
}

func (w *PgWatcher) EmitDelete(device *Device) {
	// noop because we rely on postgres channels
}

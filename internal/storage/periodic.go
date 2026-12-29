package storage

import (
	"sync"
	"time"
)

// catchUpInterval is how often an SQL backend asks whoever listens for changes
// to read everything again. A var so the tests can shorten it.
//
// Events are how a change takes effect at once, and they can be missed: MySQL
// has none between replicas, a PostgreSQL listener behind a pooler in
// transaction mode hears nothing, a restore writes behind the triggers. Thirty
// seconds bounds how long a deleted device or a replaced key keeps working on
// a replica that missed it, and costs one read of the devices and users per
// replica - what a single event costs.
var catchUpInterval = 30 * time.Second

// catchUp remembers who wants to hear that changes may have been missed, and
// tells them now and then.
type catchUp struct {
	mu        sync.Mutex
	callbacks []func()
	stop      chan struct{}
}

func (c *catchUp) add(cb func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.callbacks = append(c.callbacks, cb)
}

// start begins the reminders. They end with stopReminders.
func (c *catchUp) start() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stop != nil {
		return
	}
	stop := make(chan struct{})
	c.stop = stop
	interval := catchUpInterval

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				c.mu.Lock()
				callbacks := append([]func(){}, c.callbacks...)
				c.mu.Unlock()
				for _, cb := range callbacks {
					cb()
				}
			}
		}
	}()
}

func (c *catchUp) stopReminders() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stop != nil {
		close(c.stop)
		c.stop = nil
	}
}

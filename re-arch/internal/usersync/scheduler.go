package usersync

import (
	"context"
	"log/slog"
	"time"
)

// Start launches the optional run-on-startup pass and the periodic ticker.
// It returns a stop function that halts the scheduler (in-flight runs finish or
// are canceled via the provided ctx). Interval 0 disables periodic syncing.
func (s *Syncer) Start(ctx context.Context) (stop func()) {
	if s.cfg.RunOnStartup {
		go s.RunOnce(ctx)
	}
	if s.cfg.IntervalSec <= 0 {
		slog.Info("user sync scheduler disabled (intervalSec=0)")
		return func() {}
	}
	interval := time.Duration(s.cfg.IntervalSec) * time.Second
	ticker := time.NewTicker(interval)
	done := make(chan struct{})
	go func() {
		slog.Info("user sync scheduler started", "interval", interval.String())
		for {
			select {
			case <-ticker.C:
				s.RunOnce(ctx)
			case <-done:
				ticker.Stop()
				return
			case <-ctx.Done():
				ticker.Stop()
				return
			}
		}
	}()
	return func() { close(done) }
}

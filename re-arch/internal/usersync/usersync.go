// Package usersync reconciles RADIUS auth data against Authentik group
// membership. It only removes data for users that have left all sync groups or
// vanished from Authentik; it never creates auth data. radacct (accounting
// history) is always preserved.
package usersync

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iedon/netpass/internal/authentik"
	"github.com/iedon/netpass/internal/config"
	"github.com/iedon/netpass/internal/db"
	"github.com/iedon/netpass/internal/db/dbgen"
)

var (
	// ErrEmptyRemote guards against wiping local data when Authentik returns no
	// members (likely an upstream problem, not a real mass removal).
	ErrEmptyRemote = errors.New("authentik returned no users; aborting to avoid mass deletion")
	// ErrTooManyDeletes is the circuit breaker for an abnormal deletion ratio.
	ErrTooManyDeletes = errors.New("delete ratio exceeds configured maximum; aborting")
)

// Result captures the outcome of a sync run for observability.
type Result struct {
	StartedAt   time.Time `json:"startedAt"`
	FinishedAt  time.Time `json:"finishedAt"`
	RemoteUsers int       `json:"remoteUsers"`
	LocalUsers  int       `json:"localUsers"`
	Deleted     int       `json:"deleted"`
	Skipped     bool      `json:"skipped"`
	Status      string    `json:"status"` // ok | skipped | error
	Error       string    `json:"error,omitempty"`
}

type Syncer struct {
	store   *db.Store
	ak      *authentik.Client
	cfg     config.Sync
	groups  []string
	running atomic.Bool

	mu   sync.RWMutex
	last Result
}

func New(store *db.Store, ak *authentik.Client, cfg config.Sync, syncGroups []string) *Syncer {
	return &Syncer{store: store, ak: ak, cfg: cfg, groups: syncGroups}
}

// Status returns the most recent run result.
func (s *Syncer) Status() Result {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.last
}

func (s *Syncer) setLast(r Result) {
	s.mu.Lock()
	s.last = r
	s.mu.Unlock()
}

// RunOnce executes a single reconciliation. Concurrent invocations are skipped
// (only one run at a time).
func (s *Syncer) RunOnce(ctx context.Context) Result {
	if !s.running.CompareAndSwap(false, true) {
		return Result{Skipped: true, Status: "skipped"}
	}
	defer s.running.Store(false)

	res := Result{StartedAt: time.Now()}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(s.cfg.LockTimeoutSec)*time.Second)
	defer cancel()

	if err := s.run(ctx, &res); err != nil {
		res.Status = "error"
		res.Error = err.Error()
		slog.Error("user sync failed", "err", err, "deleted", res.Deleted)
	} else {
		res.Status = "ok"
		slog.Info("user sync ok", "remote", res.RemoteUsers, "local", res.LocalUsers, "deleted", res.Deleted)
	}
	res.FinishedAt = time.Now()
	s.setLast(res)
	return res
}

func (s *Syncer) run(ctx context.Context, res *Result) error {
	// Remote set S: members of any sync group. Failure or emptiness aborts.
	remote, err := s.ak.UsernamesInGroups(ctx, s.groups)
	if err != nil {
		return err
	}
	res.RemoteUsers = len(remote)

	// Local set L: distinct usernames across auth tables.
	localList, err := s.store.ListAllRadiusUsernames(ctx)
	if err != nil {
		return err
	}
	res.LocalUsers = len(localList)

	if len(remote) == 0 && len(localList) > 0 {
		return ErrEmptyRemote
	}

	// To delete = L - S.
	toDelete := make([]string, 0)
	for _, u := range localList {
		if _, ok := remote[u]; !ok {
			toDelete = append(toDelete, u)
		}
	}
	if len(toDelete) == 0 {
		return nil
	}

	// Circuit breaker on abnormal deletion ratio.
	if len(localList) > 0 {
		ratio := float64(len(toDelete)) / float64(len(localList))
		if ratio > s.cfg.MaxDeleteRatio {
			slog.Warn("sync delete ratio exceeded", "ratio", ratio, "max", s.cfg.MaxDeleteRatio, "candidates", len(toDelete))
			return ErrTooManyDeletes
		}
	}

	for _, batch := range chunk(toDelete, s.cfg.BatchSize) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.deleteBatch(ctx, batch); err != nil {
			return err
		}
		res.Deleted += len(batch)
	}
	return nil
}

// deleteBatch removes auth data (radcheck/radreply/radusergroup) for the given
// usernames in one transaction. radacct is intentionally left untouched.
func (s *Syncer) deleteBatch(ctx context.Context, usernames []string) error {
	return s.store.InTx(ctx, func(q *dbgen.Queries) error {
		if err := q.DeleteRadcheckByUsernames(ctx, usernames); err != nil {
			return err
		}
		if err := q.DeleteRadreplyByUsernames(ctx, usernames); err != nil {
			return err
		}
		return q.DeleteRadusergroupByUsernames(ctx, usernames)
	})
}

func chunk(s []string, size int) [][]string {
	if size <= 0 {
		size = 500
	}
	var out [][]string
	for i := 0; i < len(s); i += size {
		end := i + size
		if end > len(s) {
			end = len(s)
		}
		out = append(out, s[i:end])
	}
	return out
}

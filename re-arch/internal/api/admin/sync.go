package admin

import (
	"context"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/iedon/netpass/internal/httputil"
	"github.com/iedon/netpass/internal/usersync"
)

// SyncHandler exposes manual trigger and status for the user-sync job.
type SyncHandler struct {
	syncer *usersync.Syncer
}

func NewSync(s *usersync.Syncer) *SyncHandler { return &SyncHandler{syncer: s} }

func (h *SyncHandler) Register(r chi.Router) {
	r.Post("/sync/run", h.run)
	r.Get("/sync/status", h.status)
}

func (h *SyncHandler) run(w http.ResponseWriter, r *http.Request) {
	// Run detached so the HTTP request lifecycle does not cancel the sync.
	go h.syncer.RunOnce(context.Background())
	httputil.OK(w, map[string]any{"triggered": true, "last": h.syncer.Status()})
}

func (h *SyncHandler) status(w http.ResponseWriter, r *http.Request) {
	httputil.OK(w, h.syncer.Status())
}

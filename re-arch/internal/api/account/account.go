// Package account implements the self-service personal center: viewing and
// setting the current user's unified network password (radcheck
// Cleartext-Password).
package account

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/iedon/netpass/internal/auth"
	"github.com/iedon/netpass/internal/config"
	"github.com/iedon/netpass/internal/db"
	"github.com/iedon/netpass/internal/db/dbgen"
	"github.com/iedon/netpass/internal/httputil"
)

type Handler struct {
	store *db.Store
	cfg   *config.Config
}

func New(store *db.Store, cfg *config.Config) *Handler {
	return &Handler{store: store, cfg: cfg}
}

// Register mounts account routes. GET is allowed for any authenticated user;
// PUT requires write capability.
func (h *Handler) Register(r chi.Router, authn *auth.Authenticator) {
	r.Get("/account/password", h.getPassword)
	r.With(authn.RequireWrite).Put("/account/password", h.putPassword)
}

type passwordRules struct {
	MinLength     int  `json:"minLength"`
	RequireLower  bool `json:"requireLower"`
	RequireUpper  bool `json:"requireUpper"`
	RequireDigit  bool `json:"requireDigit"`
	RequireSymbol bool `json:"requireSymbol"`
}

type passwordResponse struct {
	Password string        `json:"password"`
	HasPassword bool        `json:"hasPassword"`
	CanWrite bool          `json:"canWrite"`
	Rules    passwordRules `json:"rules"`
}

func (h *Handler) rules() passwordRules {
	p := h.cfg.Password
	return passwordRules{p.MinLength, p.RequireLower, p.RequireUpper, p.RequireDigit, p.RequireSymbol}
}

func (h *Handler) getPassword(w http.ResponseWriter, r *http.Request) {
	s, _ := auth.FromContext(r.Context())
	row, err := h.store.GetUserPassword(r.Context(), dbgen.GetUserPasswordParams{
		Username:  s.Username,
		Attribute: h.cfg.Password.Attribute,
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		httputil.OK(w, passwordResponse{Password: "", HasPassword: false, CanWrite: s.CanWrite, Rules: h.rules()})
	case err != nil:
		httputil.Fail(w, r, httputil.Internal())
	default:
		httputil.OK(w, passwordResponse{Password: row.Value, HasPassword: row.Value != "", CanWrite: s.CanWrite, Rules: h.rules()})
	}
}

type putPasswordRequest struct {
	Password string `json:"password"`
}

func (h *Handler) putPassword(w http.ResponseWriter, r *http.Request) {
	s, _ := auth.FromContext(r.Context())

	var req putPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httputil.Fail(w, r, httputil.Validation(map[string]string{"password": "invalid body"}))
		return
	}

	// Empty password clears all radcheck rows for this user.
	if req.Password == "" {
		if err := h.store.ClearUserRadcheck(r.Context(), s.Username); err != nil {
			httputil.Fail(w, r, httputil.Internal())
			return
		}
		httputil.OK(w, map[string]string{"status": "cleared"})
		return
	}

	if !validatePassword(h.cfg.Password, req.Password) {
		httputil.Fail(w, r, httputil.Validation(map[string]string{"password": "too_weak"}).WithMsgKey("password.too_weak"))
		return
	}

	err := h.store.InTx(r.Context(), func(q *dbgen.Queries) error {
		if err := q.DeleteUserPassword(r.Context(), dbgen.DeleteUserPasswordParams{
			Username:  s.Username,
			Attribute: h.cfg.Password.Attribute,
		}); err != nil {
			return err
		}
		return q.InsertUserPassword(r.Context(), dbgen.InsertUserPasswordParams{
			Username:  s.Username,
			Attribute: h.cfg.Password.Attribute,
			Op:        h.cfg.Password.Op,
			Value:     req.Password,
		})
	})
	if err != nil {
		httputil.Fail(w, r, httputil.Internal())
		return
	}
	httputil.OK(w, map[string]string{"status": "updated"})
}

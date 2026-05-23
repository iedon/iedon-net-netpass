package auth

import (
	"context"
	"net/http"

	"github.com/iedon/netpass/internal/httputil"
)

type ctxKey int

const sessionKey ctxKey = iota

// FromContext returns the authenticated session, if any.
func FromContext(ctx context.Context) (*Session, bool) {
	s, ok := ctx.Value(sessionKey).(*Session)
	return s, ok
}

// RequireSession authenticates the request, performing silent refresh when due.
// On missing/expired session it responds 401.
func (a *Authenticator) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, err := a.sessions.read(r)
		if err != nil || s.Expired() {
			a.sessions.clear(w)
			httputil.Fail(w, r, httputil.Unauthenticated())
			return
		}
		if s.NeedsRefresh() {
			if refreshed, rerr := a.refresh(r.Context(), s); rerr == nil {
				if werr := a.sessions.write(w, refreshed); werr == nil {
					s = refreshed
				}
			}
		}
		ctx := context.WithValue(r.Context(), sessionKey, s)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireAdmin enforces the admin role. Must run after RequireSession.
func (a *Authenticator) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := FromContext(r.Context())
		if !ok || !s.IsAdmin() {
			httputil.Fail(w, r, httputil.Forbidden())
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireWrite enforces password-write capability. Must run after RequireSession.
func (a *Authenticator) RequireWrite(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s, ok := FromContext(r.Context())
		if !ok || !s.CanWrite {
			httputil.Fail(w, r, httputil.Forbidden())
			return
		}
		next.ServeHTTP(w, r)
	})
}

// MeResponse is the public shape of the current session.
type MeResponse struct {
	Username    string   `json:"username"`
	DisplayName string   `json:"displayName"`
	Email       string   `json:"email"`
	Groups      []string `json:"groups"`
	Role        Role     `json:"role"`
	CanWrite    bool     `json:"canWrite"`
}

// Me returns the current session (requires RequireSession upstream).
func (a *Authenticator) Me(w http.ResponseWriter, r *http.Request) {
	s, ok := FromContext(r.Context())
	if !ok {
		httputil.Fail(w, r, httputil.Unauthenticated())
		return
	}
	httputil.OK(w, MeResponse{
		Username:    s.Username,
		DisplayName: s.DisplayName,
		Email:       s.Email,
		Groups:      s.Groups,
		Role:        s.Role,
		CanWrite:    s.CanWrite,
	})
}

package auth

import (
	"crypto/sha256"
	"net/http"
	"time"

	"github.com/gorilla/securecookie"

	"github.com/iedon/netpass/internal/config"
)

type Role string

const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"
)

// Session is the encrypted-cookie payload for an authenticated user.
type Session struct {
	Username     string    `json:"username"`
	DisplayName  string    `json:"displayName"`
	Email        string    `json:"email"`
	Groups       []string  `json:"groups"`
	Role         Role      `json:"role"`
	CanWrite     bool      `json:"canWrite"`
	IssuedAt     time.Time `json:"issuedAt"`
	ExpiresAt    time.Time `json:"expiresAt"`
	RefreshAt    time.Time `json:"refreshAt"`
	RefreshToken string    `json:"refreshToken,omitempty"`
}

func (s *Session) Expired() bool      { return time.Now().After(s.ExpiresAt) }
func (s *Session) NeedsRefresh() bool { return time.Now().After(s.RefreshAt) }
func (s *Session) IsAdmin() bool      { return s.Role == RoleAdmin }

// txState is the short-lived state carried across the OIDC redirect.
type txState struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	ReturnTo string `json:"returnTo"`
}

const txCookieName = "netpass_oidc_tx"

// sessionManager encodes/decodes the session and tx cookies via securecookie.
type sessionManager struct {
	cfg    config.Session
	sc     *securecookie.SecureCookie
	secure bool
}

func newSessionManager(cfg config.Session) *sessionManager {
	hashKey := derive(cfg.Secret, "hash")
	blockKey := derive(cfg.Secret, "block") // 32 bytes -> AES-256
	sc := securecookie.New(hashKey, blockKey)
	sc.MaxAge(cfg.TTLSec)
	return &sessionManager{cfg: cfg, sc: sc, secure: cfg.Secure}
}

func derive(secret, label string) []byte {
	sum := sha256.Sum256([]byte(label + ":" + secret))
	return sum[:]
}

func (m *sessionManager) sameSite() http.SameSite {
	switch m.cfg.SameSite {
	case "Strict":
		return http.SameSiteStrictMode
	case "None":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteLaxMode
	}
}

func (m *sessionManager) write(w http.ResponseWriter, s *Session) error {
	enc, err := m.sc.Encode(m.cfg.CookieName, s)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     m.cfg.CookieName,
		Value:    enc,
		Path:     m.cfg.Path,
		MaxAge:   m.cfg.TTLSec,
		Secure:   m.secure,
		HttpOnly: m.cfg.HTTPOnly,
		SameSite: m.sameSite(),
	})
	return nil
}

func (m *sessionManager) read(r *http.Request) (*Session, error) {
	c, err := r.Cookie(m.cfg.CookieName)
	if err != nil {
		return nil, err
	}
	var s Session
	if err := m.sc.Decode(m.cfg.CookieName, c.Value, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (m *sessionManager) clear(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     m.cfg.CookieName,
		Value:    "",
		Path:     m.cfg.Path,
		MaxAge:   -1,
		Secure:   m.secure,
		HttpOnly: m.cfg.HTTPOnly,
		SameSite: m.sameSite(),
	})
}

func (m *sessionManager) writeTx(w http.ResponseWriter, t *txState) error {
	enc, err := m.sc.Encode(txCookieName, t)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     txCookieName,
		Value:    enc,
		Path:     "/",
		MaxAge:   600,
		Secure:   m.secure,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (m *sessionManager) readTx(r *http.Request) (*txState, error) {
	c, err := r.Cookie(txCookieName)
	if err != nil {
		return nil, err
	}
	var t txState
	if err := m.sc.Decode(txCookieName, c.Value, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (m *sessionManager) clearTx(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: txCookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: m.secure, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
}

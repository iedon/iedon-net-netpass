package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/iedon/netpass/internal/authentik"
	"github.com/iedon/netpass/internal/config"
)

// Authenticator wires OIDC login, session management and role resolution.
type Authenticator struct {
	cfg      *config.Config
	provider *oidc.Provider
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	sessions *sessionManager
	ak       *authentik.Client
}

func NewAuthenticator(ctx context.Context, cfg *config.Config, ak *authentik.Client) (*Authenticator, error) {
	// The issuer must match exactly what the provider returns in discovery
	// (Authentik includes a trailing slash), so pass it verbatim.
	provider, err := oidc.NewProvider(ctx, cfg.OIDC.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	oauthCfg := &oauth2.Config{
		ClientID:     cfg.OIDC.ClientID,
		ClientSecret: cfg.OIDC.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  strings.TrimRight(cfg.Server.BaseURL, "/") + cfg.OIDC.RedirectPath,
		Scopes:       cfg.OIDC.Scopes,
	}
	return &Authenticator{
		cfg:      cfg,
		provider: provider,
		oauth:    oauthCfg,
		verifier: provider.Verifier(&oidc.Config{ClientID: cfg.OIDC.ClientID}),
		sessions: newSessionManager(cfg.Session),
		ak:       ak,
	}, nil
}

func randString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Login starts the OIDC authorization-code flow with PKCE.
func (a *Authenticator) Login(w http.ResponseWriter, r *http.Request) {
	verifier := oauth2.GenerateVerifier()
	tx := &txState{
		State:    randString(24),
		Nonce:    randString(24),
		Verifier: verifier,
		ReturnTo: sanitizeReturnTo(r.URL.Query().Get("returnTo")),
	}
	if err := a.sessions.writeTx(w, tx); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	url := a.oauth.AuthCodeURL(tx.State,
		oidc.Nonce(tx.Nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	http.Redirect(w, r, url, http.StatusFound)
}

// Callback completes the flow: validates state/nonce, exchanges the code,
// resolves groups, and establishes the session cookie.
func (a *Authenticator) Callback(w http.ResponseWriter, r *http.Request) {
	tx, err := a.sessions.readTx(r)
	a.sessions.clearTx(w)
	if err != nil {
		http.Error(w, "login session expired, please retry", http.StatusBadRequest)
		return
	}
	if r.URL.Query().Get("state") != tx.State {
		http.Error(w, "state mismatch", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	token, err := a.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(tx.Verifier))
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	rawID, ok := token.Extra("id_token").(string)
	if !ok {
		http.Error(w, "no id_token in response", http.StatusBadGateway)
		return
	}
	idToken, err := a.verifier.Verify(ctx, rawID)
	if err != nil {
		http.Error(w, "id_token verification failed", http.StatusBadGateway)
		return
	}
	if idToken.Nonce != tx.Nonce {
		http.Error(w, "nonce mismatch", http.StatusBadRequest)
		return
	}

	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "claim parse failed", http.StatusBadGateway)
		return
	}
	username := claimString(claims, a.cfg.OIDC.UsernameClaim)
	if username == "" {
		http.Error(w, "missing username claim", http.StatusBadGateway)
		return
	}

	sess, err := a.buildSession(ctx, username,
		claimString(claims, a.cfg.OIDC.DisplayNameClaim),
		claimString(claims, a.cfg.OIDC.EmailClaim),
		token.RefreshToken)
	if err != nil {
		http.Error(w, "failed to resolve user groups", http.StatusBadGateway)
		return
	}
	if err := a.sessions.write(w, sess); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	dest := tx.ReturnTo
	if dest == "" {
		if sess.IsAdmin() {
			dest = "/dashboard"
		} else {
			dest = "/account"
		}
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

// Logout clears the session cookie.
func (a *Authenticator) Logout(w http.ResponseWriter, r *http.Request) {
	a.sessions.clear(w)
	http.Redirect(w, r, "/", http.StatusFound)
}

// buildSession resolves groups from Authentik and derives role/canWrite.
func (a *Authenticator) buildSession(ctx context.Context, username, name, email, refreshToken string) (*Session, error) {
	groups, err := a.ak.UserGroups(ctx, username)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	role := RoleUser
	if a.cfg.IsAdminGroup(groups) {
		role = RoleAdmin
	}
	return &Session{
		Username:     username,
		DisplayName:  name,
		Email:        email,
		Groups:       groups,
		Role:         role,
		CanWrite:     role == RoleAdmin || a.cfg.CanWriteGroup(groups),
		IssuedAt:     now,
		ExpiresAt:    now.Add(time.Duration(a.cfg.Session.TTLSec) * time.Second),
		RefreshAt:    now.Add(time.Duration(a.cfg.Session.RefreshIntervalSec) * time.Second),
		RefreshToken: refreshToken,
	}, nil
}

// refresh re-resolves the user's groups (picking up group changes) and extends
// the session window. It reuses the refresh token if present.
func (a *Authenticator) refresh(ctx context.Context, s *Session) (*Session, error) {
	refreshTok := s.RefreshToken
	if refreshTok != "" {
		ts := a.oauth.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshTok})
		if tok, err := ts.Token(); err == nil {
			refreshTok = tok.RefreshToken
		}
	}
	return a.buildSession(ctx, s.Username, s.DisplayName, s.Email, refreshTok)
}

func claimString(claims map[string]any, key string) string {
	if v, ok := claims[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// sanitizeReturnTo only permits same-site absolute paths to avoid open redirects.
func sanitizeReturnTo(p string) string {
	if strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") {
		return p
	}
	return ""
}

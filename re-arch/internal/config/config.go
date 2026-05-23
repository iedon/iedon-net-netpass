// Package config loads and validates the central config.json. The loaded
// Config is treated as read-only and injected into the rest of the system.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type Config struct {
	Server    Server    `json:"server"`
	Branding  Branding  `json:"branding"`
	Database  Database  `json:"database"`
	OIDC      OIDC      `json:"oidc"`
	Session   Session   `json:"session"`
	Authz     Authz     `json:"authz"`
	Authentik Authentik `json:"authentik"`
	Sync      Sync      `json:"sync"`
	Password  Password  `json:"password"`
	Log       Log       `json:"log"`
}

type Server struct {
	Listen             string `json:"listen"`
	UnixSocket         string `json:"unixSocket"`
	BaseURL            string `json:"baseURL"`
	TLS                TLS    `json:"tls"`
	TrustedProxyHeader string `json:"trustedProxyHeader"`
	// WebRoot is the directory of the built frontend (Vite dist). When set, the
	// server hosts it with SPA history fallback. Empty disables static serving.
	WebRoot            string `json:"webRoot"`
	ShutdownTimeoutSec int    `json:"shutdownTimeoutSec"`
}

type TLS struct {
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

type Branding struct {
	NetworkName      string   `json:"networkName"`
	FooterText       string   `json:"footerText"`
	DefaultLocale    string   `json:"defaultLocale"`
	SupportedLocales []string `json:"supportedLocales"`
}

type Database struct {
	DSN                string `json:"dsn"`
	MaxOpenConns       int    `json:"maxOpenConns"`
	MaxIdleConns       int    `json:"maxIdleConns"`
	ConnMaxLifetimeSec int    `json:"connMaxLifetimeSec"`
	ConnMaxIdleTimeSec int    `json:"connMaxIdleTimeSec"`
}

type OIDC struct {
	Issuer          string   `json:"issuer"`
	ClientID        string   `json:"clientID"`
	ClientSecret    string   `json:"clientSecret"`
	RedirectPath    string   `json:"redirectPath"`
	Scopes          []string `json:"scopes"`
	UsernameClaim   string   `json:"usernameClaim"`
	DisplayNameClaim string  `json:"displayNameClaim"`
	EmailClaim      string   `json:"emailClaim"`
}

type Session struct {
	CookieName         string `json:"cookieName"`
	Secret             string `json:"secret"`
	Secure             bool   `json:"secure"`
	HTTPOnly           bool   `json:"httpOnly"`
	SameSite           string `json:"sameSite"`
	Path               string `json:"path"`
	TTLSec             int    `json:"ttlSec"`
	RefreshIntervalSec int    `json:"refreshIntervalSec"`
}

type Authz struct {
	AdminGroups []string `json:"adminGroups"`
	UserGroups  []string `json:"userGroups"`
}

type Authentik struct {
	BasePath          string   `json:"basePath"`
	Token             string   `json:"token"`
	SyncGroups        []string `json:"syncGroups"`
	PageSize          int      `json:"pageSize"`
	RequestTimeoutSec int      `json:"requestTimeoutSec"`
}

type Sync struct {
	IntervalSec    int     `json:"intervalSec"`
	RunOnStartup   bool    `json:"runOnStartup"`
	BatchSize      int     `json:"batchSize"`
	LockTimeoutSec int     `json:"lockTimeoutSec"`
	MaxDeleteRatio float64 `json:"maxDeleteRatio"`
}

type Password struct {
	MinLength     int    `json:"minLength"`
	RequireLower  bool   `json:"requireLower"`
	RequireUpper  bool   `json:"requireUpper"`
	RequireDigit  bool   `json:"requireDigit"`
	RequireSymbol bool   `json:"requireSymbol"`
	Attribute     string `json:"attribute"`
	Op            string `json:"op"`
}

type Log struct {
	Level  string `json:"level"`
	Format string `json:"format"`
}

// Load reads, defaults and validates config.json at path.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	if c.Server.ShutdownTimeoutSec == 0 {
		c.Server.ShutdownTimeoutSec = 15
	}
	if c.Server.TrustedProxyHeader == "" {
		c.Server.TrustedProxyHeader = "X-Forwarded-For"
	}
	if c.Branding.DefaultLocale == "" {
		c.Branding.DefaultLocale = "en-US"
	}
	if len(c.Branding.SupportedLocales) == 0 {
		c.Branding.SupportedLocales = []string{"en-US"}
	}
	if c.Database.MaxOpenConns == 0 {
		c.Database.MaxOpenConns = 25
	}
	if c.Database.MaxIdleConns == 0 {
		c.Database.MaxIdleConns = 10
	}
	if c.Database.ConnMaxLifetimeSec == 0 {
		c.Database.ConnMaxLifetimeSec = 1800
	}
	if c.Database.ConnMaxIdleTimeSec == 0 {
		c.Database.ConnMaxIdleTimeSec = 300
	}
	if c.OIDC.RedirectPath == "" {
		c.OIDC.RedirectPath = "/auth/callback"
	}
	if len(c.OIDC.Scopes) == 0 {
		c.OIDC.Scopes = []string{"openid", "profile", "email"}
	}
	if c.OIDC.UsernameClaim == "" {
		c.OIDC.UsernameClaim = "preferred_username"
	}
	if c.OIDC.DisplayNameClaim == "" {
		c.OIDC.DisplayNameClaim = "name"
	}
	if c.OIDC.EmailClaim == "" {
		c.OIDC.EmailClaim = "email"
	}
	if c.Session.CookieName == "" {
		c.Session.CookieName = "netpass_session"
	}
	if c.Session.SameSite == "" {
		c.Session.SameSite = "Lax"
	}
	if c.Session.Path == "" {
		c.Session.Path = "/"
	}
	if c.Session.TTLSec == 0 {
		c.Session.TTLSec = 86400
	}
	if c.Session.RefreshIntervalSec == 0 {
		c.Session.RefreshIntervalSec = 900
	}
	if c.Authentik.PageSize == 0 {
		c.Authentik.PageSize = 100
	}
	if c.Authentik.RequestTimeoutSec == 0 {
		c.Authentik.RequestTimeoutSec = 30
	}
	if c.Sync.BatchSize == 0 {
		c.Sync.BatchSize = 500
	}
	if c.Sync.LockTimeoutSec == 0 {
		c.Sync.LockTimeoutSec = 600
	}
	if c.Sync.MaxDeleteRatio == 0 {
		c.Sync.MaxDeleteRatio = 0.5
	}
	if c.Password.MinLength == 0 {
		c.Password.MinLength = 6
	}
	if c.Password.Attribute == "" {
		c.Password.Attribute = "Cleartext-Password"
	}
	if c.Password.Op == "" {
		c.Password.Op = ":="
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Log.Format == "" {
		c.Log.Format = "json"
	}
}

// Validate performs structural validation. Network-dependent checks (DB ping,
// OIDC discovery, Authentik reachability) are done by their owning packages at
// startup, not here.
func (c *Config) Validate() error {
	var errs []string

	if c.Server.Listen == "" && c.Server.UnixSocket == "" {
		errs = append(errs, "server: one of listen/unixSocket required")
	}
	if c.Server.BaseURL == "" {
		errs = append(errs, "server.baseURL is required")
	}
	if (c.Server.TLS.CertFile == "") != (c.Server.TLS.KeyFile == "") {
		errs = append(errs, "server.tls: certFile and keyFile must both be set or both empty")
	}
	if c.Server.TLS.CertFile != "" {
		if !fileReadable(c.Server.TLS.CertFile) {
			errs = append(errs, "server.tls.certFile not readable")
		}
		if !fileReadable(c.Server.TLS.KeyFile) {
			errs = append(errs, "server.tls.keyFile not readable")
		}
	}
	if c.Server.WebRoot != "" && !dirExists(c.Server.WebRoot) {
		errs = append(errs, "server.webRoot is not an existing directory: "+c.Server.WebRoot)
	}

	if c.Database.DSN == "" {
		errs = append(errs, "database.dsn is required")
	}

	if c.OIDC.Issuer == "" {
		errs = append(errs, "oidc.issuer is required")
	}
	if c.OIDC.ClientID == "" {
		errs = append(errs, "oidc.clientID is required")
	}
	if c.OIDC.ClientSecret == "" {
		errs = append(errs, "oidc.clientSecret is required")
	}

	if len([]byte(c.Session.Secret)) < 32 {
		errs = append(errs, "session.secret must be at least 32 bytes")
	}
	switch c.Session.SameSite {
	case "Lax", "Strict", "None":
	default:
		errs = append(errs, "session.sameSite must be Lax|Strict|None")
	}

	if c.Authentik.BasePath == "" {
		errs = append(errs, "authentik.basePath is required")
	}
	if c.Authentik.Token == "" {
		errs = append(errs, "authentik.token is required")
	}

	if c.Sync.IntervalSec < 0 {
		errs = append(errs, "sync.intervalSec must be >= 0")
	}
	if c.Sync.MaxDeleteRatio <= 0 || c.Sync.MaxDeleteRatio > 1 {
		errs = append(errs, "sync.maxDeleteRatio must be in (0,1]")
	}
	if c.Password.MinLength < 1 {
		errs = append(errs, "password.minLength must be >= 1")
	}

	if len(errs) > 0 {
		return fmt.Errorf("invalid config:\n  - %s", strings.Join(errs, "\n  - "))
	}
	return nil
}

func fileReadable(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func dirExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// IsAdminGroup reports whether any of the user's groups is an admin group.
func (c *Config) IsAdminGroup(groups []string) bool {
	return intersects(groups, c.Authz.AdminGroups)
}

// CanWriteGroup reports whether the groups grant password-write capability.
func (c *Config) CanWriteGroup(groups []string) bool {
	return intersects(groups, c.Authz.UserGroups)
}

func intersects(a, b []string) bool {
	set := make(map[string]struct{}, len(b))
	for _, x := range b {
		set[x] = struct{}{}
	}
	for _, x := range a {
		if _, ok := set[x]; ok {
			return true
		}
	}
	return false
}

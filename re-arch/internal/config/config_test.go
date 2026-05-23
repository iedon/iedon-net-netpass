package config

import (
	"os"
	"path/filepath"
	"testing"
)

func validConfig() Config {
	return Config{
		Server:    Server{Listen: "0.0.0.0:8080", BaseURL: "http://x"},
		Database:  Database{DSN: "u:p@tcp(h:3306)/db"},
		OIDC:      OIDC{Issuer: "https://i/", ClientID: "c", ClientSecret: "s"},
		Session:   Session{Secret: "0123456789012345678901234567890123", SameSite: "Lax"},
		Authentik: Authentik{BasePath: "https://a/api/v3", Token: "t"},
		Sync:      Sync{MaxDeleteRatio: 0.5},
		Password:  Password{MinLength: 6},
	}
}

func TestValidate_OK(t *testing.T) {
	c := validConfig()
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid, got: %v", err)
	}
}

func TestValidate_Failures(t *testing.T) {
	cases := map[string]func(*Config){
		"no listen/socket": func(c *Config) { c.Server.Listen = "" },
		"no baseURL":       func(c *Config) { c.Server.BaseURL = "" },
		"no dsn":           func(c *Config) { c.Database.DSN = "" },
		"no issuer":        func(c *Config) { c.OIDC.Issuer = "" },
		"short secret":     func(c *Config) { c.Session.Secret = "tooshort" },
		"bad samesite":     func(c *Config) { c.Session.SameSite = "Bogus" },
		"no authentik tok": func(c *Config) { c.Authentik.Token = "" },
		"bad ratio":        func(c *Config) { c.Sync.MaxDeleteRatio = 2 },
		"neg interval":     func(c *Config) { c.Sync.IntervalSec = -1 },
		"zero minlen":      func(c *Config) { c.Password.MinLength = 0 },
		"tls one side":     func(c *Config) { c.Server.TLS.CertFile = "x" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := validConfig()
			mutate(&c)
			if err := c.Validate(); err == nil {
				t.Fatalf("expected error for %q, got nil", name)
			}
		})
	}
}

func TestLoad_DefaultsAndParse(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	content := `{
		"server": {"listen": "0.0.0.0:8080", "baseURL": "http://x"},
		"database": {"dsn": "u:p@tcp(h:3306)/db"},
		"oidc": {"issuer": "https://i/", "clientID": "c", "clientSecret": "s"},
		"session": {"secret": "0123456789012345678901234567890123"},
		"authz": {"adminGroups": ["A"], "userGroups": ["Wi-Fi Users"]},
		"authentik": {"basePath": "https://a/api/v3", "token": "t"}
	}`
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if c.Session.SameSite != "Lax" {
		t.Errorf("default sameSite = %q, want Lax", c.Session.SameSite)
	}
	if c.Password.MinLength != 6 {
		t.Errorf("default minLength = %d, want 6", c.Password.MinLength)
	}
	if c.OIDC.UsernameClaim != "preferred_username" {
		t.Errorf("default usernameClaim = %q", c.OIDC.UsernameClaim)
	}
	if c.Sync.MaxDeleteRatio != 0.5 {
		t.Errorf("default maxDeleteRatio = %v", c.Sync.MaxDeleteRatio)
	}
	if !c.IsAdminGroup([]string{"A"}) || c.IsAdminGroup([]string{"B"}) {
		t.Error("IsAdminGroup logic wrong")
	}
	if !c.CanWriteGroup([]string{"Wi-Fi Users"}) {
		t.Error("CanWriteGroup logic wrong")
	}
}

func TestLoad_UnknownFieldRejected(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(`{"bogusKey": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("expected error for unknown field, got nil")
	}
}

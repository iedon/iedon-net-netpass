package account

import (
	"testing"

	"github.com/iedon/netpass/internal/config"
)

func TestValidatePassword(t *testing.T) {
	p := config.Password{MinLength: 6, RequireLower: true, RequireUpper: true, RequireDigit: true}
	cases := map[string]struct {
		pw   string
		want bool
	}{
		"valid":      {"Abc123", true},
		"too short":  {"Ab1", false},
		"no upper":   {"abc123", false},
		"no lower":   {"ABC123", false},
		"no digit":   {"Abcdef", false},
		"long valid": {"SuperSecret9", true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := validatePassword(p, c.pw); got != c.want {
				t.Errorf("validatePassword(%q) = %v, want %v", c.pw, got, c.want)
			}
		})
	}

	t.Run("symbol required", func(t *testing.T) {
		ps := config.Password{MinLength: 6, RequireSymbol: true}
		if validatePassword(ps, "abcdef") {
			t.Error("expected symbol requirement to fail")
		}
		if !validatePassword(ps, "abcde!") {
			t.Error("expected symbol password to pass")
		}
	})
}

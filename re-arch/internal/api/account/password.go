package account

import (
	"unicode"

	"github.com/iedon/netpass/internal/config"
)

// validatePassword checks pw against the configured policy. It returns a map of
// field->messageKey violations; empty means valid. The caller localizes keys.
func validatePassword(p config.Password, pw string) bool {
	if len([]rune(pw)) < p.MinLength {
		return false
	}
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	for _, r := range pw {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			hasSymbol = true
		}
	}
	if p.RequireLower && !hasLower {
		return false
	}
	if p.RequireUpper && !hasUpper {
		return false
	}
	if p.RequireDigit && !hasDigit {
		return false
	}
	if p.RequireSymbol && !hasSymbol {
		return false
	}
	return true
}

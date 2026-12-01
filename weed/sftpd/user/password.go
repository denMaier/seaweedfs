package user

import (
	"crypto/subtle"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// isBcryptHash reports whether stored looks like a bcrypt hash
// ($2a$, $2b$ or $2y$, as written by htpasswd -B or mkpasswd -m bcrypt).
func isBcryptHash(stored string) bool {
	return len(stored) == 60 &&
		(strings.HasPrefix(stored, "$2a$") || strings.HasPrefix(stored, "$2b$") || strings.HasPrefix(stored, "$2y$"))
}

// CheckPassword reports whether supplied matches the stored password.
// stored is either a bcrypt hash or, for backward compatibility, plaintext.
func CheckPassword(stored string, supplied []byte) bool {
	// An empty stored or supplied password is never a match: a public-key-only
	// user has no password, and equal-length zero slices would otherwise compare equal.
	if len(stored) == 0 || len(supplied) == 0 {
		return false
	}
	if isBcryptHash(stored) {
		return bcrypt.CompareHashAndPassword([]byte(stored), supplied) == nil
	}
	return subtle.ConstantTimeCompare([]byte(stored), supplied) == 1
}

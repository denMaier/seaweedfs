package user

import (
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestCheckPasswordBcrypt(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	stored := string(hash)
	if !isBcryptHash(stored) {
		t.Fatalf("%q not recognised as bcrypt", stored)
	}
	if !CheckPassword(stored, []byte("s3cret")) {
		t.Error("correct password rejected")
	}
	if CheckPassword(stored, []byte("wrong")) {
		t.Error("wrong password accepted")
	}
	// the hash itself must not work as a password
	if CheckPassword(stored, []byte(stored)) {
		t.Error("hash accepted as its own password")
	}
	// htpasswd -B writes $2y$
	y := "$2y$" + stored[4:]
	if !CheckPassword(y, []byte("s3cret")) {
		t.Error("$2y$ variant rejected")
	}
}

func TestCheckPasswordPlaintextStillWorks(t *testing.T) {
	if !CheckPassword("plain", []byte("plain")) {
		t.Error("plaintext password rejected")
	}
	// a plaintext password that merely starts like a bcrypt hash is compared as plaintext
	if !CheckPassword("$2b$short", []byte("$2b$short")) {
		t.Error("short $2b$ plaintext rejected")
	}
	if CheckPassword("", []byte("")) || CheckPassword("x", nil) {
		t.Error("empty password accepted")
	}
}

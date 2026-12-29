package authconfig

import (
	"sync"

	"golang.org/x/crypto/bcrypt"
)

// generatedEntries are the entries the server hashes itself at every start,
// from a password the configuration gives in plain: the admin's. Such an
// entry is a different string after every restart, and on every replica,
// although nobody changed the configuration.
var generatedEntries = struct {
	mu sync.Mutex
	// passwords holds the plain password by the entry made from it.
	passwords map[string]string
	// same remembers the last answer per entry, so that the comparison
	// costs one hash per password change and not one per sign-in.
	same map[string]comparedEntry
}{passwords: map[string]string{}, same: map[string]comparedEntry{}}

type comparedEntry struct {
	from string
	same bool
}

// RememberGeneratedEntry tells SameEntry that entry was hashed from password
// by the server itself.
func RememberGeneratedEntry(entry string, password string) {
	generatedEntries.mu.Lock()
	defer generatedEntries.mu.Unlock()
	generatedEntries.passwords[entry] = password
}

// SameEntry says whether from, the configured entry a user set their own
// password against, still is the configured entry. For an entry written in
// the configuration that is the same string. For a generated one it is the
// same configured password: from is then the hash an earlier start, or
// another replica, made of it.
func SameEntry(from string, entry string) bool {
	if from == entry {
		return true
	}
	if from == "" {
		return false
	}

	generatedEntries.mu.Lock()
	defer generatedEntries.mu.Unlock()
	password, generated := generatedEntries.passwords[entry]
	if !generated {
		return false
	}
	if last, found := generatedEntries.same[entry]; found && last.from == from {
		return last.same
	}
	same := bcrypt.CompareHashAndPassword([]byte(from), []byte(password)) == nil
	generatedEntries.same[entry] = comparedEntry{from: from, same: same}
	return same
}

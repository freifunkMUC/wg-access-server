package storage

import (
	"strings"
	"unicode/utf8"
)

// ValidText returns text as valid UTF-8, with a replacement character where
// it was not. The API refuses to send a string that is not: one such value
// in one row makes the whole list it is part of unreadable.
func ValidText(text string) string {
	return strings.ToValidUTF8(text, string(utf8.RuneError))
}

// CutText is ValidText of at most maxBytes, cut between characters. Cutting
// at a byte makes valid text invalid whenever the cut falls inside one.
func CutText(text string, maxBytes int) string {
	text = ValidText(text)
	if len(text) <= maxBytes {
		return text
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

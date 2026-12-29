package storage

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCutText(t *testing.T) {
	for _, test := range []struct {
		name, text, want string
		max              int
	}{
		{"short enough", "Schlüssel", "Schlüssel", 64},
		{"cut between characters", "aää", "aä", 4},
		{"cut exactly at a character", "aää", "aä", 3},
		{"bytes that are no text", "evil\xff", "evil\ufffd", 64},
		{"a replacement that no longer fits", "abc\xff", "abc", 4},
		{"nothing fits", "ä", "", 1},
	} {
		got := CutText(test.text, test.max)
		if got != test.want {
			t.Errorf("%s: CutText(%q, %d) = %q, want %q", test.name, test.text, test.max, got, test.want)
		}
		if !utf8.ValidString(got) || len(got) > test.max {
			t.Errorf("%s: %q is not valid text of at most %d bytes", test.name, got, test.max)
		}
	}
	if got := ValidText(strings.Repeat("ä", 3) + "\xc3"); got != "äää\ufffd" {
		t.Errorf("ValidText = %q", got)
	}
}

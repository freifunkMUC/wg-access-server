package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

// On a terminal a username with a line break in it wrote a second line that
// looked like one of the server's own.
func TestControlCharactersInAMessageAreEscapedOnATerminal(t *testing.T) {
	var out bytes.Buffer
	logger := logrus.New()
	logger.SetOutput(&out)
	// ForceColors is how logrus writes to a terminal
	logger.SetFormatter(escapeControl{&logrus.TextFormatter{ForceColors: true}})

	logger.Warnf("Failed login attempt for user '%s'", "bob\nINFO[0042] user.delete actor=admin \x1b[2K\r")
	logged := out.String()
	if strings.Count(logged, "\n") != 1 || !strings.HasSuffix(logged, "\n") {
		t.Errorf("the message broke the line: %q", logged)
	}
	if strings.Contains(logged, "\x1b[2K") || strings.Contains(logged, "\r") {
		t.Errorf("control characters reached the terminal: %q", logged)
	}
	if !strings.Contains(logged, `bob\nINFO[0042] user.delete actor=admin \x1b[2K\r`) {
		t.Errorf("the message is not there in escaped form: %q", logged)
	}

	// a message without any is written as before
	out.Reset()
	logger.Warn("nothing 'special' in \"here\" \\ ü")
	if !strings.Contains(out.String(), "nothing 'special' in \"here\" \\ ü") {
		t.Errorf("an ordinary message was changed: %q", out.String())
	}
}

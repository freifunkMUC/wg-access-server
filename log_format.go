package main

import (
	"os"
	"strconv"
	"strings"
	"unicode"

	"github.com/sirupsen/logrus"
)

// escapeControl writes control characters in a message as escapes. On a
// terminal logrus prints the message as it is, and messages name things that
// come from outside, such as the username of a failed login: a line break in
// one would start what looks like another log line, and an escape sequence
// would reach the terminal.
type escapeControl struct{ logrus.Formatter }

func (f escapeControl) Format(entry *logrus.Entry) ([]byte, error) {
	if !strings.ContainsFunc(entry.Message, unicode.IsControl) {
		return f.Formatter.Format(entry)
	}
	var message strings.Builder
	for _, char := range entry.Message {
		if unicode.IsControl(char) {
			message.WriteString(strings.Trim(strconv.QuoteRune(char), "'"))
		} else {
			message.WriteRune(char)
		}
	}
	escaped := *entry
	escaped.Message = message.String()
	return f.Formatter.Format(&escaped)
}

// onTerminal says whether the log goes to a terminal. Anywhere else logrus
// quotes such a message itself, and escaping it twice would only change it.
func onTerminal() bool {
	info, err := os.Stderr.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

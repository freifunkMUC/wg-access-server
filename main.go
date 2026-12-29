package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/alecthomas/kingpin/v2"
	"github.com/sirupsen/logrus"

	"github.com/freifunkMUC/wg-access-server/cmd"
	"github.com/freifunkMUC/wg-access-server/cmd/migrate"
	"github.com/freifunkMUC/wg-access-server/cmd/serve"
)

var (
	app      = kingpin.New("wg-access-server", "An all-in-one WireGuard Access Server & VPN solution")
	logLevel = app.Flag("log-level", "Log level: trace, debug, info, error, fatal").Envar("WG_LOG_LEVEL").Default("info").String()
)

func main() {
	// All the subcommands for wg-access-server
	commands := []cmd.Command{
		serve.Register(app),
		migrate.Register(app),
	}

	// Parse CLI arguments
	clicmd := kingpin.MustParse(app.Parse(os.Args[1:]))

	// Set global log level
	level, err := logrus.ParseLevel(*logLevel)
	if err != nil {
		logrus.Fatal(fmt.Errorf("invalid log level - should be one of fatal, error, warn, info, debug, trace: %w", err))
	}
	logrus.SetLevel(level)
	logrus.SetReportCaller(true)
	var formatter logrus.Formatter = &logrus.TextFormatter{
		CallerPrettyfier: func(f *runtime.Frame) (string, string) {
			return "", fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line)
		},
	}
	if onTerminal() {
		formatter = escapeControl{formatter}
	}
	logrus.SetFormatter(formatter)

	for _, c := range commands {
		if clicmd == c.Name() {
			c.Run()
			return
		}
	}
}

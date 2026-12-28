package logging

import (
	"log/slog"
	"os"
	"strings"
)

// New returns a logger that writes JSON in production and readable text logs
// during development. Credentials, cookies and request bodies are never
// passed to the logger by the transport layer.
func New(level, format string) *slog.Logger {
	var levelValue slog.Level
	switch strings.ToLower(level) {
	case "debug":
		levelValue = slog.LevelDebug
	case "warn":
		levelValue = slog.LevelWarn
	case "error":
		levelValue = slog.LevelError
	default:
		levelValue = slog.LevelInfo
	}

	options := &slog.HandlerOptions{Level: levelValue}
	var handler slog.Handler
	if strings.EqualFold(format, "json") {
		handler = slog.NewJSONHandler(os.Stdout, options)
	} else {
		handler = slog.NewTextHandler(os.Stdout, options)
	}
	return slog.New(handler)
}

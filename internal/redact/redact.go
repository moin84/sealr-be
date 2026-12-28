package redact

import (
	"fmt"
	"net/url"
	"strings"
)

// DSN returns a redacted copy of dsn. URL.Redacted uses a built-in replacement
// for the password; normalize its token to *** for consistent output.
func DSN(dsn string) string {
	parsed, err := url.Parse(dsn)
	if err != nil {
		return dsn
	}
	return strings.ReplaceAll(parsed.Redacted(), "xxxxx", "***")
}

// Error returns err with PostgreSQL userinfo credentials redacted. Connection
// errors can echo the DSN, so this keeps passwords out of logs and CLI output.
func Error(err error, dsn string) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	parsed, parseErr := url.Parse(dsn)
	if parseErr != nil || parsed.User == nil {
		return fmt.Errorf("%s", message)
	}
	if password, hasPassword := parsed.User.Password(); hasPassword && password != "" {
		message = strings.ReplaceAll(message, password, "***")
		message = strings.ReplaceAll(message, parsed.User.String(), parsed.User.Username()+":***")
	}
	return fmt.Errorf("%s", message)
}

package main

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

func secretFileFormat(filename, format string) (string, error) {
	switch format {
	case "json", "env":
		return format, nil
	case "":
		name := strings.ToLower(filepath.Base(filename))
		if strings.HasSuffix(name, ".env") || strings.HasPrefix(name, ".env.") {
			return "env", nil
		}
		return "json", nil
	default:
		return "", errors.New("format must be json or env")
	}
}

var envDoubleQuotes = strings.NewReplacer(
	"\\", "\\\\", "\"", "\\\"", "\n", "\\n", "\r", "\\r", "\t", "\\t", "$", "$$",
)

func encodeEnv(out io.Writer, values map[string]string) error {
	var contents strings.Builder
	for _, key := range sortedKeys(values) {
		value := values[key]
		if strings.ContainsRune(value, 0) {
			return fmt.Errorf("secret %s contains a NUL byte. Use JSON format", key)
		}
		if !strings.ContainsAny(value, "'\r") && !strings.HasSuffix(value, "\\") {
			fmt.Fprintf(&contents, "%s='%s'\n", key, value)
		} else {
			fmt.Fprintf(&contents, "%s=\"%s\"\n", key, envDoubleQuotes.Replace(value))
		}
	}
	_, err := io.WriteString(out, contents.String())
	return err
}

func decodeEnv(in io.Reader) (map[string]string, error) {
	raw, err := io.ReadAll(in)
	if err != nil {
		return nil, errors.New("cannot read dotenv input")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("dotenv input must be UTF-8")
	}
	input := strings.TrimPrefix(string(raw), "\ufeff")
	values := make(map[string]string)
	lineNumber := 1
	for input != "" {
		line, next, _ := strings.Cut(input, "\n")
		entry := strings.TrimSpace(line)
		if entry == "" || strings.HasPrefix(entry, "#") {
			input = next
			lineNumber++
			continue
		}

		key, source, found := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if withoutExport, ok := strings.CutPrefix(key, "export"); ok &&
			len(withoutExport) > 0 &&
			(withoutExport[0] == ' ' || withoutExport[0] == '\t') {
			key = strings.TrimSpace(withoutExport)
		}
		if !found || !keyPattern.MatchString(key) {
			return nil, fmt.Errorf("invalid dotenv assignment on line %d. Expected KEY=value", lineNumber)
		}
		if _, exists := values[key]; exists {
			return nil, fmt.Errorf("duplicate secret key %s on line %d", key, lineNumber)
		}
		trimmed := strings.TrimLeft(source, " \t")
		if len(trimmed) < len(source) && strings.HasPrefix(trimmed, "#") {
			trimmed = ""
		}
		source = trimmed
		var value string
		if strings.HasPrefix(source, "'") || strings.HasPrefix(source, "\"") {
			value, next, err = readEnvQuoted(source + input[len(line):])
			if err != nil {
				return nil, fmt.Errorf("invalid quoted value on dotenv line %d", lineNumber)
			}
		} else {
			value = readEnvUnquoted(source)
		}
		if len(value) > maxValueBytes || strings.ContainsRune(value, 0) {
			return nil, fmt.Errorf("dotenv value for %s must be at most %d bytes and contain no NUL bytes", key, maxValueBytes)
		}
		values[key] = value
		lineNumber += strings.Count(input[:len(input)-len(next)], "\n")
		input = next
	}
	return values, nil
}

func readEnvUnquoted(source string) string {
	for i := 1; i < len(source); i++ {
		if source[i] == '#' && (source[i-1] == ' ' || source[i-1] == '\t') {
			source = source[:i]
			break
		}
	}
	return strings.TrimSpace(source)
}

func readEnvQuoted(source string) (string, string, error) {
	quote := source[0]
	var value strings.Builder
	for i := 1; i < len(source); i++ {
		ch := source[i]
		if ch == quote {
			tail, remaining, _ := strings.Cut(source[i+1:], "\n")
			tail = strings.TrimSpace(tail)
			if tail != "" && !strings.HasPrefix(tail, "#") {
				break
			}
			return value.String(), remaining, nil
		}
		if i+1 < len(source) {
			next := source[i+1]
			switch {
			case ch == '\r' && next == '\n':
				i++
				ch = '\n'
			case ch == '\\' && next == quote:
				i++
				ch = quote
			case ch == '\\' && quote == '"':
				if decoded, ok := decodeEnvEscape(next); ok {
					i++
					ch = decoded
				}
			case ch == '$' && next == '$' && quote == '"':
				i++
			}
		}
		value.WriteByte(ch)
	}
	return "", "", errors.New("unterminated quote or unexpected text")
}

func decodeEnvEscape(ch byte) (byte, bool) {
	switch ch {
	case 'n':
		return '\n', true
	case 'r':
		return '\r', true
	case 't':
		return '\t', true
	case '\\':
		return '\\', true
	default:
		return 0, false
	}
}

package main

import (
	"bytes"
	"maps"
	"strings"
	"testing"
)

func TestDotenvRoundTrip(t *testing.T) {
	values := map[string]string{
		"EMPTY":      "",
		"WHITESPACE": "  leading and trailing  ",
		"MULTILINE":  "first\nsecond\n",
		"LITERAL":    "${HOME} # = \"unicode ☃\"",
		"QUOTES":     " both ' and \" \\ ${HOME} $$ \t\r\n",
		"BACKSLASH":  "ends with \\",
	}
	var out bytes.Buffer
	if err := encodeEnv(&out, values); err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeEnv(&out)
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(values, decoded) {
		t.Fatalf("values changed after dotenv round trip: %#v", decoded)
	}
}

func TestDotenvImport(t *testing.T) {
	input := "\ufeff# comment\r\n\r\n export SIMPLE = sample#literal  # comment\r\n" +
		"QUOTED=\"foo # bar\\n${HOME}\" # comment\r\nEMPTY= # comment\r\n" +
		"MULTILINE='first\r\nsecond'\r\nESCAPED='it\\'s literal'\r\n"
	values, err := decodeEnv(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"SIMPLE": "sample#literal", "QUOTED": "foo # bar\n${HOME}", "EMPTY": "",
		"MULTILINE": "first\nsecond", "ESCAPED": "it's literal",
	}
	if !maps.Equal(values, want) {
		t.Fatalf("unexpected imported values: %#v", values)
	}

	for _, input := range []string{
		"KEY=A\nKEY=B", "KEY", "KEY='unterminated", `KEY="closed" bad`, "INVALID-KEY=value",
		"KEY=" + strings.Repeat("x", maxValueBytes+1), "KEY=binary\x00value",
	} {
		if _, err := decodeEnv(strings.NewReader(input)); err == nil {
			t.Error("invalid dotenv import was accepted")
		}
	}
}

func TestDotenvExportDoesNotPrintPartialContents(t *testing.T) {
	var out bytes.Buffer
	if err := encodeEnv(&out, map[string]string{"A": "first", "B": "\x00"}); err == nil || out.Len() != 0 {
		t.Fatal("expected an error and no output for an unsupported dotenv value")
	}
}

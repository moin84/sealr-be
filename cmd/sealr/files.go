package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func encodeJSON(out io.Writer, value any) error {
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func writePrivateJSON(filename string, value any, replace bool) error {
	return writePrivateFile(filename, replace, func(out io.Writer) error {
		return encodeJSON(out, value)
	})
}

func writePrivateFile(filename string, replace bool, write func(io.Writer) error) error {
	// Install the file only once its complete contents have been written.
	file, err := os.CreateTemp(filepath.Dir(filename), ".sealr-*")
	if err != nil {
		return fmt.Errorf("create private file: %w", err)
	}
	defer os.Remove(file.Name())

	err = write(file)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if replace {
		return os.Rename(file.Name(), filename)
	}
	if err := os.Link(file.Name(), filename); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errors.New("output file already exists. Use --force to replace it")
		}
		return fmt.Errorf("install private file: %w", err)
	}
	return nil
}

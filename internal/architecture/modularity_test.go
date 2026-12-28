package architecture_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	adapterImport = regexp.MustCompile(`^sealr/internal/modules/[a-z0-9]+/repositories$`)
	moduleRoot    = regexp.MustCompile(`^sealr/internal/modules/([a-z0-9]+)$`)
	infraPrefixes = []string{
		"sealr/internal/database",
		"sealr/internal/config",
		"sealr/internal/logging",
		"sealr/internal/redact",
	}
)

// TestModularMonolithBoundaries enforces the dependency rules that keep the
// monolith modular:
//   - only internal/storage may import PostgreSQL repository implementations;
//   - user is the shared kernel; auth/superuser may depend on it, but not on
//     each other, and user must not depend on modules;
//   - infrastructure packages must not depend on modules/app/transport/cmd.
func TestModularMonolithBoundaries(t *testing.T) {
	root := "../.."
	var files []string
	for _, dir := range []string{filepath.Join(root, "internal"), filepath.Join(root, "cmd")} {
		err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if entry.Name() == ".git" {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}

	for _, path := range files {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		importer := importerPath(root, path)
		for _, raw := range f.Imports {
			importPath := strings.Trim(raw.Path.Value, `"`)

			if adapterImport.MatchString(importPath) && importer != "sealr/internal/storage" {
				t.Errorf("%s (%s) imports repository implementation %s; only internal/storage may wire repositories", path, importer, importPath)
			}

			if match := moduleRoot.FindStringSubmatch(importPath); match != nil {
				module := match[1]
				switch importer {
				case "sealr/internal/modules/user":
					if module != "user" {
						t.Errorf("%s imports module %s; user is the shared kernel and must not depend on modules", path, module)
					}
				case "sealr/internal/modules/auth", "sealr/internal/modules/superuser":
					if module != "user" {
						t.Errorf("%s imports module %s; auth/superuser may depend only on the user shared kernel", path, module)
					}
				}
			}

			if isInfra(importer) && isDownstream(importPath) {
				t.Errorf("%s (%s) imports %s; infrastructure must not depend on modules/app/transport/cmd", path, importer, importPath)
			}
		}
	}
}

func importerPath(root, file string) string {
	rel, err := filepath.Rel(root, filepath.Dir(file))
	if err != nil {
		return ""
	}
	return "sealr/" + filepath.ToSlash(rel)
}

func isInfra(importer string) bool {
	for _, prefix := range infraPrefixes {
		if importer == prefix || strings.HasPrefix(importer, prefix+"/") {
			return true
		}
	}
	return false
}

func isDownstream(importPath string) bool {
	for _, prefix := range []string{
		"sealr/internal/modules",
		"sealr/internal/app",
		"sealr/internal/transport",
		"sealr/cmd",
	} {
		if importPath == prefix || strings.HasPrefix(importPath, prefix+"/") {
			return true
		}
	}
	return false
}

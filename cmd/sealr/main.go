package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"
)

const usage = `Usage:
  sealr login --url URL --email EMAIL
  sealr logout
  sealr projects
  sealr device-keygen --out IDENTITY_FILE
  sealr device-enroll --project PROJECT --identity IDENTITY_FILE
  sealr device-revoke --project PROJECT --device DEVICE_UUID
  sealr project-fingerprint --key-file PROJECT_KEY_FILE
  sealr verify-history --project PROJECT --env ENV --project-fingerprint FINGERPRINT
  sealr approve-device --project PROJECT --env ENV --key-file PROJECT_KEY_FILE --device DEVICE_UUID --fingerprint DEVICE_FINGERPRINT
  sealr project-keygen --project PROJECT --out PROJECT_KEY_FILE
  sealr share-key --project PROJECT --env ENV --key-file PROJECT_KEY_FILE --recipient PUBLIC_KEY --out PACKAGE
  sealr environments --project PROJECT
  sealr list --project PROJECT --env ENV
  sealr get --project PROJECT --env ENV KEY
  sealr add --project PROJECT --env ENV KEY
  sealr update --project PROJECT --env ENV KEY
  sealr delete --project PROJECT --env ENV KEY
  sealr pull --project PROJECT --env ENV [--out FILE] [--format json|env] [--force]
  sealr push --project PROJECT --env ENV --file FILE [--format json|env]

Projects accept slugs or IDs. Environments accept names or IDs.
Set SEALR_PROJECT and SEALR_ENV to supply default targets.
Login, add, and update read from a hidden terminal prompt or stdin.
Pull writes to stdout unless --out is set. --force replaces an existing file.
Push creates or updates the keys in a file. Use --file - for stdin.
Use .env or *.env filenames for dotenv. Other paths and streams default to JSON.
List shows keys. Get writes the exact secret value to stdout.
For managed environments use --identity and --project-fingerprint.
For older protected environments use --key-file and, for a device package, --identity.
Use --server-encryption explicitly for environments that use server-side encryption.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "sealr:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := io.WriteString(out, usage)
		return err
	}

	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var server, email, project, environment, filename, format string
	var keyFile, identityFile, recipient, deviceID, fingerprint, authority string
	var force, serverEncryption bool
	var keyCount int
	switch command {
	case "login":
		flags.StringVar(&server, "url", "", "Sealr origin")
		flags.StringVar(&email, "email", "", "account email")
	case "logout", "projects":
	case "device-keygen":
		flags.StringVar(&filename, "out", "", "private device identity file")
	case "project-fingerprint":
		flags.StringVar(&keyFile, "key-file", "", "private project key file")
	case "project-keygen":
		flags.StringVar(&project, "project", os.Getenv("SEALR_PROJECT"), "project slug or ID")
		flags.StringVar(&filename, "out", "", "private project key file")
	case "device-enroll", "device-revoke":
		flags.StringVar(&project, "project", os.Getenv("SEALR_PROJECT"), "project slug or ID")
		if command == "device-enroll" {
			flags.StringVar(&identityFile, "identity", "", "local device identity")
		} else {
			flags.StringVar(&deviceID, "device", "", "device UUID")
		}
	case "verify-history":
		flags.StringVar(&project, "project", os.Getenv("SEALR_PROJECT"), "project slug or ID")
		flags.StringVar(&environment, "env", os.Getenv("SEALR_ENV"), "source environment name or ID")
		flags.StringVar(&authority, "project-fingerprint", os.Getenv("SEALR_PROJECT_FINGERPRINT"), "independently verified project fingerprint")
	case "approve-device":
		flags.StringVar(&project, "project", os.Getenv("SEALR_PROJECT"), "project slug or ID")
		flags.StringVar(&environment, "env", os.Getenv("SEALR_ENV"), "environment name or ID")
		flags.StringVar(&keyFile, "key-file", "", "private project key file")
		flags.StringVar(&deviceID, "device", "", "device UUID")
		flags.StringVar(&fingerprint, "fingerprint", "", "independently verified device fingerprint")
	case "share-key":
		flags.StringVar(&project, "project", os.Getenv("SEALR_PROJECT"), "project slug or ID")
		flags.StringVar(&environment, "env", os.Getenv("SEALR_ENV"), "environment name or ID")
		flags.StringVar(&filename, "out", "", "encrypted device package")
		flags.StringVar(&keyFile, "key-file", "", "private project key file")
		flags.StringVar(&recipient, "recipient", "", "verified device public key")
	case "environments", "list", "get", "add", "update", "delete", "pull", "push":
		flags.StringVar(&project, "project", os.Getenv("SEALR_PROJECT"), "project slug or ID")
		if command != "environments" {
			flags.StringVar(&environment, "env", os.Getenv("SEALR_ENV"), "environment name or ID")
		}
		switch command {
		case "get", "add", "update", "delete":
			keyCount = 1
		case "pull":
			flags.StringVar(&filename, "out", "", "output file")
			flags.BoolVar(&force, "force", false, "replace output file")
		case "push":
			flags.StringVar(&filename, "file", "", "input file")
		}
		if command == "pull" || command == "push" {
			flags.StringVar(&format, "format", "", "file format (json or env)")
		}
	default:
		return errors.New("unknown command. Run sealr --help")
	}

	switch command {
	case "get", "add", "update", "pull", "push", "delete":
		flags.StringVar(&keyFile, "key-file", "", "private project key or encrypted device package")
		flags.StringVar(&identityFile, "identity", "", "private device identity for the package")
		flags.StringVar(&authority, "project-fingerprint", os.Getenv("SEALR_PROJECT_FINGERPRINT"), "independently verified project fingerprint")
		if command != "delete" {
			flags.BoolVar(&serverEncryption, "server-encryption", false, "explicitly allow server-side encryption")
		}
	}

	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, err = io.WriteString(out, usage)
			return err
		}
		return errors.New("invalid command flags. Run sealr --help")
	}
	if flags.NArg() != keyCount {
		return errors.New("incorrect number of arguments. Run sealr --help")
	}
	key := flags.Arg(0)
	if keyCount == 1 && !keyPattern.MatchString(key) {
		return errInvalidKey
	}
	if command == "login" && (server == "" || email == "") {
		return errors.New("login requires --url and --email")
	}
	if flags.Lookup("project") != nil && project == "" {
		return errors.New("specify a project with --project or SEALR_PROJECT")
	}
	if flags.Lookup("env") != nil && environment == "" {
		return errors.New("specify an environment with --env or SEALR_ENV")
	}
	if (command == "push" || force) && filename == "" {
		return errors.New("specify a file with --file for push or --out with --force")
	}
	if flags.Lookup("format") != nil {
		var err error
		format, err = secretFileFormat(filename, format)
		if err != nil {
			return err
		}
	}

	if flags.Lookup("server-encryption") != nil || command == "delete" {
		managed := keyFile == "" && identityFile != "" && authority != ""
		manual := keyFile != "" && !serverEncryption
		legacy := serverEncryption && keyFile == "" && identityFile == ""
		if command != "delete" && !managed && !manual && !legacy {
			return errors.New("use --identity and --project-fingerprint, a manual --key-file, or explicit --server-encryption")
		}
	}
	if command == "verify-history" && len(authority) != 64 {
		return errors.New("verify-history requires a verified project fingerprint")
	}
	if command == "approve-device" && (keyFile == "" || deviceID == "" || fingerprint == "") {
		return errors.New("approve-device requires --key-file, --device, and --fingerprint")
	}
	if command == "device-enroll" && identityFile == "" {
		return errors.New("device-enroll requires --identity")
	}
	if command == "device-revoke" && deviceID == "" {
		return errors.New("device-revoke requires --device")
	}
	if command == "project-fingerprint" {
		return reportProjectFingerprint(keyFile, out)
	}
	if command == "share-key" && (keyFile == "" || recipient == "" || filename == "") {
		return errors.New("share-key requires --key-file, --recipient, and --out")
	}
	if (command == "device-keygen" || command == "project-keygen") && filename == "" {
		return errors.New("specify a private key destination with --out")
	}
	if command == "device-keygen" {
		return generateDeviceIdentity(filename, out)
	}

	config, err := os.UserConfigDir()
	if err != nil {
		return errors.New("cannot locate the user configuration directory")
	}
	sessionPath := sessionFile(config)
	if command == "login" {
		return login(ctx, server, email, sessionPath, in, stderr)
	}
	saved, err := loadSession(sessionPath)
	if err != nil {
		return err
	}
	client, err := newClient(saved.URL, saved.Token)
	if err != nil {
		return err
	}
	switch command {
	case "logout":
		return client.logout(ctx, sessionPath)
	case "projects":
		return client.printProjects(ctx, out)
	case "project-keygen":
		return client.generateProjectKey(ctx, project, filename)
	case "device-enroll":
		return client.enroll(ctx, project, identityFile, out)
	case "device-revoke":
		return client.revoke(ctx, project, deviceID)
	case "environments":
		return client.printEnvironments(ctx, project, out)
	}

	scope, err := client.secrets(ctx, project, environment)
	if err != nil {
		return err
	}
	if command == "verify-history" {
		return scope.verifyHistory(ctx, authority, out)
	}
	if command == "share-key" {
		if scope.managedKeys {
			return errors.New("use approve-device for managed environments")
		}
		return scope.shareKey(ctx, keyFile, recipient, filename)
	}
	if command == "approve-device" {
		return scope.approve(ctx, keyFile, deviceID, fingerprint)
	}
	if keyFile == "" && identityFile != "" && !serverEncryption {
		if err := scope.useDevice(ctx, identityFile, authority); err != nil {
			return err
		}
		defer clear(scope.device.signing)
	}
	if scope.managedKeys && flags.Lookup("project-fingerprint") != nil && scope.device == nil {
		return errors.New("use an approved device identity and verified project fingerprint for this environment")
	}
	if keyFile != "" {
		if err := scope.enableClientEncryption(keyFile, identityFile); err != nil {
			return err
		}
	}
	if serverEncryption && scope.clientEncrypted {
		return errors.New("the target uses client-side encryption. Supply its key instead")
	}
	switch command {
	case "pull":
		return scope.pull(ctx, filename, format, force, out)
	case "push":
		return scope.push(ctx, filename, format, in, stderr)
	case "list":
		return scope.printKeys(ctx, out)
	case "add", "update":
		value, err := readInput(in, stderr, "Secret value", maxValueBytes)
		if err != nil {
			return err
		}
		return scope.write(ctx, command, key, value)
	default:
		return scope.getOrDelete(ctx, command, key, out)
	}
}

func readInput(in io.Reader, stderr io.Writer, label string, maxBytes int) (string, error) {
	var data []byte
	var err error
	if file, ok := in.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		fmt.Fprintf(stderr, "%s: ", label)
		data, err = term.ReadPassword(int(file.Fd()))
		fmt.Fprintln(stderr)
	} else {
		limit := maxBytes
		if label == "Password" {
			limit += 2
		}
		data, err = io.ReadAll(io.LimitReader(in, int64(limit+1)))
		if label == "Password" {
			if line, ok := strings.CutSuffix(string(data), "\n"); ok {
				data = []byte(strings.TrimSuffix(line, "\r"))
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("cannot read %s", strings.ToLower(label))
	}
	if len(data) > maxBytes || !utf8.Valid(data) {
		return "", fmt.Errorf("%s must be UTF-8 and at most %d bytes", label, maxBytes)
	}
	return string(data), nil
}

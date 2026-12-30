package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "migrate":
			if err := runMigrate(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "migration failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "verify":
			if err := runVerify(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "verification failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "schema":
			if err := runSchema(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "schema failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "password-recovery-code":
			if err := runPasswordRecoveryCode(os.Args[2:]); err != nil {
				fmt.Fprintf(os.Stderr, "password recovery code failed: %v\n", err)
				os.Exit(1)
			}
			return
		case "config":
			if err := runConfig(); err != nil {
				fmt.Fprintf(os.Stderr, "configuration failed: %v\n", err)
				os.Exit(1)
			}
			return
		}
	}

	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "server failed: %v\n", err)
		os.Exit(1)
	}
}

SHELL := /bin/bash

.PHONY: test test-verbose test-integration lint build build-cli run migrate deploy docker-up docker-down

test:
	go test ./...

test-verbose:
	go test -v ./...

test-integration:
	@DATABASE_URL="$${DATABASE_URL:-postgres://sealr:sealr@localhost:5432/sealr?sslmode=disable}" SEALR_RUN_INTEGRATION=1 go test ./internal/app -run 'TestStorageAppPostgres|TestSchemaReportIncludesUserColumns|TestProjectSchemaReport|TestProjectMembershipSchemaReport|TestProjectSecrets|TestProjectSecretUpdateAndDelete|TestProjectCreateAndUpdate|TestProjectListFilteringAndSingleProject|TestWorkspaceInvitationsAndMemberships|TestSuperUserProvisioningFlow|TestPasswordRecoveryAndChange' -v
	@DATABASE_URL="$${DATABASE_URL:-postgres://sealr:sealr@localhost:5432/sealr?sslmode=disable}" SEALR_RUN_INTEGRATION=1 go test ./internal/database -run 'TestMigrateIsIdempotent|TestWorkspaceMigrationPreservesLegacyData' -v

lint:
	@files=$$(gofmt -l .); if [ -n "$$files" ]; then echo "gofmt needed:"; echo "$$files"; exit 1; fi
	go vet ./...

build:
	go build -o bin/api ./cmd/api

build-cli:
	go build -o bin/sealr ./cmd/sealr

run:
	go run ./cmd/api

migrate:
	./scripts/migrate.sh

deploy:
	./scripts/deploy.sh

docker-up:
	docker compose up --build

docker-down:
	docker compose down -v

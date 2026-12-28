#!/usr/bin/env bash
#
# Apply only pending database migrations before a deployment.
#
# The migration ledger (schema_migrations) records every applied file and its
# SHA-256 checksum, so re-running this script is safe and new migrations are
# the only ones executed. Set DATABASE_URL to target any existing PostgreSQL
# database (managed, external, or an extra database in Compose). When the URL
# points at localhost, the host is rewritten to the Compose service so the
# one-off container can reach it.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${BACKEND_DIR}"

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
API_SERVICE="${API_SERVICE:-api}"
DB_SERVICE="${DB_SERVICE:-db}"
WAIT_SECONDS="${MIGRATE_WAIT_SECONDS:-60}"
MAX_ATTEMPTS="${MIGRATE_ATTEMPTS:-60}"

log() { printf '[migrate] %s\n' "$*"; }
die() { printf '[migrate] ERROR: %s\n' "$*" >&2; exit 1; }

# Load .env without letting it overwrite variables the caller exported
# explicitly. DATABASE_URL must win over a stale local .env.
load_env() {
	local env_file=${1:-.env}
	[[ -f "$env_file" ]] || return 0

	local -a previous=()
	local name
	while IFS= read -r name; do
		previous+=("$name=${!name}")
	done < <(compgen -e)

	set -a
	# shellcheck disable=SC1090
	source "$env_file"
	set +a

	local entry
	for entry in "${previous[@]}"; do
		name=${entry%%=*}
		printf -v "$name" '%s' "${entry#*=}"
		export "$name"
	done
}

command -v docker >/dev/null 2>&1 || die "docker is required"
docker compose version >/dev/null 2>&1 || die "docker compose v2 is required"

if [[ -f .env ]]; then
	load_env .env
fi
DB_USER="${DB_USER:-${POSTGRES_USER:-sealr}}"
DB_NAME="${DB_NAME:-${POSTGRES_DB:-sealr}}"

compose() {
	docker compose -f "${COMPOSE_FILE}" "$@"
}

# Rewrite loopback hosts to the Compose service because the migration runs in
# a container. Non-loopback/external hosts are left untouched.
container_database_url() {
	local url="$1"
	printf '%s' "${url}" | sed -E "s#(@|/)(localhost|127\\.0\\.0\\.1)(:[0-9]+)?#\\1${DB_SERVICE}\\3#"
}

MIGRATE_DATABASE_URL=""
if [[ -n "${DATABASE_URL:-}" ]]; then
	MIGRATE_DATABASE_URL="$(container_database_url "${DATABASE_URL}")"
	if [[ "${MIGRATE_DATABASE_URL}" != "${DATABASE_URL}" ]]; then
		log "DATABASE_URL uses loopback; rewriting the host to ${DB_SERVICE} inside the container"
	fi
	log "targeting database via DATABASE_URL"
else
	log "ensuring ${DB_SERVICE} is running"
	compose up -d "${DB_SERVICE}"

	log "waiting for the database to accept connections"
	deadline=$((SECONDS + WAIT_SECONDS))
	until compose exec -T "${DB_SERVICE}" pg_isready -U "${DB_USER}" -d "${DB_NAME}" >/dev/null 2>&1; do
		if ((SECONDS >= deadline)); then
			die "database not ready after ${WAIT_SECONDS}s"
		fi
		sleep 1
	done
fi

run_migrations() {
	if [[ -n "${MIGRATE_DATABASE_URL:-}" ]]; then
		AUTO_MIGRATE=false compose run --rm \
			-e DATABASE_URL="${MIGRATE_DATABASE_URL}" \
			-e AUTO_MIGRATE=false \
			"${API_SERVICE}" migrate
	else
		AUTO_MIGRATE=false compose run --rm -e AUTO_MIGRATE=false "${API_SERVICE}" migrate
	fi
}

log "applying pending migrations (ledger-aware, idempotent)"
log_file="$(mktemp)"
trap 'rm -f "${log_file}"' EXIT

attempt=1
while :; do
	if run_migrations >"${log_file}" 2>&1; then
		cat "${log_file}"
		break
	fi

	cat "${log_file}" >&2

	# Only retry while the database is unavailable. Fail fast on migration
	# errors, a missing target database, or any other non-connectivity issue.
	if grep -Eqi 'does not exist' "${log_file}"; then
		die "migrations failed: a database, schema, or table does not exist"
	fi
	if ! grep -Eqi 'connection refused|database system is starting|ping database|could not connect|connect timeout|no such host|temporary failure' "${log_file}"; then
		die "migrations failed"
	fi

	if ((attempt >= MAX_ATTEMPTS)); then
		die "migrations did not succeed after ${MAX_ATTEMPTS} attempts"
	fi

	log "database not ready; retrying (${attempt}/${MAX_ATTEMPTS})"
	sleep 2
	attempt=$((attempt + 1))
done

log "migrations complete"
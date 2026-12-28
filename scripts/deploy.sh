#!/usr/bin/env bash
#
# Deploy recipe:
#   1. run pending migrations (ledger-aware) with the API image
#   2. reconcile the API and dependencies
#   3. wait for /readyz
#
# Set AUTO_MIGRATE=false for the API so startup never races the deploy-time
# migration step when more than one replica is running.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${BACKEND_DIR}"

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
API_SERVICE="${API_SERVICE:-api}"
PUBLIC_HOST="${PUBLIC_HOST:-localhost}"
PUBLIC_PORT="${API_PORT:-8080}"
READY_TIMEOUT="${READY_TIMEOUT:-60}"

log() { printf '[deploy] %s\n' "$*"; }
die() { printf '[deploy] ERROR: %s\n' "$*" >&2; exit 1; }

# Load .env without letting it overwrite variables the caller exported
# explicitly. Deploy-time settings such as SUPER_USER_CODE and DATABASE_URL
# must win over a stale local .env.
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
command -v curl >/dev/null 2>&1 || die "curl is required"

if [[ -f .env ]]; then
	load_env .env
fi

# The deploy owns migrations; keep startup migrations off so replicas do not race.
AUTO_MIGRATE=false
export AUTO_MIGRATE

# The API container cannot reach a database at localhost; when the target is
# the Compose PostgreSQL service, use the service hostname instead.
if [[ -n "${DATABASE_URL:-}" ]]; then
	rewritten="$(printf '%s' "${DATABASE_URL}" | sed -E "s#(@|/)(localhost|127\\.0\\.0\\.1)(:[0-9]+)?#\\1db\\3#")"
	if [[ "${rewritten}" != "${DATABASE_URL}" ]]; then
		log "rewriting DATABASE_URL loopback host to db for the API container"
		export DATABASE_URL="${rewritten}"
	fi
fi

log "building API image"
docker compose -f "${COMPOSE_FILE}" build "${API_SERVICE}"

log "running migrations"
"${SCRIPT_DIR}/migrate.sh"

log "starting or updating services"
docker compose -f "${COMPOSE_FILE}" up -d --remove-orphans

log "waiting for ${PUBLIC_HOST}:${PUBLIC_PORT}/readyz"
deadline=$((SECONDS + READY_TIMEOUT))
until curl -fsS "http://${PUBLIC_HOST}:${PUBLIC_PORT}/readyz" >/dev/null 2>&1; do
	if ((SECONDS >= deadline)); then
		die "API did not become ready within ${READY_TIMEOUT}s"
	fi
	sleep 1
done

log "deployment complete"
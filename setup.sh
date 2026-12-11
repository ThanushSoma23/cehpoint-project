#!/usr/bin/env bash
# One-command production-style local setup for SentinelDesk on Linux/macOS.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

NON_INTERACTIVE=0
OLLAMA_MODE="auto"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --non-interactive)
      NON_INTERACTIVE=1
      shift
      ;;
    --ollama-mode)
      [ "$#" -ge 2 ] || fail "--ollama-mode requires a value: auto, docker, or host"
      OLLAMA_MODE="$2"
      case "$OLLAMA_MODE" in
        auto|docker|host) ;;
        *) fail "Invalid --ollama-mode '$OLLAMA_MODE'. Expected: auto, docker, or host." ;;
      esac
      shift 2
      ;;
    *)
      echo "[ERROR] Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

step() {
  printf "\n==> %s\n" "$1"
}

fail() {
  printf "\n[ERROR] %s\n" "$1" >&2
  exit 1
}

generate_hex_secret() {
  local num_bytes="${1:-32}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$num_bytes"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_hex($num_bytes))"
  else
    od -An -tx1 -N "$num_bytes" /dev/urandom | tr -d ' \n'
  fi
}

get_env_val() {
  local file="$1"
  local key="$2"
  grep -E "^[[:space:]]*${key}=" "$file" | tail -n 1 | cut -d'=' -f2- | tr -d '\r' || true
}

set_env_val() {
  local file="$1"
  local key="$2"
  local val="$3"
  if grep -qE "^[[:space:]]*${key}=" "$file"; then
    local tmp_file
    tmp_file="$(mktemp)"
    awk -v k="$key" -v v="$val" '
      $0 ~ "^[[:space:]]*" k "=" { print k "=" v; next }
      { print }
    ' "$file" > "$tmp_file"
    mv "$tmp_file" "$file"
  else
    printf "%s=%s\n" "$key" "$val" >> "$file"
  fi
}

step "1/10 Checking Docker, Docker Compose, and disk space"
command -v docker >/dev/null 2>&1 || fail "Docker CLI not found. Install Docker and re-run setup.sh."
docker info >/dev/null 2>&1 || fail "Docker daemon is not running. Start Docker and re-run setup.sh."
docker compose version >/dev/null 2>&1 || fail "Docker Compose v2 ('docker compose') is required."

avail_kb="$(df -Pk "$SCRIPT_DIR" | awk 'NR==2 {print $4}')"
if [ -n "$avail_kb" ]; then
  avail_gb=$((avail_kb / 1024 / 1024))
  echo "Available disk space: ~${avail_gb} GB"
  if [ "$avail_kb" -lt 2621440 ]; then
    fail "Insufficient free disk space (< 2.5 GB). Free up disk space before installing containers and Ollama models."
  elif [ "$avail_kb" -lt 6291456 ]; then
    echo "[WARN] Low disk space (< 6 GB free). At least 6 GB is recommended." >&2
  fi
fi

port_in_use() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE ":${port}$"
  elif command -v lsof >/dev/null 2>&1; then
    lsof -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import socket,sys; s=socket.socket(); r=s.connect_ex(('127.0.0.1',int(sys.argv[1]))); s.close(); sys.exit(0 if r==0 else 1)" "$port"
  else
    return 1
  fi
}

find_next_free_port() {
  local p="$1"
  local end=$((p + 50))
  while [ "$p" -lt "$end" ]; do
    if ! port_in_use "$p"; then
      echo "$p"
      return 0
    fi
    p=$((p + 1))
  done
  fail "Could not find a free local TCP port starting at $1."
}

compose_service_running() {
  local svc="$1"
  local cid
  cid="$(docker compose --env-file .env ps -q "$svc" 2>/dev/null || true)"
  [ -n "$cid" ] || return 1
  [ "$(docker inspect -f '{{.State.Running}}' "$cid" 2>/dev/null || true)" = "true" ]
}

step "2/10 Initializing environment configuration (.env)"
[ -f ".env.example" ] || fail "Missing .env.example in repository root."
CREATED_ENV=0
if [ ! -f ".env" ]; then
  cp .env.example .env
  chmod 600 .env || true
  CREATED_ENV=1
  echo "Created .env from .env.example."
else
  echo "Using existing .env (preserving existing configuration)."
fi

if [ -z "$(get_env_val .env POSTGRES_PASSWORD)" ]; then
  set_env_val .env POSTGRES_PASSWORD "$(generate_hex_secret 24)"
  echo "Generated random POSTGRES_PASSWORD in .env."
fi
AUTH_KEY="$(get_env_val .env AUTH_SECRET_KEY)"
if [ "${#AUTH_KEY}" -lt 32 ]; then
  set_env_val .env AUTH_SECRET_KEY "$(generate_hex_secret 32)"
  echo "Generated random AUTH_SECRET_KEY in .env."
fi

if [ "$OLLAMA_MODE" = "docker" ]; then
  set_env_val .env OLLAMA_BASE_URL "http://ollama:11434"
  echo "Configured OLLAMA_BASE_URL=http://ollama:11434 (Option 1: bundled Docker Ollama)."
elif [ "$OLLAMA_MODE" = "host" ]; then
  set_env_val .env OLLAMA_BASE_URL "http://host.docker.internal:11434"
  echo "Configured OLLAMA_BASE_URL=http://host.docker.internal:11434 (Option 2: native host Ollama)."
elif [ "$CREATED_ENV" -eq 1 ]; then
  if [ "$(uname -s)" = "Darwin" ] && curl -fsS --max-time 2 http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    set_env_val .env OLLAMA_BASE_URL "http://host.docker.internal:11434"
    echo "Detected native macOS Ollama on 127.0.0.1:11434; configured OLLAMA_BASE_URL=http://host.docker.internal:11434 (pass --ollama-mode docker to force bundled container)."
  else
    set_env_val .env OLLAMA_BASE_URL "http://ollama:11434"
    echo "Configured OLLAMA_BASE_URL=http://ollama:11434 (Option 1: portable bundled Docker Ollama)."
  fi
fi

OLLAMA_BASE_URL="$(get_env_val .env OLLAMA_BASE_URL)"
OLLAMA_BASE_URL="${OLLAMA_BASE_URL:-http://ollama:11434}"
USE_HOST_OLLAMA=0
if printf "%s" "$OLLAMA_BASE_URL" | grep -qE "://(host\.docker\.internal|127\.0\.0\.1|localhost)([:/]|$)"; then
  USE_HOST_OLLAMA=1
fi

DESIRED_APP_PORT="$(get_env_val .env APP_PORT)"
DESIRED_APP_PORT="${DESIRED_APP_PORT:-8000}"
if port_in_use "$DESIRED_APP_PORT"; then
  if [ "$CREATED_ENV" -eq 1 ]; then
    FREE_APP_PORT="$(find_next_free_port $((DESIRED_APP_PORT + 1)))"
    set_env_val .env APP_PORT "$FREE_APP_PORT"
    set_env_val .env CORS_ORIGINS "[\"http://127.0.0.1:${FREE_APP_PORT}\",\"http://localhost:${FREE_APP_PORT}\"]"
    echo "[WARN] Port ${DESIRED_APP_PORT} is already in use; configured APP_PORT=${FREE_APP_PORT} in .env." >&2
  elif ! compose_service_running "app"; then
    fail "Configured APP_PORT=${DESIRED_APP_PORT} is already in use on host. Update APP_PORT and CORS_ORIGINS in .env."
  fi
fi

if [ "$USE_HOST_OLLAMA" -eq 0 ]; then
  DESIRED_OLLAMA_PORT="$(get_env_val .env OLLAMA_PORT)"
  DESIRED_OLLAMA_PORT="${DESIRED_OLLAMA_PORT:-11434}"
  if port_in_use "$DESIRED_OLLAMA_PORT"; then
    if [ "$CREATED_ENV" -eq 1 ]; then
      FREE_OLLAMA_PORT="$(find_next_free_port $((DESIRED_OLLAMA_PORT + 1)))"
      set_env_val .env OLLAMA_PORT "$FREE_OLLAMA_PORT"
      echo "[WARN] Port ${DESIRED_OLLAMA_PORT} is already in use; configured OLLAMA_PORT=${FREE_OLLAMA_PORT} in .env." >&2
    elif ! compose_service_running "ollama"; then
      fail "Configured OLLAMA_PORT=${DESIRED_OLLAMA_PORT} is already in use on host. Update OLLAMA_PORT in .env."
    fi
  fi
fi

step "3/10 Validating required configuration"
for req_key in POSTGRES_DB POSTGRES_USER POSTGRES_PASSWORD AUTH_SECRET_KEY OLLAMA_MODEL APP_PORT; do
  val="$(get_env_val .env "$req_key")"
  [ -n "$val" ] || fail "Required key '$req_key' is missing or empty in .env."
done
AUTH_KEY="$(get_env_val .env AUTH_SECRET_KEY)"
[ "${#AUTH_KEY}" -ge 32 ] || fail "AUTH_SECRET_KEY in .env must be at least 32 characters."

APP_PORT="$(get_env_val .env APP_PORT)"
OLLAMA_PORT="$(get_env_val .env OLLAMA_PORT)"
OLLAMA_PORT="${OLLAMA_PORT:-11434}"
OLLAMA_MODEL="$(get_env_val .env OLLAMA_MODEL)"
ANALYST_USER="$(get_env_val .env INITIAL_ANALYST_USERNAME)"
ANALYST_USER="${ANALYST_USER:-soc_analyst}"

docker compose --env-file .env config --quiet || fail "docker-compose.yml validation failed."

if [ "$USE_HOST_OLLAMA" -eq 1 ]; then
  step "4/10 Building and starting SentinelDesk containers (db, app; using native host Ollama)"
  docker compose --env-file .env up -d --build db app || fail "Container startup failed. Check logs with: docker compose logs"
else
  step "4/10 Building and starting SentinelDesk containers (db, ollama, app)"
  docker compose --env-file .env up -d --build db ollama app || fail "Container startup failed. Check logs with: docker compose logs"
fi

step "5/10 Waiting for service health checks"
max_attempts=75
ready=0
for _ in $(seq 1 "$max_attempts"); do
  if docker compose --env-file .env exec -T db pg_isready -U "$(get_env_val .env POSTGRES_USER)" -d "$(get_env_val .env POSTGRES_DB)" >/dev/null 2>&1 \
     && { [ "$USE_HOST_OLLAMA" -eq 1 ] || docker compose --env-file .env exec -T ollama ollama list >/dev/null 2>&1; } \
     && docker compose --env-file .env exec -T app python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=2)" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done
[ "$ready" -eq 1 ] || {
  docker compose --env-file .env ps
  fail "Services did not become healthy in time. Inspect logs with: docker compose logs"
}

docker compose --env-file .env exec -T app python -c "from app.database import init_db; init_db()" \
  || fail "Database initialization failed."

step "6/10 Ensuring local Ollama model '${OLLAMA_MODEL}' is available"
if [ "$USE_HOST_OLLAMA" -eq 1 ]; then
  HOST_TAGS="$(curl -fsS --max-time 5 http://127.0.0.1:11434/api/tags 2>/dev/null || true)"
  [ -n "$HOST_TAGS" ] || fail "Configured for host Ollama (${OLLAMA_BASE_URL}), but http://127.0.0.1:11434/api/tags is unreachable. On Linux ensure Ollama listens on Docker bridge or re-run with --ollama-mode docker."
  if printf "%s" "$HOST_TAGS" | grep -q "\"${OLLAMA_MODEL}\""; then
    echo "Model '${OLLAMA_MODEL}' is already installed in native host Ollama; skipping download."
  elif command -v ollama >/dev/null 2>&1; then
    echo "Pulling '${OLLAMA_MODEL}' into native host Ollama..."
    ollama pull "$OLLAMA_MODEL" || fail "Failed to pull '${OLLAMA_MODEL}' via native ollama CLI."
  else
    fail "Model '${OLLAMA_MODEL}' not found in native host Ollama. Run 'ollama pull ${OLLAMA_MODEL}' or re-run ./setup.sh --ollama-mode docker."
  fi
else
  EXISTING_MODELS="$(docker compose --env-file .env exec -T ollama ollama list 2>&1)" \
    || fail "Failed to query local Ollama container: $EXISTING_MODELS"
  if printf "%s\n" "$EXISTING_MODELS" | grep -qE "^${OLLAMA_MODEL}[[:space:]]"; then
    echo "Model '${OLLAMA_MODEL}' already exists in persistent volume; skipping download."
  else
    echo "Pulling local Ollama model '${OLLAMA_MODEL}' (first-time setup; cached in sentineldesk_ollama volume)..."
    docker compose --env-file .env exec -T ollama ollama pull "$OLLAMA_MODEL" \
      || fail "Failed to pull Ollama model '${OLLAMA_MODEL}'."
  fi
fi

step "7/10 Loading 20,000-event sample dataset, running rules, and linking cases (idempotent)"
docker compose --env-file .env exec -T app python -m app.ingestion.load_sample \
  || fail "Sample dataset loading failed."

step "8/10 Initializing first analyst account securely"
ANALYST_COUNT="$(docker compose --env-file .env exec -T app python -m app.auth.cli count | python3 -c "import json,sys; print(json.load(sys.stdin)['analyst_count'])")"
if [ "${ANALYST_COUNT:-0}" -gt 0 ]; then
  echo "Analyst account(s) already initialized (${ANALYST_COUNT} present); skipping."
else
  if [ -n "${SENTINELDESK_ADMIN_PASSWORD:-}" ]; then
    docker compose --env-file .env exec -T -e "SENTINELDESK_ADMIN_PASSWORD=${SENTINELDESK_ADMIN_PASSWORD}" \
      app python -m app.auth.cli create-analyst \
      --username "$ANALYST_USER" --role admin --password-env SENTINELDESK_ADMIN_PASSWORD --if-no-analysts >/dev/null
    echo "Created initial analyst '${ANALYST_USER}' from SENTINELDESK_ADMIN_PASSWORD."
  elif [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ]; then
    echo "No analyst account exists yet. Enter a strong password (min 12 chars with upper, lower, digit, and symbol) for '${ANALYST_USER}', or press Enter to auto-generate one:"
    read -r -s -p "Password for '${ANALYST_USER}': " P1
    echo ""
    if [ -z "$P1" ]; then
      CREATE_OUT="$(docker compose --env-file .env exec -T app python -m app.auth.cli create-analyst --username "$ANALYST_USER" --role admin --generate-if-missing --if-no-analysts)"
      GEN_PW="$(printf "%s" "$CREATE_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['generated_one_time_password'])")"
      printf "\n[IMPORTANT] Initial analyst created. Save these one-time credentials now:\n"
      printf "  Username: %s\n  Password: %s\n" "$ANALYST_USER" "$GEN_PW"
    else
      read -r -s -p "Confirm password: " P2
      echo ""
      [ "$P1" = "$P2" ] || fail "Passwords did not match."
      [ "${#P1}" -ge 12 ] || fail "Password must be at least 12 characters."
      docker compose --env-file .env exec -T -e "SENTINELDESK_ADMIN_PASSWORD=${P1}" \
        app python -m app.auth.cli create-analyst \
        --username "$ANALYST_USER" --role admin --password-env SENTINELDESK_ADMIN_PASSWORD --if-no-analysts >/dev/null
      echo "Created initial analyst '${ANALYST_USER}'."
    fi
  else
    CREATE_OUT="$(docker compose --env-file .env exec -T app python -m app.auth.cli create-analyst --username "$ANALYST_USER" --role admin --generate-if-missing --if-no-analysts)"
    GEN_PW="$(printf "%s" "$CREATE_OUT" | python3 -c "import json,sys; print(json.load(sys.stdin)['generated_one_time_password'])")"
    printf "\n[IMPORTANT] Initial analyst created. Save these one-time credentials now:\n"
    printf "  Username: %s\n  Password: %s\n" "$ANALYST_USER" "$GEN_PW"
  fi
fi

step "9/10 Verifying local application health"
HEALTH_URL="http://127.0.0.1:${APP_PORT}/api/v1/health"
HEALTH_JSON="$(curl -fsS "$HEALTH_URL")" || fail "Failed to reach $HEALTH_URL"
echo "Health check passed: $HEALTH_JSON"

step "10/10 SentinelDesk is ready"
echo "Local Console URL : http://127.0.0.1:${APP_PORT}"
if [ "$USE_HOST_OLLAMA" -eq 1 ]; then
  echo "Ollama Target     : ${OLLAMA_BASE_URL} (native host Ollama)"
else
  echo "Local Ollama URL  : http://127.0.0.1:${OLLAMA_PORT} (bundled Docker, localhost-only)"
fi
echo "PostgreSQL        : Internal Docker network only (not exposed externally)"

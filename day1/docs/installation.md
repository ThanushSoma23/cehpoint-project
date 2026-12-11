# SentinelDesk Installation & Operations Guide

## 1. Prerequisites

- **Docker** (Docker Engine / Docker Desktop) with **Docker Compose v2** (`docker compose`)
- At least **6 GB** free disk space and **6 GB+ RAM** allocated to the Docker VM recommended (minimum **2.5 GB** free disk space; on memory-constrained VMs under ~4 GB RAM, `llama-server` cold loading of `qwen2.5:1.5b` may time out and trigger the safe manual-review fallback)
- Ports `127.0.0.1:8000` and `127.0.0.1:11434` available locally (or `setup.ps1` / `setup.sh` will auto-select free ports on fresh `.env` creation)

For local non-Docker development/testing:
- **Python 3.11+**
- **Node.js 20+** and `npm`

## 2. One-Command Docker Installation

### Windows (PowerShell)
```powershell
.\setup.ps1
```

### Linux / macOS
```bash
chmod +x setup.sh
./setup.sh
```

What the installer executes automatically:
1. Verifies Docker, Docker Compose v2, and free disk space.
2. Creates `.env` from `.env.example` (if missing) and populates random `POSTGRES_PASSWORD` and `AUTH_SECRET_KEY` values without overwriting existing `.env` secrets.
3. Validates configuration and `docker-compose.yml`.
4. Builds and starts `db` (PostgreSQL 16), `ollama`, and `app` (FastAPI + built React SPA).
5. Initializes database tables automatically via container entrypoint.
6. Checks `ollama list` and pulls `qwen2.5:1.5b` only if not already cached in the `sentineldesk_ollama` volume.
7. Loads the 20,000-event sample dataset, runs deterministic detection rules, and creates linked `OPEN` cases idempotently (`python -m app.ingestion.load_sample`).
8. Initializes the first analyst account securely (interactive masked prompt, `SENTINELDESK_ADMIN_PASSWORD` env var, or generated one-time CSPRNG password printed once).
9. Verifies `http://127.0.0.1:8000/api/v1/health`.
10. Prints the local console URL.

## 3. Manual Operations

### Access the Console
Open `http://127.0.0.1:8000` (or your company deployment URL) in a browser and sign in with your email or username (`soc_analyst` if provisioned via setup), or click **Create Account** to self-register (the first account on an empty DB becomes `admin`; subsequent registrations receive `analyst`).

### Re-run Sample Data Loader (Idempotent)
```bash
docker compose exec app python -m app.ingestion.load_sample
```

### Provision Additional Analysts (Optional CLI)
Team members can self-register via **Create Account** on the Sign In screen, or admins can provision accounts via CLI:
```bash
docker compose exec app python -m app.auth.cli create-analyst --username analyst.maya --role analyst
```

### Stop, Restart, and Persistent Volumes
```bash
# Stop services (preserves all persistent volumes)
docker compose stop

# Start services again (reuses cached Ollama model and PostgreSQL data)
docker compose start

# Tear down containers while keeping persistent data volumes
docker compose down
```

Persistent Docker volumes:
- `sentineldesk_pgdata` — PostgreSQL database data (`/var/lib/postgresql/data`)
- `sentineldesk_ollama` — Cached local Ollama models (`/root/.ollama`)
- `sentineldesk_data` — Generated sample telemetry files (`/app/data/generated`)
- `sentineldesk_reports` — Exported report artifacts (`/app/reports`)

## 4. Troubleshooting

- **Docker daemon unavailable:** Start Docker Desktop / `systemctl start docker` and wait until `docker info` succeeds.
- **Port 8000 or 11434 already in use:** Change `APP_PORT` or `OLLAMA_PORT` in `.env` (and update `CORS_ORIGINS` if changing `APP_PORT`), then re-run `docker compose up -d`.
- **Model pull fails or times out:** Ensure outbound access to Ollama's registry during initial setup, then run `docker compose exec ollama ollama pull qwen2.5:1.5b`. Once cached in `sentineldesk_ollama`, restarts work completely offline.
- **Locked out after failed logins:** Wait `AUTH_LOCKOUT_MINUTES` (default 5 minutes) before retrying.
- **Container logs:** Inspect logs with `docker compose logs -f app` or `docker compose logs -f ollama`.

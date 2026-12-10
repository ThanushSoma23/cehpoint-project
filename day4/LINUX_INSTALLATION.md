# SentinelDesk — Linux Installation Guide

> **Platform Verification Note:** `setup.sh`, `docker-compose.yml`, and `extra_hosts: host.docker.internal:host-gateway` are designed for Linux Docker Engine + Docker Compose v2 and syntax-verified, while live end-to-end execution in this assessment session was performed on Windows Docker Desktop. Report any distribution-specific permission nuances below.

## 1. Prerequisites

1. **Docker Engine** and **Docker Compose v2** (`docker compose` plugin).
2. Your user added to the `docker` group (`sudo usermod -aG docker $USER`, then re-login) or `sudo` privileges.
3. **6 GB+ RAM** and **6 GB+ free disk space** recommended (minimum **2.5 GB** disk).
4. Optional utilities used by `setup.sh`: `curl`, `openssl` or `python3` (for secret generation and JSON parsing).

Verify Docker:
```bash
docker info
docker compose version
```

## 2. Clone & One-Command Installation

```bash
git clone https://github.com/ThanushSoma23/cehpoint-project.git
cd cehpoint-project
chmod +x setup.sh
./setup.sh
```

### Ollama Modes on Linux

- **Option 1 — Bundled Docker Ollama (Default & Recommended on Linux):**
  `./setup.sh` defaults to `OLLAMA_BASE_URL=http://ollama:11434` (`--ollama-mode docker`), starts `db`, `ollama`, and `app`, and pulls `qwen2.5:1.5b` once into `sentineldesk_ollama`. No systemd host networking tweaks are needed.

- **Option 2 — Native Linux Host Ollama (Advanced):**
  On Linux, Docker containers do not share host `127.0.0.1`. `docker-compose.yml` defines `extra_hosts: ["host.docker.internal:host-gateway"]` on `app`, **and** you must configure Ollama on the host to bind the Docker bridge/loopback interface (not external NICs):
  ```bash
  # Example systemd override if using host Ollama alongside UFW/iptables restriction:
  # Allow port 11434 only from Docker bridge subnet (e.g. 172.16.0.0/12), never 0.0.0.0 public firewall!
  sudo systemctl edit ollama
  # Add under [Service]:
  # Environment="OLLAMA_HOST=0.0.0.0:11434"
  sudo systemctl daemon-reload && sudo systemctl restart ollama
  ollama pull qwen2.5:1.5b

  ./setup.sh --ollama-mode host
  ```

## 3. Verifying Health & Services

```bash
docker compose ps
curl -s http://127.0.0.1:8000/api/v1/health
```

Open `http://127.0.0.1:8000` (or the port printed by `./setup.sh`).

## 4. Stopping, Restarting & Analyst Management

```bash
docker compose stop
docker compose start

# Re-run sample loader safely (idempotent)
docker compose exec app python -m app.ingestion.load_sample

# Add another analyst or reset password
docker compose exec app python -m app.auth.cli create-analyst --username analyst2 --role analyst
docker compose exec app python -m app.auth.cli reset-password --username soc_analyst
```

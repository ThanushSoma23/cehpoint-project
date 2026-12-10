# SentinelDesk — macOS Installation Guide

> **Platform Verification Note:** `setup.sh` includes macOS (`Darwin`) host-Ollama detection and Docker Desktop `host.docker.internal` support by design, but physical macOS hardware execution was not tested during this Windows-based assessment session.

## 1. Prerequisites

1. **Docker Desktop for Mac** (Apple Silicon M1–M4 or Intel) running with at least **6 GB RAM** allocated (if using Bundled Docker Ollama) and **6 GB+ free disk space**.
2. Command-line tools (`git`, `curl`, `python3` or `openssl`, `lsof`).
3. Optional for faster Apple Silicon Metal GPU inference: **Ollama for macOS** (`https://ollama.com/download/mac`).

Verify Docker Desktop:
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

### Selecting Ollama Mode on macOS

- **Automatic Detection (`./setup.sh`):**
  On macOS (`uname -s == Darwin`), if native Ollama is running at `http://127.0.0.1:11434/api/tags`, `setup.sh` automatically configures `OLLAMA_BASE_URL=http://host.docker.internal:11434` (Option 2) so `app` uses macOS Metal-accelerated native Ollama instead of CPU-emulated container Ollama.
- **Force Bundled Docker Ollama:**
  ```bash
  ./setup.sh --ollama-mode docker
  ```
- **Force Native macOS Ollama:**
  ```bash
  ollama pull qwen2.5:1.5b
  ./setup.sh --ollama-mode host
  ```

## 3. Verifying & Accessing SentinelDesk

1. Open `http://127.0.0.1:8000` (or the `APP_PORT` printed by `./setup.sh`).
2. Sign in with your initialized `soc_analyst` credentials.
3. Verify services anytime:
   ```bash
   docker compose ps
   curl -s http://127.0.0.1:8000/api/v1/health
   ```

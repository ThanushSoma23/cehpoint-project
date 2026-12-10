# SentinelDesk — Windows 10 / 11 Installation Guide

Verified environment on Windows 11 with **Docker Desktop**, **PowerShell**, and **native Windows Ollama**.

## 1. Prerequisites

1. **Docker Desktop for Windows** (WSL2 backend recommended; ensure **Settings -> General -> Use Docker Compose V2** is enabled).
2. At least **6 GB free disk space** (minimum enforced: **2.5 GB**).
3. Optional but recommended on Windows: **Native Ollama for Windows** (`https://ollama.com/download/windows`) — allows `qwen2.5:1.5b` to run directly on Windows host RAM/GPU (`http://host.docker.internal:11434`) without Docker WSL2 VM memory pressure.

Check Docker Desktop is running:
```powershell
docker info
docker compose version
```

## 2. Clone & One-Command Installation

Open **Windows PowerShell** (standard user terminal; administrator elevation is not required):

```powershell
git clone https://github.com/ThanushSoma23/cehpoint-project.git
cd cehpoint-project
.\setup.ps1
```

If PowerShell blocks local scripts in the current session, run:
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\setup.ps1
```

### Selecting Ollama Mode Explicitly on Windows

- **Auto-detect (default):** `.\setup.ps1`
  - On a fresh `.env`, if native Windows Ollama responds at `http://127.0.0.1:11434/api/tags`, `setup.ps1` automatically configures `OLLAMA_BASE_URL=http://host.docker.internal:11434` (Option 2) and starts `db` + `app` containers only.
  - Otherwise, it configures `OLLAMA_BASE_URL=http://ollama:11434` (Option 1) and starts `db`, `ollama`, and `app`.
- **Force Native Windows Ollama (Option 2):**
  ```powershell
  ollama pull qwen2.5:1.5b
  .\setup.ps1 -OllamaMode host
  ```
- **Force Bundled Docker Ollama (Option 1):**
  *(Ensure Docker Desktop has >= 6 GB RAM allocated in `.wslconfig` or Docker Desktop Resources.)*
  ```powershell
  .\setup.ps1 -OllamaMode docker
  ```

### Analyst Account Initialization

When prompted during Step 8/10:
- Type a strong password (minimum 12 characters) and confirm it, **or**
- Press `Enter` on an empty prompt to generate a random one-time CSPRNG password (save it immediately; it is printed only once), **or**
- Set `$env:SENTINELDESK_ADMIN_PASSWORD` prior to running `.\setup.ps1 -NonInteractive`.

## 3. Verifying & Accessing SentinelDesk

1. Open the printed URL in your browser (default `http://127.0.0.1:8000`; if port `8000` was occupied, `setup.ps1` automatically selected the next free port such as `8001` and updated `.env`).
2. Verify container status:
   ```powershell
   docker compose ps
   ```
3. Verify native Windows Ollama model (if Option 2):
   ```powershell
   ollama list
   Invoke-RestMethod http://127.0.0.1:11434/api/tags
   ```

## 4. Stopping, Restarting & Password Recovery

```powershell
# Stop containers without deleting database or model volumes
docker compose stop

# Start containers again
docker compose start

# Reset a locked-out or forgotten analyst password securely
docker compose exec app python -m app.auth.cli reset-password --username soc_analyst
```

# SentinelDesk — Day 4 Release & Evaluation Package

This folder organizes the final Day 4 packaging, security hardening, installation guides, verified test and benchmark evidence, and clean release artifacts for **SentinelDesk**, an installable, local-first Agentic AI SOC Triage Console built for the Cehpoint AI Engineering Internship assessment.

> **Evaluator Starting Point:** If you are installing SentinelDesk for the first time on your own machine, start with **[INSTALLATION.md](INSTALLATION.md)** (or your OS-specific guide below) and then follow **[DEMO_GUIDE.md](DEMO_GUIDE.md)**.

## Folder Index

| Document / Directory | Purpose |
| --- | --- |
| **[INSTALLATION.md](INSTALLATION.md)** | Complete architecture overview, system requirements, scratch install steps, Option 1 (Bundled Docker Ollama) vs. Option 2 (Native Host Ollama), 13-step walkthrough, sample dataset guide, and troubleshooting |
| **[WINDOWS_INSTALLATION.md](WINDOWS_INSTALLATION.md)** | Dedicated Windows 10/11 PowerShell & Docker Desktop guide (covers native Windows Ollama vs. Docker Ollama) |
| **[LINUX_INSTALLATION.md](LINUX_INSTALLATION.md)** | Dedicated Linux Docker Engine & `setup.sh` guide (including `host-gateway` notes if using host Ollama) |
| **[MACOS_INSTALLATION.md](MACOS_INSTALLATION.md)** | Dedicated macOS Docker Desktop & `setup.sh` guide (including Apple Silicon / Metal native Ollama option) |
| **[DEMO_GUIDE.md](DEMO_GUIDE.md)** | Step-by-step evaluator walkthrough covering login, all 3 planted alerts, cases, raw evidence, process ancestry, live AI triage, execution trace, analyst review/override, and audit records |
| **[SECURITY.md](SECURITY.md)** | Implemented security controls, secret configuration, `.gitignore` audit, and honest prototype limitations |
| **[TEST_REPORT.md](TEST_REPORT.md)** | Re-verified automated backend (`pytest`), frontend (`oxlint`, `node --test`, `vite build`), Docker Compose, persistence, and clean-install validation results |
| **[ACCURACY_REPORT.md](ACCURACY_REPORT.md)** | Independent ground-truth evaluation separating deterministic rules, live `qwen2.5:1.5b` triage, and evidence citation validation with sample-size limitations |
| **[TROUBLESHOOTING.md](TROUBLESHOOTING.md)** | Operational fixes for Docker, ports, PostgreSQL credentials, Ollama connectivity/models/timeouts, login lockouts, and log inspection |
| **[RELEASE_NOTES.md](RELEASE_NOTES.md)** | Day 4 release summary, breaking/packaging notes, and verification scope |
| **[screenshots/](screenshots/)** | Genuine UI screenshots captured from the SentinelDesk UI |
| **[evidence/](evidence/)** | Sanitized machine-readable and Markdown accuracy evaluation evidence |
| **[release/](release/)** | Release metadata / packaging manifest (no `.env` or secret files) |

## Repository Links

- Main project overview: [../README.md](../README.md)
- Root Changelog: [../CHANGELOG.md](../CHANGELOG.md)
- Root Security Policy: [../SECURITY.md](../SECURITY.md)
- Environment Template: [../.env.example](../.env.example)
- Docker Compose Definition: [../docker-compose.yml](../docker-compose.yml)
- Windows & POSIX Setup Scripts: [../setup.ps1](../setup.ps1) · [../setup.sh](../setup.sh)
- Application Container Build: [../day1/Dockerfile](../day1/Dockerfile) · [../day1/docker-entrypoint.sh](../day1/docker-entrypoint.sh)
- Sample Loader & Analyst CLI: [../day1/backend/app/ingestion/load_sample.py](../day1/backend/app/ingestion/load_sample.py) · [../day1/backend/app/auth/cli.py](../day1/backend/app/auth/cli.py)
- Accuracy Evaluator: [../day1/scripts/evaluate_accuracy.py](../day1/scripts/evaluate_accuracy.py)

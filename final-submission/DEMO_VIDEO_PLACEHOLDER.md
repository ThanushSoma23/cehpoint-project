# Demonstration Video — Pending Recording

A **2–5 minute demonstration video** of SentinelDesk (`v1.2.0`) will be added to this submission folder after recording is completed.

## Planned Walkthrough Coverage

When recorded, the video will demonstrate:

1. **One-command Docker deployment & health check** (`setup.ps1` / `docker compose`, PostgreSQL 16 + FastAPI + local Ollama `qwen2.5:1.5b`).
2. **Authentication & team registration** (Sign In and **Create Account** at `#/register` with atomic first-admin / subsequent-analyst assignment).
3. **Alert queue & incident inspection** (`SD-RULE-001` SSH brute-force-then-success, `SD-RULE-002` privileged account creation, `SD-RULE-003` suspicious PowerShell ancestry).
4. **Bounded local AI triage & evidence verification** (running `Investigate with AI`, inspecting read-only tool traces, and verifying database-grounded `event_id` citations).
5. **Analyst workbench & reporting** (human accept/override decisions, case lifecycle transitions, audit timeline, and daily HTML/PDF security report export).

For written walkthrough steps, see [`../day4/DEMO_GUIDE.md`](../day4/DEMO_GUIDE.md).

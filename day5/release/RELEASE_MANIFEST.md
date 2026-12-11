# SentinelDesk `v1.1.0-day5` Release Packaging Manifest

- **Release Version:** `1.1.0-day5`
- **Archive Filename:** `day5/release/sentineldesk-v1.1.0-day5.zip`
- **Preserved Day 4 Baseline Archive:** `day4/release/sentineldesk-v1.0.0-day4.zip` (unmodified)
- **Sample Data Mechanism:** Included via [`day1/backend/app/ingestion/load_sample.py`](../../day1/backend/app/ingestion/load_sample.py) and deterministic generator (`seed=42`, 20,000 events)

## Included Paths

- Root deployment & setup: `README.md`, `CHANGELOG.md`, `SECURITY.md`, `LICENSE`, `.env.example`, `.gitignore`, `docker-compose.yml`, `setup.ps1`, `setup.sh`
- Application source (`day1/`): `Dockerfile`, `docker-entrypoint.sh`, `.dockerignore`, `.env.example`, `docker-compose.yml`, `CHANGELOG.md`, `backend/` (including Day 5 `OPEN`->`UNTRIAGED` fallback fixes and `125` tests), `frontend/` (with Day 5 UI polish), `scripts/`, `docs/`, `data/reputation/`, `screenshots/`
- Prior stage documentation: `day2/`, `day3/`, `day4/` (guides, reports, evidence, screenshots, release metadata excluding `.zip`)
- Day 5 final report & release metadata: `day5/README.md`, `day5/release/VERSION`, `day5/release/RELEASE_MANIFEST.md`

## Excluded Paths (Clean Release Hygiene)

- `.git/`
- `.env`, `day1/.env`, `*.pem`, `*.key`, `*.secret`, `*.token`
- `.venv/`, `venv/`, `__pycache__/`, `.pytest_cache/`, `*.pyc`
- `day1/frontend/node_modules/`, `day1/frontend/dist/`
- Local SQLite databases (`*.db`, `*.sqlite*`)
- Generated telemetry & temporary reports (`day1/data/generated/*`, `*.log`, `*.tmp`)
- Recursive archive files (`*.zip`, including `day4/release/*.zip` and `day5/release/*.zip`)

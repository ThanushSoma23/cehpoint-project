#!/bin/sh
set -eu

# Initialize/migrate database schema automatically on container startup
python -c "from app.config import settings; settings.resolve_signing_secret(); from app.database import init_db; init_db()"

exec "$@"

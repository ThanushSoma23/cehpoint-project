# Stage 1: Build production React + TypeScript + Vite frontend
FROM node:24-alpine AS frontend-builder

WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY frontend/ ./
# Empty VITE_API_BASE_URL ensures browser requests go to same-origin /api/v1/*
ARG VITE_API_BASE_URL=""
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}
RUN npm run build

# Stage 2: FastAPI + Uvicorn + LangGraph runtime serving API and compiled SPA
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/backend:/app \
    SERVE_FRONTEND=true \
    FRONTEND_DIST_DIR=/app/frontend/dist

WORKDIR /app

RUN groupadd --gid 10001 sentineldesk \
    && useradd --uid 10001 --gid sentineldesk --create-home --shell /bin/sh sentineldesk

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend /app/backend
COPY generator /app/generator
COPY scripts /app/scripts
COPY data/reputation /app/data/reputation
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN mkdir -p /app/data/generated /app/data/raw /app/reports \
    && chmod +x /usr/local/bin/docker-entrypoint.sh \
    && chown -R sentineldesk:sentineldesk /app

USER sentineldesk

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3)" || exit 1

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]

# Backend image for API, migrations and federation nodes. Build context: repository root.
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv PATH=/opt/venv/bin:$PATH
RUN pip install --no-cache-dir uv==0.13.7
WORKDIR /app/backend
COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY backend/ ./
COPY fixtures/ /app/fixtures/
RUN useradd --system --uid 10001 --home /nonexistent cs && chown -R root:root /app && chmod -R a+rX /app
USER 10001
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]

# Worker image: adds pinned scanner binaries copied from their official images (no Docker socket needed).
FROM zricethezav/gitleaks:v8.30.1 AS gitleaks
FROM ghcr.io/google/osv-scanner:v2.7.1 AS osv
FROM aquasec/trivy:0.76.2 AS trivy

FROM base AS worker
ENV HOME=/tmp SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off
USER root
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=osv /osv-scanner /usr/local/bin/osv-scanner
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
RUN uv pip install --python /opt/venv/bin/python --no-cache semgrep==1.187.0
USER 10001
CMD ["python", "-m", "app.worker"]

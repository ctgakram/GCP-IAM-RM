# One image definition for all four backend services; SERVICE selects the app.
#   docker build --build-arg SERVICE=ingestion -t ingestion ./backend
FROM python:3.12-slim

ARG SERVICE
ENV SERVICE=${SERVICE} \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the whole backend package tree. Tests, virtualenvs and caches are excluded by
# .dockerignore (local builds) and .gcloudignore (Cloud Build uploads).
COPY . .

RUN useradd --create-home --uid 10001 appuser
USER appuser

# Shell form so ${SERVICE} and ${PORT} (set by Cloud Run) are expanded at runtime.
CMD exec uvicorn "${SERVICE}.main:app" --host 0.0.0.0 --port "${PORT}"

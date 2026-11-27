# Registry image: API, outbox worker, containment worker, jobs and the migration runner.
# Build context is the service root (the repository root):
#   docker build -f deploy/Dockerfile -t <image> .
# Deploy/Dockerfile.dockerignore keeps tests, fixtures and local files out of the image.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 REGISTRY_MIGRATION_PROFILE=production
WORKDIR /app
COPY deploy/requirements.txt deploy/requirements-fastapi.txt /tmp/
RUN pip install --no-cache-dir -r /tmp/requirements.txt -r /tmp/requirements-fastapi.txt && rm /tmp/requirements*.txt
COPY . /app
# No secret is baked in: every key, password and token comes from the stack environment.
RUN useradd --system --uid 10001 --no-create-home registry && mkdir -p /state && chown registry /state
USER registry
# Every service names its own command; there is no default process and migrations never run at start.
CMD ["python", "-c", "import sys; sys.exit('set the service command, for example python deploy/bind.py server.py')"]

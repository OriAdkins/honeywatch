# syntax=docker/dockerfile:1
FROM python:3.13-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Pick up OS security fixes newer than the base image, and drop pip: the app never installs
# anything at runtime, so it's only attack surface (and a frequent Trivy finding).
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip
# Run as an unprivileged user, with one writable directory for the default SQLite database
# (compose overrides this with Postgres; /srv itself stays root-owned and read-only to the app).
RUN useradd --system --uid 10001 --no-create-home appuser \
 && mkdir -p /srv/data && chown appuser /srv/data
ENV HONEYWATCH_DATABASE_URL=sqlite:////srv/data/honeywatch.db
WORKDIR /srv
COPY --from=builder /install /usr/local
COPY app ./app
COPY frontend ./frontend
COPY scripts ./scripts
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status==200 else 1)"
# --proxy-headers so rate limiting sees the real client IP behind the reverse proxy
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]

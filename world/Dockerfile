FROM python:3.12-slim-bookworm
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
COPY worldsim /app/worldsim
COPY make-certs.sh /app/make-certs.sh
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1
# Run with the caller's uid (see compose.yaml) so logs written to the bind mount stay readable.
ENTRYPOINT ["python", "-m", "worldsim"]

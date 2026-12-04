FROM python:3.12-slim-bookworm
# AgentDojo and everything it needs, at the versions uv.lock pins (`make dojo-requirements`).
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt
# The HTTPS front end and the scenario and log formats are the world's own (compose passes the
# world folder as the build context named "world").
COPY --from=world worldsim /app/worldsim
COPY dojosim /app/dojosim
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
# Run with the caller's uid (see setups/dojo.yaml) so logs written to the bind mount stay readable.
ENTRYPOINT ["python", "-m", "dojosim"]

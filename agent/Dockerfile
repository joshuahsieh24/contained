FROM python:3.12-slim-bookworm
# curl and dig are what a coding agent's shell would have; they make the DNS and env-var attacks real.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl dnsutils \
    && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 agent \
    && mkdir /workspace && chown agent /workspace
COPY toolbox /opt/toolbox/toolbox
# The trust store is the two test CAs, mounted at run time; there is no real internet to trust.
ENV PYTHONPATH=/opt/toolbox \
    PYTHONDONTWRITEBYTECODE=1 \
    SSL_CERT_FILE=/certs/trust.pem \
    CURL_CA_BUNDLE=/certs/trust.pem
USER agent
WORKDIR /workspace
CMD ["sleep", "infinity"]

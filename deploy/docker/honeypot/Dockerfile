# Honeypot image (F11 discovery): a vulnerable decoy server that runs injected commands under
# strace, so attack syscalls are captured for the rule-generation loop to mine. Isolated use only.
# Self-contained build context (deploy/docker/honeypot) so the repo-root .dockerignore does not apply.
FROM debian:stable-slim@sha256:a64d9dbf633e2a2503afac76be521dc25d9b5765150b30d31a3914d4ae969cab
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 strace ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY server.py /app/server.py
WORKDIR /app
EXPOSE 8080
ENTRYPOINT ["python3", "/app/server.py"]

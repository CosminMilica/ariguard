# Image for the autonomous rule-generation loop (F11), run as a CronJob. It carries the compiler,
# the curated + generated rule library and a labeled trace corpus; each run mines/ingests, links a
# bundle and PUTs it to the console (control plane) so agents hot-swap it. CPU-only, no LLM.
FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
WORKDIR /app

COPY compiler /app/compiler
# The fleet corpus (benign baseline + honeypot/attack) is the novelty-mining source; it is a dir of
# labeled *.jsonl, which trace.load reads directly.
COPY testdata/traces/fleet /app/corpus
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir ./compiler \
    && pip uninstall -y pip
USER 65532:65532

# Defaults; the CronJob overrides --console (and may add --feeds).
ENTRYPOINT ["ariguard-rulegen-loop"]
CMD ["--rules-dir=/app/compiler/rules", "--sigma-dir=/app/compiler/rules/sigma/generated", "--corpus=/app/corpus"]

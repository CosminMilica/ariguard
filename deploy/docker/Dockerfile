FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
COPY bin/ariguard-agent /usr/local/bin/ariguard-agent
COPY bin/ariguard.bpf.o /opt/ariguard/ariguard.bpf.o
COPY testdata/golden/policy-full.bin /opt/ariguard/policy.bin
ENTRYPOINT ["/usr/local/bin/ariguard-agent"]
CMD ["--object=/opt/ariguard/ariguard.bpf.o", "--bundle=/opt/ariguard/policy.bin"]

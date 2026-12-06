FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
COPY bin/ariguard-agent /usr/local/bin/ariguard-agent
COPY bin/ariguard.bpf.o /opt/ariguard/ariguard.bpf.o
COPY testdata/golden/policy-full.bin /opt/ariguard/policy.bin
ENTRYPOINT ["/usr/local/bin/ariguard-agent"]
CMD ["--object=/opt/ariguard/ariguard.bpf.o", "--bundle=/opt/ariguard/policy.bin"]

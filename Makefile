.PHONY: image kind-load help dev-up kubeconfig dev-down build build-bpf build-agent build-go build-compiler proto golden deploy load-policy demo-escape test fmt clean \
	cover ci ci-hygiene ci-unit ci-scenarios ci-contract ci-bpf ci-kernel ci-kernel-host compile-gen ci-rulegen ci-rulegen-host ci-e2e ci-security \
	ci-helm ci-helm-install ci-version chart-package verifier-baseline verifier-baseline-ci \
	ci-lab scenarios lab-vm-up lab-vm-down lab-up lab-down images-ghcr images-check images-digests images-scan images-sbom images-sign images-tag verify-images verify-release

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

dev-up: ## Provision the Linux dev VM (Lima) + kind cluster
	limactl start --name=ariguard --tty=false --timeout=20m deploy/lima/ariguard.yaml
	limactl stop ariguard && limactl start ariguard --tty=false --timeout=20m   # apply BPF LSM cmdline + docker group
	limactl shell ariguard -- bash -lc 'cd $(CURDIR) && kind create cluster --name ariguard-dev --config deploy/kind/cluster.yaml'
	$(MAKE) kubeconfig
	@echo "Dev VM ready. Enter with: limactl shell ariguard"

kubeconfig: ## Export the kind kubeconfig to ~/.kube/ariguard-dev.yaml (for kubectl/Lens on the host)
	@mkdir -p $(HOME)/.kube
	limactl shell ariguard -- kind get kubeconfig --name ariguard-dev > $(HOME)/.kube/ariguard-dev.yaml
	@chmod 600 $(HOME)/.kube/ariguard-dev.yaml
	@echo "Use: KUBECONFIG=$(HOME)/.kube/ariguard-dev.yaml kubectl get nodes  (or add the file in Lens)"

dev-down: ## Tear down the local dev environment
	-limactl shell ariguard -- kind delete cluster --name ariguard-dev
	-limactl stop ariguard
	limactl delete ariguard

build: build-bpf build-go build-compiler ## Build everything

BPF_OBJECT := bin/ariguard.bpf.o
EV_OBJECT  := bin/ariguard-ev.bpf.o

build-bpf: ## Build the Rust eBPF data plane into bin/ariguard.bpf.o and bin/ariguard-ev.bpf.o (Linux VM)
	cd bpf && cargo build --release
	@mkdir -p bin
	cp bpf/target/bpfel-unknown-none/release/ariguard $(BPF_OBJECT)
	cp bpf/target/bpfel-unknown-none/release/ariguard-ev $(EV_OBJECT)

HOST_ARCH    := $(shell go env GOARCH)
AGENT_ARCHES ?= $(HOST_ARCH)

build-agent: ## Static agent for Linux per AGENT_ARCHES into bin/linux_<arch>/; the host arch also at bin/ariguard-agent
	@for a in $(AGENT_ARCHES); do \
		echo "build-agent linux/$$a $(VERSION)"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$a go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" \
			-o bin/linux_$$a/ariguard-agent ./agent/cmd/ariguard-agent || exit 1; \
		file bin/linux_$$a/ariguard-agent | grep -q 'statically linked' \
			|| { file bin/linux_$$a/ariguard-agent; echo "bin/linux_$$a/ariguard-agent is not static"; exit 1; }; \
	done
	@if [ -f bin/linux_$(HOST_ARCH)/ariguard-agent ]; then cp bin/linux_$(HOST_ARCH)/ariguard-agent bin/ariguard-agent; fi

build-go: ## Build the Go agent + control-plane
	go build ./...

build-compiler: ## Install the Python rule compiler (editable)
	cd compiler && pip install -e .

proto: ## Generate Go + gRPC from proto/ into pkg/proto (needs buf; the plugins run via go tool)
	buf generate proto

golden: ## Regenerate the cross-language golden transition table
	cd compiler && $(PYTHON) -m ariguard_compiler.cli --rules-dir rules --out ../testdata/golden/policy.bin

bundle: ## Regenerate the full deploy bundle (all rules) baked into the agent image
	cd compiler && $(PYTHON) -m ariguard_compiler.cli --rules-dir rules --sigma-dir rules/sigma/generated --out ../testdata/golden/policy-full.bin

rulegen-loop: ## F11: one autonomous pass (mine + feeds + build) -> dry-run bundle; add CONSOLE=<url> to push
	cd compiler && $(PYTHON) -m ariguard_compiler.loop --rules-dir rules --sigma-dir rules/sigma/generated \
		--corpus ../testdata/traces/fleet $(if $(CONSOLE),--console $(CONSOLE),--dry-run --out /tmp/ariguard-loop.bin)

ingest: ## Fetch MITRE ATT&CK and regenerate the Linux technique catalog
	cd compiler && $(PYTHON) -m ariguard_compiler.ingest_attack --out ../compiler/techniques/attack-linux.yml

IMAGE ?= ariguard-agent:dev
RULEGEN_IMAGE ?= ariguard-rulegen:dev
HONEYPOT_IMAGE ?= ariguard-honeypot:dev
IMAGE_PLATFORM ?= linux/$(HOST_ARCH)
PLATFORMS ?= linux/amd64,linux/arm64

# Release / Helm
REGISTRY ?= ghcr.io/cosminmilica
VERSION ?= 0.0.0-dev
HELM_CHART ?= deploy/helm/ariguard
HELM_RELEASE ?= ariguard
HELM_NS ?= ariguard
# Values for helm-template/helm-install, e.g. HELM_ARGS="-f my-values.yaml" or HELM_ARGS="--set dev=true".
HELM_ARGS ?=

build-bench: ## Build the ariguard-bench performance CLI (Linux VM)
	GOOS=linux go build -o bin/ariguard-bench ./agent/cmd/ariguard-bench

bench: build-bench ## Run the performance benchmark suite against a live agent (in the VM, as root)
	bash tests/bench/run.sh

bench-go: ## Run the deterministic Go micro-benchmarks (CPU hot paths; no kernel, CI-safe)
	go test -run '^$$' -bench=. -benchmem ./pkg/fsm/...

fuzz: ## Fuzz the untrusted-input parser (control-plane bundle) for FUZZTIME (default 60s)
	go test -run '^$$' -fuzz=FuzzUnmarshalBundle -fuzztime=$(FUZZTIME) ./pkg/fsm/
FUZZTIME ?= 60s

image: ## Package the agent image (run make build-agent build-bpf golden first; in the VM)
	docker build --platform $(IMAGE_PLATFORM) -f deploy/docker/Dockerfile -t $(IMAGE) .

rulegen-image: ## Package the autonomous rule-generation CronJob image (F11)
	docker build --platform $(IMAGE_PLATFORM) -f deploy/docker/rulegen.Dockerfile -t $(RULEGEN_IMAGE) .

honeypot-image: ## Package the honeypot decoy image (F11 discovery; isolated cluster only)
	docker build --platform $(IMAGE_PLATFORM) -f deploy/docker/honeypot/Dockerfile -t $(HONEYPOT_IMAGE) deploy/docker/honeypot

kind-load: ## Load the agent image into the kind cluster (in the VM)
	kind load docker-image $(IMAGE) --name ariguard-dev

deploy: ## Deploy the DaemonSet (detect overlay) to the kind cluster (in the VM)
	kubectl apply -k deploy/k8s/overlays/detect

load-policy: ## Load a threat policy (POLICY=container-escape)
	@echo "TODO(phase-3): compile + push policy $(POLICY)"

demo-escape: ## Run the container-escape demo: detect-only, then --enforce (in the VM; needs `make image kind-load`)
	limactl shell ariguard -- bash -lc 'cd $(CURDIR) && deploy/demo-escape.sh'

test: ## Run all tests
	cargo test --manifest-path bpf/Cargo.toml -p ariguard-common   # from the root: skips the BPF target in bpf/.cargo
	go test ./...
	cd compiler && python -m pytest

# CI gates (docs/ci-plan.md). CI runs exactly these targets.
OBJECT_ENV := ARIGUARD_REQUIRE_OBJECT=1 ARIGUARD_OBJECT=$(CURDIR)/$(BPF_OBJECT) ARIGUARD_EV_OBJECT=$(CURDIR)/$(EV_OBJECT)
KERNEL ?= stable
BUF_AGAINST ?= .git\#ref=refs/remotes/origin/main,subdir=proto

ci: ci-hygiene ci-unit ci-contract ci-bpf ci-security ## Run every gate that needs no VM

ci-hygiene: ## G0: format + lint
	cd bpf && cargo fmt --check
	cd bpf && cargo clippy --release -- -D warnings
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	golangci-lint run ./...
	cd compiler && ruff check . ../testdata/scripts && ruff format --check . ../testdata/scripts
	buf lint proto
	shellcheck testdata/scripts/*.sh

PYTHON ?= python
COVER_MIN := 80.0
# Linux-only kernel glue, covered by ci-kernel; "[no statements]" packages are skipped too.
COVER_EXCLUDE := agent/cmd/ariguard-agent agent/cmd/ariguard-bench agent/internal/loader \
	agent/internal/audit/ringbuf agent/internal/policy/kmap \
	agent/internal/metrics/metricmap agent/internal/podsync/podmap \
	agent/internal/learn/learnring agent/internal/telemetry/sensor \
	agent/internal/fsmgc/statemap control-plane/cmd/ariguard-ctl \
	pkg/proto/ariguard/events/v1 pkg/proto/ariguard/fleet/v1
COVER_DIR := bin/cover

cover: ## Per-package coverage gate: Go + Python >= $(COVER_MIN)%
	@mkdir -p $(COVER_DIR)
	@fail=0; for pkg in $$(go list -f '{{.ImportPath}}' ./...); do \
		rel=$${pkg#$$(go list -m)/}; \
		case " $(COVER_EXCLUDE) " in *" $$rel "*) printf '%-45s skipped (excluded)\n' $$rel; continue;; esac; \
		rm -f $(COVER_DIR)/c.out; \
		out=$$(go test -count=1 -coverprofile=$(COVER_DIR)/c.out $$pkg) || { echo "$$out"; fail=1; continue; }; \
		if [ "$$(awk 'NR>1{n+=$$2} END{print n+0}' $(COVER_DIR)/c.out 2>/dev/null)" -eq 0 ]; then printf '%-45s skipped (no statements)\n' $$rel; continue; fi; \
		pct=$$(go tool cover -func=$(COVER_DIR)/c.out | tail -1 | awk '{print $$NF}' | tr -d %); \
		if awk "BEGIN{exit !($$pct >= $(COVER_MIN))}"; then st=ok; else st=FAIL; fail=1; fi; \
		printf '%-45s %5s%%  %s\n' $$rel $$pct $$st; \
	done; \
	cd compiler && $(PYTHON) -m pytest -q --cov=ariguard_compiler --cov-report=term --cov-fail-under=80 || fail=1; \
	exit $$fail

ci-unit: test cover ci-scenarios ## G1: unit tests + coverage gate
	$(PYTHON) -m pytest tests/meta
	python3 testdata/scripts/check_audit.py --self-test

ci-scenarios: ## Robot scenarios: dry run (syntax, keywords, arguments; nothing executes)
	$(PYTHON) -m robot --dryrun --pythonpath tests/scenarios/lib \
		--prerunmodifier tests/scenarios/quarantine.py --skiponfailure quarantined \
		--output NONE --report NONE --log NONE tests/scenarios

ci-contract: golden ## G2: generated artifacts fresh, contracts unbroken
	git diff --exit-code -- testdata/golden
	go mod tidy -diff
	buf generate proto
	git diff --exit-code -- pkg/proto
	@test -z "$$(git ls-files --others --exclude-standard -- pkg/proto)" || { echo "pkg/proto has untracked generated files"; exit 1; }
	buf breaking proto --against '$(BUF_AGAINST)'

ci-bpf: build-bpf ## G3: BPF object builds, ABI matches its BTF, instruction budget
	$(OBJECT_ENV) go test -count=1 ./pkg/fsm ./agent/internal/loader ./agent/internal/telemetry

VERIFIER_DIR      := $(CURDIR)/bin/verifier
VERIFIER_BASELINE := testdata/verifier/baseline.json
VERIFIER_KERNELS  := 5.15 6.1 6.6 6.12

# Verifier stats label; arm64 legs append -arm64 (ceiling check only, the baseline is x86).
KERNEL_LABEL ?= $(KERNEL)
HOST_LABEL   ?= host

ci-kernel: ## G4: load + chain tests + verifier stats on KERNEL in a VM (vimto; needs bin/ariguard.bpf.o)
	$(OBJECT_ENV) ARIGUARD_KERNEL=$(KERNEL_LABEL) ARIGUARD_VERIFIER_OUT=$(VERIFIER_DIR)/$(KERNEL_LABEL).json \
		vimto -kernel :$(KERNEL) -- go test -tags integration -count=1 -v ./agent/internal/integration

ci-kernel-host: ## G4: load + chain tests + verifier stats on the running kernel (sudo; needs bin/ariguard.bpf.o)
	go test -exec 'sudo env $(OBJECT_ENV) ARIGUARD_KERNEL=$(HOST_LABEL) ARIGUARD_VERIFIER_OUT=$(VERIFIER_DIR)/$(HOST_LABEL).json' \
		-tags integration -count=1 -v ./agent/internal/integration

verifier-baseline: ## Rewrite the verifier baseline from vimto runs on VERIFIER_KERNELS (needs bin/ariguard.bpf.o)
	@for k in $(VERIFIER_KERNELS); do \
		$(OBJECT_ENV) ARIGUARD_KERNEL=$$k ARIGUARD_VERIFIER_UPDATE=1 vimto -kernel :$$k -- \
			go test -tags integration -count=1 -run '^TestVerifierStats$$' ./agent/internal/integration || exit 1; \
	done

verifier-baseline-ci: ## Rewrite the verifier baseline from the kernel jobs' artifacts of CI run RUN (gh, jq)
	@test -n "$(RUN)" || { echo "usage: make verifier-baseline-ci RUN=<run id>"; exit 1; }
	rm -rf bin/verifier-ci && mkdir -p $(dir $(VERIFIER_BASELINE))
	gh run download $(RUN) -p 'arix-artifact-kernel-*' -D bin/verifier-ci
	for a in bin/verifier-ci/*/artifacts.tar.gz; do tar -xzf "$$a" -C "$$(dirname "$$a")"; done
	jq -S -s 'map(select(.baselined) | {(.kernel): ([.programs[] | select(.insns != null) | {(.program): {insns, peak_states}}] | add)}) | add' \
		bin/verifier-ci/*/bin/verifier/*.json > $(VERIFIER_BASELINE)

GEN_SIGMA_DIR := compiler/rules/sigma/generated
GEN_BUNDLE    := $(CURDIR)/bin/gen.bin
# sudo -E drops these on the GitHub runners, so ci-rulegen-host passes them through `sudo env`.
GATE_ENV      := ARIGUARD_GEN_BUNDLE=$(GEN_BUNDLE) ARIGUARD_REQUIRE_GATE=1

# compile-gen builds GEN_BUNDLE from the generated Sigma rules, skipping when the
# directory holds none yet (the behavioral gate then no-ops on the missing bundle).
compile-gen:
	@mkdir -p $(CURDIR)/bin
	@if ls $(GEN_SIGMA_DIR)/*.yml >/dev/null 2>&1 || ls $(GEN_SIGMA_DIR)/*.yaml >/dev/null 2>&1; then \
		cd compiler && $(PYTHON) -m ariguard_compiler.cli --sigma-dir rules/sigma/generated --out $(GEN_BUNDLE); \
	else \
		echo "compile-gen: no rules in $(GEN_SIGMA_DIR), skipping bundle compile"; \
		rm -f $(GEN_BUNDLE); \
	fi

ci-rulegen: compile-gen ## G10: compile generated Sigma rules, then run the behavioral gate in-kernel (vimto; needs bin/ariguard.bpf.o)
	$(OBJECT_ENV) $(GATE_ENV) vimto -kernel :$(KERNEL) -- go test -tags integration -run TestBehavioralGate -count=1 -v ./agent/internal/integration

ci-rulegen-host: compile-gen ## G10: compile generated Sigma rules, then run the behavioral gate on the running kernel (sudo; needs bin/ariguard.bpf.o)
	go test -exec 'sudo env $(OBJECT_ENV) $(GATE_ENV)' -tags integration -run TestBehavioralGate -count=1 -v ./agent/internal/integration

ci-e2e: build-bpf build-agent golden ## G5: detect + enforce end-to-end on the kind cluster (in the VM; needs a kill-capable BPF object)
	ARIGUARD_REQUIRE_E2E=1 go test -tags e2e -count=1 -v -timeout 40m ./test/e2e

SOAK_SECONDS ?= 300
ci-soak: build-bpf build-agent golden ## G5+: e2e exit check + sustained concurrent soak (flat memory, no drops, no false positives under load)
	ARIGUARD_REQUIRE_E2E=1 ARIGUARD_SOAK_SECONDS=$(SOAK_SECONDS) go test -tags e2e -count=1 -v -timeout 40m ./test/e2e

ci-security: ## G6: vulnerability, license and secret scans
	govulncheck ./...
	cd bpf && cargo deny check
	pip-audit --progress-spinner off ./compiler
	gitleaks git --redact --no-banner .

ci-console: ## G7: console backend tests + frontend build + image builds (separate module)
	cd console/backend && go build ./... && go test ./...
	cd console/frontend && npm ci && npm run test && npm run build
	docker build -t ariguard-console-backend:ci console/backend
	docker build -t ariguard-console-frontend:ci console/frontend

ci-version: ## Chart.yaml stays at version 0.0.0-dev / appVersion edge; releases set both when packaging
	@cv=$$(sed -n 's/^version: *//p' $(HELM_CHART)/Chart.yaml | tr -d '"'); \
	av=$$(sed -n 's/^appVersion: *//p' $(HELM_CHART)/Chart.yaml | tr -d '"'); \
	[ "$$cv" = 0.0.0-dev ] && [ "$$av" = edge ] || { echo "Chart.yaml version=$$cv appVersion=$$av, want 0.0.0-dev/edge"; exit 1; }; \
	echo "Chart.yaml at 0.0.0-dev/edge"

chart-package: ## Package the Helm chart as release VERSION=X.Y.Z into bin/
	@echo "$(VERSION)" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$$' || { echo "chart-package needs VERSION=X.Y.Z, got $(VERSION)"; exit 1; }
	@mkdir -p bin
	helm package $(HELM_CHART) --version $(VERSION) --app-version $(VERSION) -d bin

ci-helm: ci-version ## G8/P.7: Helm chart lint, safe-default checks and rendered-manifest schema validation
	helm lint $(HELM_CHART) --set dev=true
	HELM_CHART=$(HELM_CHART) HELM_RELEASE=$(HELM_RELEASE) HELM_NS=$(HELM_NS) testdata/scripts/helm-render-check.sh

HELM_KIND_TAG ?= ci
ci-helm-install: build-bpf build-agent golden ## G8: install the chart on kind with PSA baseline as the cluster default (docker, kind, helm)
	docker build --platform $(IMAGE_PLATFORM) -f deploy/docker/Dockerfile -t ariguard-agent:$(HELM_KIND_TAG) .
	docker build --platform $(IMAGE_PLATFORM) -t ariguard-console-backend:$(HELM_KIND_TAG) console/backend
	docker build --platform $(IMAGE_PLATFORM) -t ariguard-console-frontend:$(HELM_KIND_TAG) console/frontend
	docker build --platform $(IMAGE_PLATFORM) -f deploy/docker/rulegen.Dockerfile -t ariguard-rulegen:$(HELM_KIND_TAG) .
	TAG=$(HELM_KIND_TAG) testdata/scripts/helm-kind-install.sh

ci-lab: ## G11: lab safety: reaper tests, CloudFormation lint, OpenTofu validate, shellcheck
	$(PYTHON) -m pytest -q deploy/lab/aws/reaper
	cfn-lint deploy/lab/aws/lab-vpc.yaml
	tofu fmt -check -recursive deploy/lab/aws/baseline
	tofu -chdir=deploy/lab/aws/baseline init -backend=false -input=false
	tofu -chdir=deploy/lab/aws/baseline validate
	shellcheck deploy/lab/aws/lab.sh deploy/lima/lab-vm.sh

scenarios: ## Run the Robot scenarios; a tier this machine does not satisfy is refused (docs/lab-safety.md)
	$(PYTHON) -m robot --pythonpath tests/scenarios/lib --outputdir bin/scenarios \
		--prerunmodifier tests/scenarios/quarantine.py --prerunmodifier tests/scenarios/safety.py \
		--skiponfailure quarantined tests/scenarios

TTL ?= 4h
lab-vm-up: ## Create a throwaway lab VM for safety:vm-ephemeral scenarios (prints its name)
	deploy/lima/lab-vm.sh up

lab-vm-down: ## Delete a lab VM: make lab-vm-down NAME=ariguard-lab-...
	deploy/lima/lab-vm.sh down $(NAME)

lab-up: ## Create a cloud lab run the reaper deletes after TTL: make lab-up TTL=30m
	deploy/lab/aws/lab.sh up $(TTL)

lab-down: ## Delete a cloud lab run: make lab-down STACK=ariguard-lab-...
	deploy/lab/aws/lab.sh down $(STACK)

ci-compiler: ## G9: compiler tests + Sigma rules compile into a bundle that loads within the kernel limits
	cd compiler && $(PYTHON) -m pytest
	@mkdir -p $(CURDIR)/bin
	cd compiler && $(PYTHON) -m ariguard_compiler.cli --sigma-dir rules/sigma --out $(CURDIR)/bin/sigma.bin
	ARIGUARD_SIGMA_BUNDLE=$(CURDIR)/bin/sigma.bin go test ./pkg/fsm -run TestLoadSigmaBundle -count=1

fmt: ## Format all code
	cd bpf && cargo fmt
	go fmt ./...
	cd compiler && ruff format .

console-up: ## Build + run the AriGuard Console (backend+frontend+sqlite) at http://localhost:8080
	docker compose -f console/docker-compose.yml up --build

console-down: ## Stop the console
	docker compose -f console/docker-compose.yml down

console-backend: ## Run the console backend API locally on :8080 (UI: make console-frontend)
	cd console/backend && go run . --addr :8080

console-frontend: ## Run the console frontend dev server (Vite)
	cd console/frontend && npm install && npm run dev

## --- Helm ---
helm-lint: ## Lint the umbrella chart
	helm lint $(HELM_CHART)

helm-template: ## Render the chart to stdout (values from HELM_ARGS)
	helm template $(HELM_RELEASE) $(HELM_CHART) -n $(HELM_NS) $(HELM_ARGS)

helm-package: ## Package the chart into dist/
	helm package $(HELM_CHART) -d dist/

helm-install: ## Install/upgrade the release (images from $(REGISTRY), values from HELM_ARGS)
	helm upgrade --install $(HELM_RELEASE) $(HELM_CHART) -n $(HELM_NS) --create-namespace $(HELM_ARGS)

helm-uninstall: ## Remove the release
	helm uninstall $(HELM_RELEASE) -n $(HELM_NS)

## --- Images → GHCR (multi-arch with buildx; QEMU runs the RUN steps of the other arch) ---
IMAGES     := ariguard-agent ariguard-console-backend ariguard-console-frontend ariguard-rulegen
IMAGE_TAGS ?= $(VERSION)
comma      := ,
buildx      = docker buildx build --platform $(PLATFORMS) --push $(foreach t,$(IMAGE_TAGS),-t $(REGISTRY)/$(1):$(t)) $(2)

ghcr-login: ## docker login ghcr.io using a gh token with write:packages
	gh auth token | docker login ghcr.io -u $(shell gh api user -q .login) --password-stdin

images-ghcr: AGENT_ARCHES = $(subst linux/,,$(subst $(comma), ,$(PLATFORMS)))
images-ghcr: build-bpf build-agent ## Build + push the four images for PLATFORMS to REGISTRY, tagged IMAGE_TAGS (policy.bin is committed)
	$(call buildx,ariguard-agent,-f deploy/docker/Dockerfile .)
	$(call buildx,ariguard-rulegen,-f deploy/docker/rulegen.Dockerfile .)
	$(call buildx,ariguard-console-backend,console/backend)
	$(call buildx,ariguard-console-frontend,console/frontend)

images-check: ## Every image at the first IMAGE_TAGS tag has a manifest for each of PLATFORMS
	@for img in $(IMAGES); do \
		ref=$(REGISTRY)/$$img:$(firstword $(IMAGE_TAGS)); \
		have=$$(docker buildx imagetools inspect $$ref | awk '/Platform:/{print $$2}'); \
		for p in $(subst $(comma), ,$(PLATFORMS)); do \
			echo "$$have" | grep -qx "$$p" || { echo "$$ref: no $$p manifest"; exit 1; }; \
		done; \
		echo "$$ref: $$(echo $$have | tr ' ' ,)"; \
	done

IMAGE_REFS ?= $(foreach i,$(IMAGES),$(REGISTRY)/$(i):$(firstword $(IMAGE_TAGS)))
image_name  = n=$${ref\#\#*/}; n=$${n%@*}; n=$${n%:*}
platform_digest = docker buildx imagetools inspect --raw $(1) \
	| jq -r --arg a $(2) '.manifests[] | select(.platform.os == "linux" and .platform.architecture == $$a) | .digest'

images-digests: ## Each image at the first IMAGE_TAGS tag as <repo>@<index digest>, one per line in bin/images.txt
	@mkdir -p bin
	@for img in $(IMAGES); do \
		d=$$(docker buildx imagetools inspect $(REGISTRY)/$$img:$(firstword $(IMAGE_TAGS)) --format '{{.Manifest.Digest}}') || exit 1; \
		echo "$(REGISTRY)/$$img@$$d"; \
	done > bin/images.txt
	@cat bin/images.txt

images-scan: ## Trivy gate: no fixable CRITICAL vulnerability in any IMAGE_REFS image, for each of PLATFORMS
	@rc=0; for ref in $(IMAGE_REFS); do \
		for p in $(subst $(comma), ,$(PLATFORMS)); do \
			echo "trivy $$ref $$p"; \
			trivy image --quiet --image-src remote --scanners vuln --severity CRITICAL --ignore-unfixed --exit-code 1 \
				--platform $$p $$ref || rc=1; \
		done; \
	done; exit $$rc

images-sbom: ## SPDX SBOM per IMAGE_REFS image and platform into bin/sbom/<image>-<arch>.spdx.json
	@mkdir -p bin/sbom
	@for ref in $(IMAGE_REFS); do \
		$(image_name); \
		for p in $(subst $(comma), ,$(PLATFORMS)); do \
			out=bin/sbom/$$n-$${p#linux/}.spdx.json; \
			syft scan --quiet --platform $$p -o spdx-json=$$out registry:$$ref || exit 1; \
			echo "$$out"; \
		done; \
	done

images-sign: images-sbom ## cosign: sign each IMAGE_REFS digest (index + platforms) and attest each platform's SBOM
	@for ref in $(IMAGE_REFS); do \
		$(image_name); \
		cosign sign --yes --recursive $$ref || exit 1; \
		for p in $(subst $(comma), ,$(PLATFORMS)); do \
			a=$${p#linux/}; \
			d=$$($(call platform_digest,$$ref,$$a)); \
			[ -n "$$d" ] || { echo "$$ref: no $$p manifest"; exit 1; }; \
			cosign attest --yes --type spdxjson --predicate bin/sbom/$$n-$$a.spdx.json $${ref%@*}@$$d || exit 1; \
		done; \
	done

images-tag: ## Add TAGS to each IMAGE_REFS digest without rebuilding; fails if a tag ends up on another digest
	@for ref in $(IMAGE_REFS); do \
		for t in $(TAGS); do \
			docker buildx imagetools create --tag $${ref%@*}:$$t $$ref || exit 1; \
			got=$$(docker buildx imagetools inspect $${ref%@*}:$$t --format '{{.Manifest.Digest}}'); \
			[ "$$got" = "$${ref#*@}" ] || { echo "$${ref%@*}:$$t is $$got, want $${ref#*@}"; exit 1; }; \
			echo "$${ref%@*}:$$t -> $$got"; \
		done; \
	done

GH_REPO_SLUG := CosminMilica/ariguard
V            ?= edge
# arix signs from main; releases up to 0.2.0 were signed by SIGNER=$(GH_REPO_SLUG)/.github/workflows/release.yml.
SIGNER       ?= CosminMilica/arix/.github/workflows/pipeline.yml
COSIGN_ID    := --certificate-oidc-issuer https://token.actions.githubusercontent.com \
	--certificate-identity-regexp '^https://github.com/$(subst .,\.,$(SIGNER))@' \
	--certificate-github-workflow-repository $(GH_REPO_SLUG) \
	--certificate-github-workflow-ref refs/heads/main
GH_ATTEST    := gh attestation verify --repo $(GH_REPO_SLUG) --signer-workflow $(SIGNER)

verify-images: ## Verify the images at tag V (default edge, or V=X.Y.Z): signature, SBOM per platform, provenance
	@for img in $(IMAGES); do \
		ref=$(REGISTRY)/$$img:$(V); \
		cosign verify $(COSIGN_ID) $$ref > /dev/null || exit 1; \
		for p in $(subst $(comma), ,$(PLATFORMS)); do \
			d=$$($(call platform_digest,$$ref,$${p#linux/})); \
			[ -n "$$d" ] || { echo "$$ref: no $$p manifest"; exit 1; }; \
			cosign verify-attestation --type spdxjson $(COSIGN_ID) $(REGISTRY)/$$img@$$d > /dev/null || exit 1; \
		done; \
		$(GH_ATTEST) oci://$$ref > /dev/null || exit 1; \
		echo "$$ref: signed, SBOM attested for $(PLATFORMS), provenance OK"; \
	done

verify-release: verify-images ## verify-images, plus the signed chart and the release assets (checksums, signature, provenance) of V
	@cosign verify $(COSIGN_ID) $(REGISTRY)/charts/ariguard:$(V) > /dev/null
	@$(GH_ATTEST) oci://$(REGISTRY)/charts/ariguard:$(V) > /dev/null
	@echo "$(REGISTRY)/charts/ariguard:$(V): signed, provenance OK"
	@d=$$(mktemp -d) && gh release download v$(V) -R $(GH_REPO_SLUG) -D $$d && cd $$d && \
		cosign verify-blob $(COSIGN_ID) --bundle checksums.txt.sigstore.json checksums.txt && \
		shasum -a 256 -c checksums.txt && \
		for f in $$(awk '{print $$2}' checksums.txt); do $(GH_ATTEST) $$f > /dev/null || exit 1; done && \
		echo "v$(V): $$(wc -l < checksums.txt | tr -d ' ') release assets match the signed checksums.txt and have provenance ($$d)"

clean: ## Remove build artifacts
	cd bpf && cargo clean
	go clean ./...

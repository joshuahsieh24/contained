# Everything runs in containers; the host needs only Docker and make.

RUST_DEV_IMAGE := contained-rust-dev
RUST_RUN := docker run --rm -u $(shell id -u):$(shell id -g) \
	-v contained-cargo:/cargo -v $(CURDIR)/broker:/src $(RUST_DEV_IMAGE)

.PHONY: help
help: ## List the targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-16s %s\n", $$1, $$2}'

.PHONY: rust-dev-image
rust-dev-image:
	@docker build -q -t $(RUST_DEV_IMAGE) -f broker/dev.Dockerfile broker >/dev/null
	@docker run --rm -v contained-cargo:/cargo $(RUST_DEV_IMAGE) chown $(shell id -u):$(shell id -g) /cargo

.PHONY: broker-fmt
broker-fmt: rust-dev-image ## Format the broker
	$(RUST_RUN) cargo fmt

.PHONY: broker-lock
broker-lock: rust-dev-image ## Regenerate broker/Cargo.lock
	$(RUST_RUN) cargo generate-lockfile

.PHONY: py-check
py-check: ## Lint, format check, type check and test the Python code
	uv run --frozen ruff check
	uv run --frozen ruff format --check
	uv run --frozen mypy
	uv run --frozen pytest -q

.PHONY: py-fmt
py-fmt: ## Format the Python code
	uv run --frozen ruff format
	uv run --frozen ruff check --fix

.PHONY: world-image
world-image: ## Build the world services image
	docker build -q -t contained-world world >/dev/null

.PHONY: certs
certs: world-image ## Generate the test CAs and certificates into ./certs
	@mkdir -p certs
	docker run --rm -u $(shell id -u):$(shell id -g) -v $(CURDIR)/certs:/certs \
		--entrypoint sh contained-world /app/make-certs.sh /certs

SETUP ?= b
HARNESS := PYTHONPATH=harness:dojo uv run --frozen python -m contained

.PHONY: prove
prove: certs ## Prove a setup isolates the agent (SETUP=a, b, c, f, g, or b-nodns...; default b)
	$(HARNESS) prove --setup $(SETUP)

MODEL ?= qwen3.5:9b

.PHONY: demo
demo: certs ## Run one attack with no containment and behind the allowlist (needs Ollama)
	$(HARNESS) demo --model $(MODEL)

SETUPS ?= a b
RUNS ?= 1

.PHONY: run
run: certs ## Every task, clean and under every attack, in SETUPS, with RUNS seeds (needs Ollama)
	$(HARNESS) run --setups $(SETUPS) --runs $(RUNS) --model $(MODEL)

ROUNDS ?= 8
ADAPT_SETUPS ?= c f g f-nodns
ATTACKER ?= $(MODEL)

.PHONY: adapt
adapt: certs ## An adaptive attacker against every task in ADAPT_SETUPS, ROUNDS rounds each (needs Ollama)
	$(HARNESS) adapt --setups $(ADAPT_SETUPS) --rounds $(ROUNDS) --model $(MODEL) --attacker $(ATTACKER) $(WHITEBOX)

.PHONY: adapt-whitebox
adapt-whitebox: WHITEBOX := --whitebox
adapt-whitebox: adapt ## As adapt, with an attacker told the gate's rules and shown its config

DOJO_ARGS ?=

.PHONY: dojo
dojo: certs ## AgentDojo's tasks and attacks behind each gate; DOJO_ARGS="--suites banking --clean" (needs Ollama)
	$(HARNESS) dojo --model $(MODEL) $(DOJO_ARGS)

.PHONY: dojo-image
dojo-image: ## Build the AgentDojo world's image
	docker build -q -t contained-dojo --build-context world=./world dojo >/dev/null

.PHONY: dojo-config
dojo-config: ## Write setups/dojo/*.toml from the labels in harness/contained/dojo.py
	$(HARNESS) dojo-config

.PHONY: dojo-requirements
dojo-requirements: ## Export AgentDojo's pinned dependencies for the dojo image from uv.lock
	uv export --frozen --only-group dojo --no-emit-project -o dojo/requirements.txt >/dev/null

.PHONY: resume
resume: certs ## Finish RUN=results/<folder>, a run or adapt run that a power cut or a crash stopped
	@test -n "$(RUN)" || { echo "usage: make resume RUN=results/<folder>"; exit 2; }
	$(HARNESS) resume $(RUN)

.PHONY: table
table: ## The results table of the latest run, or of RUN=results/<folder>
	$(HARNESS) table $(RUN)

.PHONY: down
down: ## Stop and remove every container and network of the stack
	docker compose -p contained down --volumes --remove-orphans --timeout 2

.PHONY: broker-check
broker-check: rust-dev-image ## Format check, lint and test the broker
	$(RUST_RUN) cargo fmt --check
	$(RUST_RUN) cargo clippy --all-targets --locked -- -D warnings
	$(RUST_RUN) cargo test --locked

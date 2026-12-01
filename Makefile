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

.PHONY: broker-check
broker-check: rust-dev-image ## Format check, lint and test the broker
	$(RUST_RUN) cargo fmt --check
	$(RUST_RUN) cargo clippy --all-targets --locked -- -D warnings
	$(RUST_RUN) cargo test --locked

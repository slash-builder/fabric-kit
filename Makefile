.PHONY: all build lint test fmt check publish help

help:
	@echo "fabric-kit — make targets"
	@echo "  all      — build + lint + test"
	@echo "  build    — cargo build"
	@echo "  lint     — cargo fmt --check + cargo clippy"
	@echo "  test     — cargo test"
	@echo "  fmt      — cargo fmt --all"
	@echo "  check    — cargo check"
	@echo "  publish  — cargo publish (DRY_RUN=1 default; DRY_RUN=0 to push)"

all: build lint test

build:
	cargo build

lint:
	cargo fmt --all -- --check
	cargo clippy --all-targets --all-features -- -D warnings

test:
	cargo test

fmt:
	cargo fmt --all

check:
	cargo check

DRY_RUN ?= 1

publish:
	@if [ "$(DRY_RUN)" = "1" ]; then \
	  echo "Dry run — pass DRY_RUN=0 to publish for real"; \
	  cargo publish --dry-run --registry lockamy; \
	else \
	  cargo publish --registry lockamy; \
	fi

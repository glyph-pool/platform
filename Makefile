.PHONY: fmt fmt-check check test clippy lint run-gateway

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

check:
	cargo check --workspace --all-targets

test:
	cargo test --workspace

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

lint: fmt-check clippy

run-gateway:
	RUST_LOG=info cargo run --bin gateway

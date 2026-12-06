HOST_TARGET := $(shell rustc -vV | sed -n 's/host: //p')

.PHONY: build test lint clean

build:
	cargo build --release --target riscv64imac-unknown-none-elf -p ed25519-lock

test: build
	cargo test --target $(HOST_TARGET) -p tests -- --nocapture

lint:
	cargo clippy --release --target riscv64imac-unknown-none-elf -p ed25519-lock -- -D warnings
	cargo clippy --target $(HOST_TARGET) -p tests --tests -- -D warnings

clean:
	cargo clean

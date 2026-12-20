SHELL := /usr/bin/env bash

BIN_DIR := bin
DEMO_PORT ?= 18080
RELAYER_ADDR ?= :8080
RUST_BRIDGE_DIR := rust-pczt-bridge
RUST_BRIDGE_BIN := $(RUST_BRIDGE_DIR)/target/release/rust-pczt-bridge

.PHONY: build build-rust vet test test-all run-relayer demo demo-real-pczt clean

build:
	@mkdir -p $(BIN_DIR)
	go build -o $(BIN_DIR)/relayer ./cmd/relayer
	go build -o $(BIN_DIR)/client ./cmd/client

build-rust:
	PATH="$$HOME/.cargo/bin:$$PATH" cargo build --release --manifest-path $(RUST_BRIDGE_DIR)/Cargo.toml

vet:
	go vet ./...

test:
	go test -race -count=1 ./...

test-all:
	go test -race -count=1 ./...
	PATH="$$HOME/.cargo/bin:$$PATH" cargo test --release --manifest-path $(RUST_BRIDGE_DIR)/Cargo.toml

run-relayer:
	go run ./cmd/relayer --addr $(RELAYER_ADDR)

demo: build
	@set -euo pipefail; \
	./$(BIN_DIR)/relayer --addr "127.0.0.1:$(DEMO_PORT)" & \
	RELAYER_PID=$$!; \
	cleanup() { \
		if kill -0 "$$RELAYER_PID" 2>/dev/null; then \
			kill -TERM "$$RELAYER_PID" 2>/dev/null || true; \
			wait "$$RELAYER_PID" 2>/dev/null || true; \
		fi; \
	}; \
	trap cleanup EXIT INT TERM; \
	ready=0; \
	for _ in $$(seq 1 50); do \
		if ! kill -0 "$$RELAYER_PID" 2>/dev/null; then \
			echo "ERROR: relayer exited prematurely" >&2; \
			exit 1; \
		fi; \
		if curl -fsS --max-time 1 "http://127.0.0.1:$(DEMO_PORT)/health" >/dev/null 2>&1; then \
			ready=1; \
			break; \
		fi; \
		sleep 0.1; \
	done; \
	if [[ "$$ready" -ne 1 ]]; then \
		echo "ERROR: relayer did not become ready on 127.0.0.1:$(DEMO_PORT) within 5s" >&2; \
		exit 1; \
	fi; \
	./$(BIN_DIR)/client --relayer "http://127.0.0.1:$(DEMO_PORT)" --mode full-demo

demo-real-pczt: build build-rust
	@set -euo pipefail; \
	./$(BIN_DIR)/relayer --addr "127.0.0.1:$(DEMO_PORT)" --rust-bridge "$(RUST_BRIDGE_BIN)" & \
	RELAYER_PID=$$!; \
	cleanup() { \
		if kill -0 "$$RELAYER_PID" 2>/dev/null; then \
			kill -TERM "$$RELAYER_PID" 2>/dev/null || true; \
			wait "$$RELAYER_PID" 2>/dev/null || true; \
		fi; \
	}; \
	trap cleanup EXIT INT TERM; \
	ready=0; \
	for _ in $$(seq 1 50); do \
		if ! kill -0 "$$RELAYER_PID" 2>/dev/null; then \
			echo "ERROR: relayer exited prematurely" >&2; \
			exit 1; \
		fi; \
		if curl -fsS --max-time 1 "http://127.0.0.1:$(DEMO_PORT)/health" >/dev/null 2>&1; then \
			ready=1; \
			break; \
		fi; \
		sleep 0.1; \
	done; \
	if [[ "$$ready" -ne 1 ]]; then \
		echo "ERROR: relayer did not become ready on 127.0.0.1:$(DEMO_PORT) within 5s" >&2; \
		exit 1; \
	fi; \
	./$(BIN_DIR)/client --relayer "http://127.0.0.1:$(DEMO_PORT)" --mode real-pczt --rust-bridge "$(RUST_BRIDGE_BIN)" --timeout 60s

clean:
	rm -rf $(BIN_DIR)

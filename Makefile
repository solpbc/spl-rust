# spl-rust — SPL client library for Rust consumers
#
# The five-target contract: install, test, ci, format, clean.
# ci is the pre-commit gate and must be green before any commit.

CARGO ?= cargo
# A non-interactive shell (a CI runner, an agent session, a bare `make` over ssh)
# does not source the shell profile that puts rustup's shims on PATH, so `cargo`
# is simply absent and every target dies with a bare "No such file or directory".
# Put the toolchain bin dir on PATH here rather than relying on the caller's
# environment. Mirrors the sibling solstone-linux Makefile.
CARGO_HOME ?= $(HOME)/.cargo
CARGO_BIN_DIR := $(CARGO_HOME)/bin
export PATH := $(CARGO_BIN_DIR):$(PATH)

.PHONY: install test ci preflight fmt-check clippy deny targets size format clean

# Fail with a repair instruction rather than a bare ENOENT from whichever target
# happened to run first.
preflight:
	@command -v $(CARGO) >/dev/null 2>&1 || { \
		echo "error: cargo not found on PATH or in $(CARGO_BIN_DIR)" >&2; \
		echo "repair: install Rust via https://rustup.rs, or set CARGO_HOME to your toolchain root" >&2; \
		exit 1; \
	}

install: preflight
	@$(CARGO) fetch

test:
	@$(CARGO) test --workspace --all-targets

# The full gate. Every step is fail-closed; none may be skipped to get green.
ci: preflight fmt-check clippy test deny targets

fmt-check:
	@$(CARGO) fmt --all --check

clippy:
	@$(CARGO) clippy --workspace --all-targets -- -D warnings

deny:
	@$(CARGO) deny --all-features check licenses bans sources

# spl-core's purity is a mechanically enforced invariant, not a claim: it has no
# C build scripts and no platform dependency, so it must type-check for every
# consumer target from any host with only `rustup target add` — no cross C
# toolchain, no Apple SDK. Adding a C-dependent or platform-bound crate to
# spl-core turns this red, which is exactly the intent.
#
# spl-transport is checked on the host only. It pulls `aws-lc-sys`, whose C build
# script needs a real cross toolchain, and aarch64-apple-darwin cannot be built
# from a non-Apple host at all. Cross-target *compilation* proof for the
# transport tier belongs to each consumer's own release rail, which has the right
# hosts; `cargo deny`'s [graph] targets already proves the dependency graph
# resolves for all four here.
# spl-home is likewise host-only. It pulls rustls/aws-lc-rs, whose C build script
# needs the same real cross toolchain as spl-transport.
# spl-bridge is likewise host-only because its relay control plane pulls
# rustls/aws-lc-rs and therefore needs the same real cross toolchain.
CONSUMER_TARGETS = x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-apple-darwin x86_64-pc-windows-msvc

targets:
	@for t in $(CONSUMER_TARGETS); do \
		echo "== spl-core --target $$t"; \
		$(CARGO) check -p spl-core --target $$t || exit 1; \
	done
	@echo "== spl-transport (host)"
	@$(CARGO) check -p spl-transport
	@echo "== spl-home (host)"
	@$(CARGO) check -p spl-home
	@echo "== spl-bridge (host)"
	@$(CARGO) check -p spl-bridge
	@echo "== spl-client (host)"
	@$(CARGO) check -p spl-client

# Records the transport tier's contribution to a consumer's binary. Evidence for
# the release record, NOT a pass/fail threshold: its job is to make a future
# silent dependency bump visible, which a recorded baseline does on its own.
size:
	@$(CARGO) build --release --workspace
	@ls -l target/release/libspl_core.rlib target/release/libspl_transport.rlib 2>/dev/null || true

format:
	@$(CARGO) fmt --all

clean:
	@$(CARGO) clean

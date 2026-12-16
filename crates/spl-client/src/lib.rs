// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Safe cross-platform SPL/1 client integration facade over [`spl_core`] and
//! [`spl_transport`].
//!
//! Consumer `staticlib` crates (Android JNI, macOS/iOS Swift C-ABI shims) wrap
//! [`abi`] with their thin `extern "C"` boundary matching
//! `include/spl_client_ffi.h`. This crate itself enforces `#![forbid(unsafe_code)]`,
//! owns the shared bounded Tokio runtime and opaque handle registries, and
//! returns JSON envelopes inside [`zeroize::Zeroizing`].

#![forbid(unsafe_code)]

pub mod abi;
mod envelope;
pub mod keyed;
mod registry;

use std::sync::{Arc, OnceLock, RwLock};

use tokio::runtime::{Builder, Runtime};

pub use spl_transport::socket_util::HostResolver;

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static HOST_RESOLVER: RwLock<Option<Arc<dyn HostResolver>>> = RwLock::new(None);

/// Return the shared bounded 2-worker Tokio runtime for [`abi`] operations.
///
/// # Panics
///
/// Panics only if the OS refuses to spawn the runtime worker threads.
#[expect(
    clippy::expect_used,
    reason = "the shared client runtime is process-wide and cannot proceed if OS thread creation fails"
)]
pub(crate) fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("spl-client")
            .enable_all()
            .build()
            .expect("spl-client tokio runtime initialization")
    })
}

/// Register (or clear with `None`) a process-wide [`HostResolver`] used by
/// direct and relay TCP dials inside [`abi`].
///
/// This is a Rust-only hook intended for consumer `staticlib` crates (for
/// example Apple NAT64 `getaddrinfo(AI_DEFAULT)` adapters); it is intentionally
/// not exported in `include/spl_client_ffi.h`.
pub fn register_host_resolver(resolver: Option<Arc<dyn HostResolver>>) {
    let mut slot = HOST_RESOLVER
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *slot = resolver;
}

pub(crate) fn current_host_resolver() -> Option<Arc<dyn HostResolver>> {
    HOST_RESOLVER
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

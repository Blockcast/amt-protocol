//! AMT (Automatic Multicast Tunneling) Protocol Implementation
//!
//! This crate implements RFC 7450 - Automatic Multicast Tunneling for multiple platforms.
//! Supports WebAssembly, FFI (CGO, JNI), and UniFFI (iOS/macOS) targets.
//!
//! ## Overview
//!
//! AMT encapsulates PIM multicast traffic over unicast UDP tunnels, enabling
//! multicast reception in networks without native multicast routing.
//!
//! This implementation focuses on the **control plane**:
//! - AMT handshake (Discovery, Advertisement, Request, Query)
//! - IGMP/MLD report generation
//! - State machine management
//!
//! The **data plane** (packet parsing) is handled in TypeScript for zero-copy performance.
//!
//! ## Platform Support
//!
//! - **WASM** (default): For web browsers via wasm-bindgen
//! - **FFI**: For native platforms via C ABI (CGO for Go, JNI for Android)
//! - **UniFFI**: For iOS/macOS via uniffi

pub mod config;
pub mod constants;
pub mod driad;
pub mod error;
pub mod gateway;
pub mod igmp;
pub mod messages;
pub mod mld;
pub mod platform;
pub mod subscription;

#[cfg(feature = "wasm")]
pub mod wasm;

/// Private DRIAD decoders, re-exported for the out-of-tree `fuzz/` crate only.
///
/// Enabled by the `fuzzing` feature, which no shipping build turns on. These are
/// deliberately not part of the public API: they take raw RDATA rather than a
/// whole DNS message, so a caller reaching them directly would bypass the
/// transaction-ID, question, owner-name and class checks that make the message
/// path safe (BLO-28790).
#[cfg(feature = "fuzzing")]
pub mod fuzz_api {
    pub use crate::driad::fuzz_exports::{
        parse_amtrelay_candidate, parse_amtrelay_rdata, parse_dns_wire_name,
    };
}

#[cfg(feature = "ffi")]
pub mod ffi;

#[cfg(feature = "jni")]
pub mod jni;

pub use config::{AddressPredicate, AdvertisedAddress, AmtConfig};
pub use constants::*;
pub use driad::{DriadAddress, DriadCandidate, DriadRelayAddress, DriadResolver};
pub use error::{AmtError, Result};
pub use gateway::{AmtGateway, GatewayState, GroupInfo, GroupKey};
pub use igmp::{IgmpRecord, IgmpV3Report, RecordType};
pub use messages::{AmtMessage, MessageType};
pub use mld::{MldRecord, MldV2Report};
pub use platform::Platform;
pub use subscription::{Event, GroupState, SubscriptionManager};

// Re-export platform implementations based on features
#[cfg(feature = "wasm")]
pub use platform::wasm_platform::WasmPlatform;

#[cfg(feature = "ffi")]
pub use platform::ffi_platform::FfiPlatform;

#[cfg(feature = "native")]
pub mod native;

#[cfg(feature = "native")]
pub use native::NativePlatform;

#[cfg(test)]
mod lib_tests {
    use crate::*;

    #[test]
    fn subscription_manager_reachable_from_crate_root() {
        let _ = SubscriptionManager::<platform::test_platform::TestPlatform>::new;
        let _ = Event::HandshakeComplete;
    }
}

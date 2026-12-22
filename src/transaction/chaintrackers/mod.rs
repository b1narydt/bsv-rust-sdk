//! ChainTracker implementations for BSV network services.
//!
//! All implementations are feature-gated behind the `network` feature.

#[cfg(feature = "network")]
pub mod headers_client;
#[cfg(feature = "network")]
pub mod whats_on_chain;

/// Construct the default [`whats_on_chain::WhatsOnChainTracker`] for mainnet.
///
/// Mirrors TS `@bsv/sdk` `defaultChainTracker()`.
#[cfg(feature = "network")]
pub fn default_chain_tracker() -> whats_on_chain::WhatsOnChainTracker {
    whats_on_chain::WhatsOnChainTracker::new("main")
}

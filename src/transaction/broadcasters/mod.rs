//! Broadcaster implementations for BSV network services.
//!
//! All implementations are feature-gated behind the `network` feature.

#[cfg(feature = "network")]
pub mod arc;
#[cfg(feature = "network")]
pub mod arcade;
#[cfg(feature = "network")]
pub mod teranode;
#[cfg(feature = "network")]
pub(crate) mod util;
#[cfg(feature = "network")]
pub mod whats_on_chain;

/// Construct the default [`arc::ARC`] broadcaster for mainnet or testnet.
///
/// Mirrors TS `@bsv/sdk` `defaultBroadcaster(isTestnet, config)`.
#[cfg(feature = "network")]
pub fn default_broadcaster(is_testnet: bool, config: arc::ArcConfig) -> arc::ARC {
    let url = if is_testnet {
        "https://testnet.arc.gorillapool.io"
    } else {
        "https://arc.gorillapool.io"
    };
    arc::ARC::new(url, config)
}

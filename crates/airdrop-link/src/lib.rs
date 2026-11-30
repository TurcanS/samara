//! What the client (`airdrop`) and the root helper (`airdrop-helper`) both need to know, in
//! one place: the helper's API level and messages (docs/HELPER.md), the channels AirDrop runs
//! on, where OWL is installed, and what each Wi-Fi driver needs ([`driver::Profile`]).
//! Nothing here needs root.

pub mod channel;
pub mod driver;
pub mod msg;

/// Bumped whenever the helper gains something the client relies on (docs/HELPER.md §5).
pub const HELPER_API: u32 = 11;

/// Where OWL may be installed, in the order the helper takes them (first root-owned,
/// not group/world-writable, executable one).
pub const OWL_PATHS: [&str; 4] = ["/usr/lib/airdrop/owl", "/usr/local/lib/airdrop/owl", "/usr/local/bin/owl", "/usr/bin/owl"];

/// A usage string only OWL builds with the automatic rate ladders have (the oldest OWL this
/// client still drives at speed).
pub const OWL_AUTO_RATE_MARK: &[u8] = b"auto / auto-ht";

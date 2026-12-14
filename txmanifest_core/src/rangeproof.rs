//! The sizes of a message carried inside a confidential output's value rangeproof.
//!
//! The frame written after the Elements prefix is:
//!
//! ```text
//! magic "LRPM" (4B) | version u8 | len u16 LE | payload (len B) | crc32 u32 LE
//! ```
//!
//! Only the constants live here, for validation. `tx-manifest-lib` writes and reads the
//! frames.

/// Frame magic. Changing it forks the format.
pub const MAGIC: &[u8; 4] = b"LRPM";

/// Frame version.
pub const VERSION: u8 = 1;

/// Bytes of frame overhead around the payload: magic + version + len + crc32.
pub const FRAME_OVERHEAD: usize = 4 + 1 + 2 + 4;

/// Bytes Elements reserves at the front of the message: 32-byte asset id followed by
/// the 32-byte asset blinding factor.
pub const PREFIX_LEN: usize = 64;

/// Total rangeproof message capacity, in bytes.
///
/// `secp256k1_rangeproof_sign` rejects any message longer than `128 * (rings - 1)`.
/// With `RANGEPROOF_MIN_PRIV_BITS = 52` — what Elements always signs with, and what
/// the wallet's PSET builder therefore has to match — the mantissa is forced to 52,
/// giving `rings = (52 + 1) >> 1 = 26` and a cap of `128 * 25`. Asserted by
/// `capacity_is_exactly_as_derived` rather than taken on trust from the C source.
pub const MESSAGE_CAPACITY: usize = 3200;

/// Bytes available to a manifest's payload, after the Elements prefix and the framing.
pub const MAX_PAYLOAD: usize = MESSAGE_CAPACITY - PREFIX_LEN - FRAME_OVERHEAD;

/// The least a signed nostr event adds around its content: the `id`, `pubkey` and `sig`
/// hex, the field names and the punctuation, with no tags and a one-digit `created_at`.
/// A lower bound, so content that cannot fit even here is certain not to fit.
pub const NOSTR_ENVELOPE_MIN: usize = 333;

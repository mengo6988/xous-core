//! The only persistent storage the passkey has: 32-byte app-key slots.
//!
//! Slot numbers come from `passkey_demo_api` (shared with the hostile plugin and the keystore
//! slot lock, tickets 07 and 08). Indices are relative; the keystore adds base 384, so these are
//! absolute RRAM slots 512, 513 and 514. Relative 0..123 belong to dabao-console's BIO config
//! (`APP_BIO_*` in `libs/bao1x-api/src/offsets/dabao.rs`), so the passkey starts at 128.
//!
//! | relative slot | absolute | contents                                           | OpenSK store key |
//! |---------------|----------|----------------------------------------------------|------------------|
//! | 128           | 512      | master key, encryption half (`APPKEY_MASTER_KEYS[0]`)     | 2046 |
//! | 129           | 513      | master key, authentication half (`APPKEY_MASTER_KEYS[1]`) | 2046 |
//! | 130           | 514      | CredRandom seed (`APPKEY_CRED_RANDOM`)             | 2041             |
//!
//! OpenSK keeps 64 bytes of CredRandom (one half with UV, one without). We persist one 32-byte
//! seed and derive both halves with HMAC-SHA256 (see `ctap::storage::cred_random_secret`).
//!
//! First boot: a slot that has never been written reads back as all 0x00 or all 0xFF, depending on
//! the RRAM state. Both count as empty, so the key is generated and written. A random key hitting
//! either pattern has probability 2^-255, so nothing real is misread as empty.
//!
//! Everything else OpenSK stores (PIN hash, PIN retries, ...) lives in RAM (`crate::store`) and is
//! lost on reboot. AAGUID is a constant and the signature counter is always 0.

pub use passkey_demo_api::{APPKEY_CRED_RANDOM, APPKEY_MASTER_KEYS};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Error;

/// Persistent 32-byte slots. Keystore `AppKeyOp` on the board, a map in host tests.
pub trait AppKeys {
    fn read(&mut self, index: usize) -> Result<[u8; 32], Error>;
    fn write(&mut self, index: usize, value: &[u8; 32]) -> Result<(), Error>;
}

/// True for a slot that has never been written.
pub fn is_blank(value: &[u8; 32]) -> bool {
    value.iter().all(|&b| b == 0) || value.iter().all(|&b| b == 0xff)
}

/// Reads a slot, filling it with `generate()` first if it is blank. Reads back after writing so a
/// write that did not stick fails here instead of producing keys that vanish on reboot.
pub fn read_or_create(
    slots: &mut impl AppKeys,
    index: usize,
    generate: impl FnOnce() -> [u8; 32],
) -> Result<[u8; 32], Error> {
    let value = slots.read(index)?;
    if !is_blank(&value) {
        return Ok(value);
    }
    let fresh = generate();
    slots.write(index, &fresh)?;
    match slots.read(index)? {
        stored if stored == fresh => Ok(stored),
        _ => Err(Error),
    }
}

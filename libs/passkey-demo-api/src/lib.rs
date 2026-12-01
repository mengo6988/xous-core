//! Constants shared by `apps-dabao/passkey`, `apps-dabao/hostile-plugin` and the keystore slot lock.
//!
//! App-key indices are relative: the keystore adds `APPLICATION.get_base()` (384), so index 128 is
//! absolute RRAM slot 512. Each slot holds 32 bytes. Relative 0..123 are taken by dabao-console's
//! BIO config (`APP_BIO_*` in `libs/bao1x-api/src/offsets/dabao.rs`).
#![no_std]

/// CTAP master keys (64 bytes, OpenSK store key 2046) split over two slots.
pub const APPKEY_MASTER_KEYS: [usize; 2] = [128, 129];
/// CTAP `CRED_RANDOM_SECRET` (32 bytes, OpenSK store key 2041).
pub const APPKEY_CRED_RANDOM: usize = 130;
/// Every slot the passkey owns, in boot order. The keystore lock and attack 3 both use this.
pub const PASSKEY_APPKEY_SLOTS: [usize; 3] = [APPKEY_MASTER_KEYS[0], APPKEY_MASTER_KEYS[1], APPKEY_CRED_RANDOM];

/// Name the passkey registers under `demo-log` so the plugin can learn where the key lives.
/// This stands in for an attacker reading the serial log; the addresses are not the secret.
pub const SERVER_NAME_PASSKEY_DEMO: &str = "_Passkey demo info_";

/// Blocking scalar. Reply: `Scalar2(virtual address, physical address)` of the master-key buffer.
pub const OP_GET_KEY_ADDRESS: usize = 0;

/// One-line serial labels, so the Xous and baremetal logs cut together in the video.
pub const LABEL_ATTACK1: &str = "[ATTACK 1] read passkey key VA";
pub const LABEL_ATTACK2: &str = "[ATTACK 2] map_memory passkey PA";
pub const LABEL_ATTACK3: &str = "[ATTACK 3] keystore AppKeyOp on passkey slots";
pub const LABEL_KEY: &str = "[PASSKEY] master key";

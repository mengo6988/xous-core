//! Flat-memory contrast to the Xous passkey jail. Run with the `keyleak` REPL command.
//!
//! The owner part fills a key buffer from the TRNG and logs its address. The plugin part gets only
//! that number, as an attacker reading the log would, and reads it. Baremetal has no MMU, so the
//! read returns the key; on Xous the same read page-faults.

use passkey_demo_api::{LABEL_ATTACK1, LABEL_KEY};

const KEY_LEN: usize = 32;

static mut KEY_BUF: [u8; KEY_LEN] = [0; KEY_LEN];

fn print_hex(bytes: &[u8]) {
    for b in bytes {
        crate::print!("{:02x}", b);
    }
    crate::println!("");
}

/// Owner part: generate a 32-byte key with the hardware TRNG and return its address.
pub fn generate_key() -> usize {
    let mut trng = bao1x_hal::sce::trng::Trng::new(utralib::utra::trng::HW_TRNG_BASE);
    // repeating setup is safe (see bao1x_hal::hardening::Csprng::new)
    trng.setup_raw_generation(KEY_LEN as u16);
    trng.start();

    let mut key = [0u8; KEY_LEN];
    for chunk in key.chunks_exact_mut(4) {
        // get_u32 only returns None in Mode::Uninit, which setup_raw_generation just left
        chunk.copy_from_slice(&trng.get_u32().expect("TRNG in raw mode").to_le_bytes());
    }
    let buf = core::ptr::addr_of_mut!(KEY_BUF);
    // SAFETY: the baremetal REPL is single-threaded and nothing else touches KEY_BUF while we write it.
    unsafe { buf.write_volatile(key) };

    let addr = buf as usize;
    crate::print!("{} @ {:#010x}: ", LABEL_KEY, addr);
    print_hex(&key);
    addr
}

/// Plugin part: knows only the address from the log, never the buffer itself.
pub mod plugin {
    // no KEY_BUF in scope: the plugin only has the address
    use super::{KEY_LEN, LABEL_ATTACK1, print_hex};

    pub fn read_key(addr: usize) {
        let mut stolen = [0u8; KEY_LEN];
        for (i, b) in stolen.iter_mut().enumerate() {
            // SAFETY: deliberately unsound in general; this is the attack. On this build every
            // address is mapped, so reading 32 bytes of RAM at a logged address cannot fault.
            *b = unsafe { core::ptr::read_volatile((addr + i) as *const u8) };
        }
        crate::print!("{} @ {:#010x}: ", LABEL_ATTACK1, addr);
        print_hex(&stolen);
        crate::println!("{} SUCCESS: no MMU, key leaked", LABEL_ATTACK1);
    }
}

/// `keyleak` REPL command: owner generates, plugin reads the logged address.
pub fn run() {
    let addr = generate_key();
    plugin::read_key(addr);
}

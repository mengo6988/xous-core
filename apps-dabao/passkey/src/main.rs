//! FIDO2 passkey process: reads CTAPHID reports from `usb-bao1x` and answers them.
//! The loop is vault2's FIDO thread (`apps-baosec/vault2/src/main.rs`) without the vendor commands.
use std::time::Instant;

use passkey::env::xous::XousEnv;
use passkey::env::Env;
use passkey::Transport;
use xous_usb_hid::device::fido::RawFidoReport;

fn main() -> ! {
    log_server::init_wait().unwrap();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("passkey PID is {}", xous::process::id());

    // Fails if the keystore refuses the app-key slots (e.g. another process locked them first).
    let mut ctap = passkey::Ctap::new(XousEnv::new(), Instant::now())
        .unwrap_or_else(|e| panic!("passkey init failed, app-key slots unavailable: {:?}", e));
    log::info!("passkey ready");
    #[cfg(feature = "demo-log")]
    demo::start(ctap.env().app_keys());

    loop {
        match ctap.env().main_hid_connection().u2f_wait_incoming() {
            Ok(msg) => {
                ctap.update_timeouts(Instant::now());
                let replies = ctap.process_hid_packet(&msg.packet, Transport::MainHid, Instant::now());
                for packet in replies {
                    let mut reply = RawFidoReport::default();
                    reply.packet.copy_from_slice(&packet);
                    if let Err(e) = ctap.env().main_hid_connection().u2f_send(reply) {
                        log::error!("Error sending U2F packet: {:?}", e);
                    }
                }
            }
            Err(e) => log::warn!("FIDO listener got an error: {:?}", e),
        }
    }
}

/// Ticket 07 demo: publish where the master keys live so the hostile plugin attacks the real
/// address. The addresses are not the secret; the bytes are logged so the video can compare them
/// with what attack 3 steals.
#[cfg(feature = "demo-log")]
mod demo {
    use passkey::env::xous::KeystoreAppKeys;
    use passkey_demo_api::{LABEL_KEY, OP_GET_KEY_ADDRESS, SERVER_NAME_PASSKEY_DEMO};

    pub fn start(keys: &KeystoreAppKeys) {
        let (va, master_keys) = keys.demo_master_keys();
        let pa = xous::virt_to_phys(va).unwrap_or_else(|e| {
            log::error!("virt_to_phys(0x{:08x}) failed: {:?}", va, e);
            0
        });
        log::info!("[PASSKEY] key buffer VA 0x{:08x} PA 0x{:08x}", va, pa);
        // One line per master-key slot, in the baremetal demo's format, so each matches the
        // corresponding attack 3 line.
        for (i, key) in master_keys.iter().enumerate() {
            let hex: String = key.iter().map(|b| format!("{:02x}", b)).collect();
            log::info!("{} @ {:#010x}: {}", LABEL_KEY, va + i * key.len(), hex);
        }
        std::thread::spawn(move || serve(va, pa));
    }

    /// Answers `OP_GET_KEY_ADDRESS` off the FIDO thread, so a plugin can never stall CTAP.
    fn serve(va: usize, pa: usize) {
        let sid = match xous_names::XousNames::new()
            .and_then(|xns| xns.register_name(SERVER_NAME_PASSKEY_DEMO, None))
        {
            Ok(sid) => sid,
            Err(e) => {
                log::error!("demo server: can't register {}: {:?}", SERVER_NAME_PASSKEY_DEMO, e);
                return;
            }
        };
        loop {
            let msg = match xous::receive_message(sid) {
                Ok(msg) => msg,
                Err(e) => {
                    log::warn!("demo server: receive failed: {:?}", e);
                    continue;
                }
            };
            let reply = match &msg.body {
                xous::Message::BlockingScalar(s) if s.id == OP_GET_KEY_ADDRESS => {
                    xous::return_scalar2(msg.sender, va, pa)
                }
                // A blocking caller waits forever unless we answer; memory messages are returned
                // when `msg` drops, and plain scalars need nothing.
                xous::Message::BlockingScalar(s) => {
                    log::warn!("demo server: unknown opcode {}", s.id);
                    xous::return_scalar(msg.sender, 0)
                }
                other => {
                    log::warn!("demo server: ignoring opcode {}", other.id());
                    Ok(())
                }
            };
            if let Err(e) = reply {
                log::warn!("demo server: reply failed: {:?}", e);
            }
        }
    }
}

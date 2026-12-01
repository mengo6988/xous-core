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

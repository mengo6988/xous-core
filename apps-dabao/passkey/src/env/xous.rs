//! Board environment: USB HID from `usb-bao1x`, TRNG from `bao1x-hal-service`, persistent secrets
//! in keystore app-key slots. Cut down from vault2's `env/xous/mod.rs` (modals, PDDB, CTAP1 removed).
use std::time::Duration;

use ctap_crypto::rng256::XousRng256;
use passkey_demo_api::PASSKEY_APPKEY_SLOTS;
use xous_names::XousNames;
use xous_usb_hid::device::fido::*;

use crate::api::app_keys::{self, AppKeys};
use crate::api::attestation_store::{self, AttestationStore};
use crate::api::connection::{HidConnection, SendOrRecvError, SendOrRecvResult, SendOrRecvStatus};
use crate::api::customization::{CustomizationImpl, DEFAULT_CUSTOMIZATION};
use crate::api::key_store;
use crate::api::user_presence::{UserPresence, UserPresenceError, UserPresenceResult};
use crate::ctap::hid::{CtapHid, CtapHidCommand, KeepaliveStatus, ProcessedPacket};
use crate::env::Env;
use crate::store::Store;

/// BIO pin of the captouch pad (BIO pin 1 is port B pin 1). Ticket 02 has not picked the pad
/// yet; 1 is the default of dabao-console's `touch` command (`DEFAULT_TOUCH_PIN`).
#[cfg(not(feature = "debug-auto-approve"))]
const TOUCH_PIN: u8 = 1;
/// Pad sampling interval while waiting for a touch. Sleeping between reads leaves the CPU to
/// usb-bao1x instead of spinning like `Captouch::wait_touch` does.
#[cfg(not(feature = "debug-auto-approve"))]
const TOUCH_POLL: Duration = Duration::from_millis(10);

pub struct XousHidConnection {
    pub endpoint: usb_bao1x::UsbHid,
}

impl XousHidConnection {
    pub fn recv_with_timeout(&mut self, buf: &mut [u8; 64], timeout_delay: Duration) -> SendOrRecvStatus {
        match self.endpoint.u2f_wait_incoming_timeout(timeout_delay.as_millis() as u64) {
            Ok(msg) => {
                buf.copy_from_slice(&msg.packet);
                SendOrRecvStatus::Received
            }
            Err(_e) => SendOrRecvStatus::Timeout,
        }
    }

    pub fn u2f_wait_incoming(&self) -> Result<RawFidoReport, xous::Error> {
        self.endpoint.u2f_wait_incoming()
    }

    pub fn u2f_send(&self, msg: RawFidoReport) -> Result<(), xous::Error> {
        self.endpoint.u2f_send(msg)
    }
}

impl HidConnection for XousHidConnection {
    fn send_and_maybe_recv(&mut self, buf: &mut [u8; 64], _timeout: Duration) -> SendOrRecvResult {
        let mut reply = RawFidoReport::default();
        reply.packet.copy_from_slice(buf);
        match self.endpoint.u2f_send(reply) {
            Ok(()) => Ok(SendOrRecvStatus::Sent),
            Err(e) => {
                log::error!("FIDO error in sending: {:?}", e);
                Err(SendOrRecvError)
            }
        }
    }
}

/// App-key slots through the keystore's `AppKeyOp`, with a read cache.
///
/// `cache` holds the slots in `PASSKEY_APPKEY_SLOTS` order, so its first 64 bytes are the master
/// keys. It is boxed once at startup and never reallocated, so the key buffer keeps one virtual
/// address for the life of the process (ticket 07 reports that address).
pub struct KeystoreAppKeys {
    keystore: keystore::Keystore,
    cache: Box<[[u8; 32]; PASSKEY_APPKEY_SLOTS.len()]>,
    cached: [bool; PASSKEY_APPKEY_SLOTS.len()],
}

impl KeystoreAppKeys {
    pub fn new(xns: &XousNames) -> Self {
        KeystoreAppKeys {
            keystore: keystore::Keystore::new(xns),
            cache: Box::new([[0; 32]; PASSKEY_APPKEY_SLOTS.len()]),
            cached: [false; PASSKEY_APPKEY_SLOTS.len()],
        }
    }

    fn position(index: usize) -> Result<usize, app_keys::Error> {
        PASSKEY_APPKEY_SLOTS.iter().position(|&slot| slot == index).ok_or(app_keys::Error)
    }
}

impl AppKeys for KeystoreAppKeys {
    fn read(&mut self, index: usize) -> Result<[u8; 32], app_keys::Error> {
        let pos = Self::position(index)?;
        if !self.cached[pos] {
            self.cache[pos] = self.keystore.read_app_key(index).map_err(|e| {
                log::error!("keystore read of app-key slot {} failed: {:?}", index, e);
                app_keys::Error
            })?;
            self.cached[pos] = true;
        }
        Ok(self.cache[pos])
    }

    fn write(&mut self, index: usize, value: &[u8; 32]) -> Result<(), app_keys::Error> {
        let pos = Self::position(index)?;
        // Drop the cached copy first so the next read checks what RRAM actually holds.
        self.cached[pos] = false;
        self.keystore.write_app_key(index, value).map_err(|e| {
            log::error!("keystore write of app-key slot {} failed: {:?}", index, e);
            app_keys::Error
        })
    }
}

#[cfg(feature = "demo-log")]
impl KeystoreAppKeys {
    /// Virtual address of the key buffer and the two master-key slots it holds, for the demo log.
    /// Only meaningful after `storage::init` has filled the cache.
    pub fn demo_master_keys(&self) -> (usize, [[u8; 32]; 2]) {
        (self.cache.as_ptr() as usize, [self.cache[0], self.cache[1]])
    }
}

pub struct XousEnv {
    rng: XousRng256,
    store: Store,
    app_keys: KeystoreAppKeys,
    main_connection: XousHidConnection,
    /// Held for the life of the process: it owns a BIO core and FIFO3, which only one holder
    /// can have, so claiming it at boot keeps a later app from taking the pad.
    #[cfg(not(feature = "debug-auto-approve"))]
    touch: Option<bio_lib::captouch::Captouch>,
}

impl XousEnv {
    pub fn new() -> Self {
        let xns = XousNames::new().expect("can't connect to xous-names");
        XousEnv {
            rng: XousRng256::new(&xns),
            store: Store::default(),
            app_keys: KeystoreAppKeys::new(&xns),
            main_connection: XousHidConnection { endpoint: usb_bao1x::UsbHid::new() },
            #[cfg(not(feature = "debug-auto-approve"))]
            touch: bio_lib::captouch::Captouch::new(arbitrary_int::u5::new(TOUCH_PIN), None)
                .map_err(|e| log::error!("captouch on BIO pin {} unavailable: {:?}", TOUCH_PIN, e))
                .ok(),
        }
    }

    #[cfg(feature = "debug-auto-approve")]
    fn wait_for_user_presence(&mut self, _timeout: Duration, _cid: [u8; 4]) -> UserPresenceResult {
        log::warn!("user presence: auto-approved (debug-auto-approve)");
        Ok(())
    }

    /// Blocks until the pad is touched or `timeout` expires, sending KEEPALIVE(UPNEEDED) every
    /// `KEEPALIVE_DELAY` so the host keeps waiting.
    #[cfg(not(feature = "debug-auto-approve"))]
    fn wait_for_user_presence(&mut self, timeout: Duration, cid: [u8; 4]) -> UserPresenceResult {
        use std::time::Instant;
        let Some(pad) = self.touch.as_mut() else {
            log::error!("user presence: no captouch pad, declining");
            return Err(UserPresenceError::Declined);
        };
        // Calibrate right before waiting, as dabao-console's `touch wait-touch` does. A finger
        // already on the pad raises the baseline, so the user has to lift and touch again.
        match pad.calibrate(None) {
            Ok(baseline) if baseline != 0 => log::debug!("captouch baseline {}", baseline),
            // is_touched() asserts on a zero baseline, so treat it as a failed calibration
            other => {
                log::error!("captouch calibration failed: {:?}", other);
                return Err(UserPresenceError::Declined);
            }
        }
        log::info!("user presence: touch the pad (BIO pin {})", TOUCH_PIN);
        let start = Instant::now();
        let mut last_keepalive = start;
        loop {
            if self.touch.as_ref().is_some_and(|pad| pad.is_touched()) {
                log::info!("user presence: touched");
                return Ok(());
            }
            let now = Instant::now();
            if now.duration_since(start) >= timeout {
                log::info!("user presence: timed out after {:?}", timeout);
                return Err(UserPresenceError::Timeout);
            }
            if now.duration_since(last_keepalive) >= crate::KEEPALIVE_DELAY {
                self.send_keepalive_up_needed(crate::KEEPALIVE_DELAY, cid)?;
                last_keepalive = now;
            }
            std::thread::sleep(TOUCH_POLL);
        }
    }

    /// Sends one KEEPALIVE(UPNEEDED). It would return `Canceled` on a CTAPHID_CANCEL, but
    /// `send_and_maybe_recv` only sends (as in vault2), so today it only fails on a USB send error.
    #[cfg_attr(feature = "debug-auto-approve", allow(dead_code))]
    fn send_keepalive_up_needed(&mut self, timeout: Duration, cid: [u8; 4]) -> Result<(), UserPresenceError> {
        let keepalive_msg = CtapHid::keepalive(cid, KeepaliveStatus::UpNeeded);
        for mut pkt in keepalive_msg {
            match self.main_connection.send_and_maybe_recv(&mut pkt, timeout) {
                Ok(SendOrRecvStatus::Timeout) => {
                    log::debug!("Sending a KEEPALIVE packet timed out");
                }
                Err(_) => {
                    log::error!("Error sending KEEPALIVE packet");
                    return Err(UserPresenceError::Canceled);
                }
                Ok(SendOrRecvStatus::Sent) => {
                    log::trace!("Sent KEEPALIVE packet");
                }
                Ok(SendOrRecvStatus::Received) => {
                    // We only parse one packet, because we only care about CANCEL.
                    let (received_cid, processed_packet) = CtapHid::process_single_packet(&pkt);
                    if received_cid != cid {
                        log::debug!(
                            "Received a packet on channel ID {:?} while sending a KEEPALIVE packet",
                            received_cid,
                        );
                        return Ok(());
                    }
                    match processed_packet {
                        ProcessedPacket::InitPacket { cmd, .. } => {
                            if cmd == CtapHidCommand::Cancel as u8 {
                                log::debug!("User presence check cancelled");
                                return Err(UserPresenceError::Canceled);
                            } else {
                                log::debug!(
                                    "Discarded packet with command {} received while sending a KEEPALIVE packet",
                                    cmd,
                                );
                            }
                        }
                        ProcessedPacket::ContinuationPacket { .. } => {
                            log::debug!(
                                "Discarded continuation packet received while sending a KEEPALIVE packet",
                            );
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

impl UserPresence for XousEnv {
    fn check_init(&mut self) {}

    fn wait_with_timeout(&mut self, timeout: Duration, reason: Option<String>, cid: [u8; 4]) -> UserPresenceResult {
        log::info!("user presence requested: {}", reason.unwrap_or_default());
        self.wait_for_user_presence(timeout, cid)
    }

    fn check_complete(&mut self) {}
}

impl key_store::Helper for XousEnv {}

impl AttestationStore for XousEnv {
    fn get(
        &mut self,
        id: &attestation_store::Id,
    ) -> Result<Option<attestation_store::Attestation>, attestation_store::Error> {
        if !matches!(id, attestation_store::Id::Batch) {
            return Err(attestation_store::Error::NoSupport);
        }
        attestation_store::helper_get(self)
    }

    fn set(
        &mut self,
        id: &attestation_store::Id,
        attestation: Option<&attestation_store::Attestation>,
    ) -> Result<(), attestation_store::Error> {
        if !matches!(id, attestation_store::Id::Batch) {
            return Err(attestation_store::Error::NoSupport);
        }
        attestation_store::helper_set(self, attestation)
    }
}

pub struct Console {}

impl core::fmt::Write for Console {
    fn write_str(&mut self, string: &str) -> Result<(), core::fmt::Error> {
        log::info!("{}", string);
        Ok(())
    }
}

impl Env for XousEnv {
    type AttestationStore = Self;
    type AppKeys = KeystoreAppKeys;
    type Customization = CustomizationImpl;
    type HidConnection = XousHidConnection;
    type KeyStore = Self;
    type Rng = XousRng256;
    type UserPresence = Self;
    type Write = Console;

    fn rng(&mut self) -> &mut Self::Rng {
        &mut self.rng
    }

    fn user_presence(&mut self) -> &mut Self::UserPresence {
        self
    }

    fn store(&mut self) -> &mut Store {
        &mut self.store
    }

    fn app_keys(&mut self) -> &mut Self::AppKeys {
        &mut self.app_keys
    }

    fn key_store(&mut self) -> &mut Self {
        self
    }

    fn attestation_store(&mut self) -> &mut Self {
        self
    }

    fn write(&mut self) -> Self::Write {
        Console {}
    }

    fn customization(&self) -> &Self::Customization {
        &DEFAULT_CUSTOMIZATION
    }

    fn main_hid_connection(&mut self) -> &mut Self::HidConnection {
        &mut self.main_connection
    }
}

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

pub struct XousEnv {
    rng: XousRng256,
    store: Store,
    app_keys: KeystoreAppKeys,
    main_connection: XousHidConnection,
}

impl XousEnv {
    pub fn new() -> Self {
        let xns = XousNames::new().expect("can't connect to xous-names");
        XousEnv {
            rng: XousRng256::new(&xns),
            store: Store::default(),
            app_keys: KeystoreAppKeys::new(&xns),
            main_connection: XousHidConnection { endpoint: usb_bao1x::UsbHid::new() },
        }
    }

    /// Blocks until the user confirms presence or `timeout` expires.
    ///
    /// Ticket 06 replaces the body: poll the captouch pad, and between polls call
    /// `self.send_keepalive_up_needed(crate::KEEPALIVE_DELAY, cid)?` so the host does not time out.
    /// Auto-approve stays behind a `debug-auto-approve` feature.
    fn wait_for_user_presence(&mut self, _timeout: Duration, _cid: [u8; 4]) -> UserPresenceResult {
        log::info!("user presence: auto-approved");
        Ok(())
    }

    /// Sends one KEEPALIVE(UPNEEDED) and returns `Canceled` if the host sent CTAPHID_CANCEL.
    #[allow(dead_code)] // used by ticket 06's presence wait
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

//! Host-test environment: the CTAP core with an in-memory app-key map. No USB, no Xous services.
//!
//! The hosted keystore does not implement `AppKeyOp`, so `HostedAppKeys` stands in for the RRAM
//! slots. A slot that was never written reads as all zeros, like blank RRAM.
use std::collections::HashMap;
use std::time::Duration;

use ctap_crypto::rng256::ThreadRng256;

use crate::api::app_keys::{self, AppKeys};
use crate::api::attestation_store::{self, AttestationStore};
use crate::api::connection::{HidConnection, SendOrRecvResult, SendOrRecvStatus};
use crate::api::customization::{CustomizationImpl, DEFAULT_CUSTOMIZATION};
use crate::api::key_store;
use crate::api::user_presence::{UserPresence, UserPresenceResult};
use crate::env::Env;
use crate::store::Store;

/// Clone it out of one `HostedEnv` and into a new one to simulate a reboot.
#[derive(Clone, Default)]
pub struct HostedAppKeys(pub HashMap<usize, [u8; 32]>);

impl AppKeys for HostedAppKeys {
    fn read(&mut self, index: usize) -> Result<[u8; 32], app_keys::Error> {
        Ok(self.0.get(&index).copied().unwrap_or([0; 32]))
    }

    fn write(&mut self, index: usize, value: &[u8; 32]) -> Result<(), app_keys::Error> {
        self.0.insert(index, *value);
        Ok(())
    }
}

pub struct HostedEnv {
    rng: ThreadRng256,
    store: Store,
    app_keys: HostedAppKeys,
}

impl HostedEnv {
    pub fn new(app_keys: HostedAppKeys) -> Self {
        HostedEnv { rng: ThreadRng256 {}, store: Store::default(), app_keys }
    }
}

pub struct HostedWrite;

impl core::fmt::Write for HostedWrite {
    fn write_str(&mut self, _: &str) -> core::fmt::Result {
        Ok(())
    }
}

/// Auto-approves every presence check.
impl UserPresence for HostedEnv {
    fn check_init(&mut self) {}

    fn wait_with_timeout(&mut self, _timeout: Duration, _reason: Option<String>, _cid: [u8; 4]) -> UserPresenceResult {
        Ok(())
    }

    fn check_complete(&mut self) {}
}

impl HidConnection for HostedEnv {
    fn send_and_maybe_recv(&mut self, _buf: &mut [u8; 64], _timeout: Duration) -> SendOrRecvResult {
        Ok(SendOrRecvStatus::Sent)
    }
}

impl key_store::Helper for HostedEnv {}

impl AttestationStore for HostedEnv {
    fn get(
        &mut self,
        _id: &attestation_store::Id,
    ) -> Result<Option<attestation_store::Attestation>, attestation_store::Error> {
        attestation_store::helper_get(self)
    }

    fn set(
        &mut self,
        _id: &attestation_store::Id,
        attestation: Option<&attestation_store::Attestation>,
    ) -> Result<(), attestation_store::Error> {
        attestation_store::helper_set(self, attestation)
    }
}

impl Env for HostedEnv {
    type Rng = ThreadRng256;
    type UserPresence = Self;
    type AppKeys = HostedAppKeys;
    type KeyStore = Self;
    type AttestationStore = Self;
    type Write = HostedWrite;
    type Customization = CustomizationImpl;
    type HidConnection = Self;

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
        HostedWrite
    }

    fn customization(&self) -> &Self::Customization {
        &DEFAULT_CUSTOMIZATION
    }

    fn main_hid_connection(&mut self) -> &mut Self::HidConnection {
        self
    }
}

#![cfg_attr(rustfmt, rustfmt_skip)]
// Copyright2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::api::app_keys::AppKeys;
use crate::api::attestation_store::AttestationStore;
use crate::api::connection::HidConnection;
use crate::api::customization::Customization;
use crate::api::key_store::KeyStore;
use crate::api::user_presence::UserPresence;
use crate::store::Store;
use ctap_crypto::rng256::Rng256;

#[cfg(any(test, feature = "hosted"))]
pub mod hosted;
#[cfg(feature = "board-dabao")]
pub mod xous;

/// Describes what CTAP needs to function.
pub trait Env {
    type Rng: Rng256;
    type UserPresence: UserPresence;
    type AppKeys: AppKeys;
    type KeyStore: KeyStore;
    type Write: core::fmt::Write;
    type Customization: Customization;
    type HidConnection: HidConnection;
    type AttestationStore: AttestationStore;

    fn rng(&mut self) -> &mut Self::Rng;
    fn user_presence(&mut self) -> &mut Self::UserPresence;
    /// Volatile CTAP state (PIN etc.), lost on reboot.
    fn store(&mut self) -> &mut Store;
    /// Persistent secrets: master keys and the CredRandom seed.
    fn app_keys(&mut self) -> &mut Self::AppKeys;
    fn key_store(&mut self) -> &mut Self::KeyStore;
    fn attestation_store(&mut self) -> &mut Self::AttestationStore;

    /// Creates a write instance for debugging.
    ///
    /// This API doesn't return a reference such that drop may flush. This matches the Tock
    /// environment. Non-Tock embedded environments should use the defmt feature (to be implemented
    /// using the defmt crate) and ignore this API. Non-embedded environments may either use this
    /// API or use the log feature (to be implemented using the log crate).
    fn write(&mut self) -> Self::Write;

    fn customization(&self) -> &Self::Customization;

    /// I/O connection for sending packets implementing CTAP HID protocol.
    fn main_hid_connection(&mut self) -> &mut Self::HidConnection;
}

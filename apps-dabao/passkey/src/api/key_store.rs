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

use ctap_crypto::ecdsa::SecKey;
use ctap_crypto::rng256::Rng256;

use crate::api::app_keys::{self, AppKeys, APPKEY_MASTER_KEYS};
use crate::env::Env;

/// Provides storage for secret keys.
///
/// The default implementation keeps the master keys in app-key slots `APPKEY_MASTER_KEYS`.
pub trait KeyStore {
    /// Returns the AES key for key handles encryption.
    fn key_handle_encryption(&mut self) -> Result<[u8; 32], Error>;

    /// Returns the key for key handles authentication.
    fn key_handle_authentication(&mut self) -> Result<[u8; 32], Error>;

    /// Derives an ECDSA private key from a seed.
    ///
    /// The result is big-endian.
    fn derive_ecdsa(&mut self, seed: &[u8; 32]) -> Result<[u8; 32], Error>;

    /// Generates a seed to derive an ECDSA private key.
    fn generate_ecdsa_seed(&mut self) -> Result<[u8; 32], Error>;

    /// Resets the key store.
    fn reset(&mut self) -> Result<(), Error>;
}

/// Key store errors.
///
/// They are deliberately indistinguishable to avoid leaking information.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Error;

/// Implements a default key store using the environment rng and store.
pub trait Helper: Env {}

impl<T: Helper> KeyStore for T {
    fn key_handle_encryption(&mut self) -> Result<[u8; 32], Error> {
        Ok(get_master_keys(self)?.encryption)
    }

    fn key_handle_authentication(&mut self) -> Result<[u8; 32], Error> {
        Ok(get_master_keys(self)?.authentication)
    }

    fn derive_ecdsa(&mut self, seed: &[u8; 32]) -> Result<[u8; 32], Error> {
        match SecKey::from_bytes(seed) {
            None => Err(Error),
            Some(_) => Ok(*seed),
        }
    }

    fn generate_ecdsa_seed(&mut self) -> Result<[u8; 32], Error> {
        let mut seed = [0; 32];
        SecKey::gensk(self.rng()).to_bytes(&mut seed);
        Ok(seed)
    }

    fn reset(&mut self) -> Result<(), Error> {
        // Overwrite with fresh keys rather than blanking, so there is no window with empty slots.
        for index in APPKEY_MASTER_KEYS {
            let fresh = self.rng().gen_uniform_u8x32();
            self.app_keys().write(index, &fresh)?;
        }
        Ok(())
    }
}

/// Wrapper for master keys.
struct MasterKeys {
    /// Master encryption key.
    encryption: [u8; 32],

    /// Master authentication key.
    authentication: [u8; 32],
}

fn get_master_keys(env: &mut impl Env) -> Result<MasterKeys, Error> {
    let encryption = read_or_create(env, APPKEY_MASTER_KEYS[0])?;
    let authentication = read_or_create(env, APPKEY_MASTER_KEYS[1])?;
    Ok(MasterKeys { encryption, authentication })
}

fn read_or_create(env: &mut impl Env, index: usize) -> Result<[u8; 32], Error> {
    let fresh = env.rng().gen_uniform_u8x32();
    Ok(app_keys::read_or_create(env.app_keys(), index, || fresh)?)
}

impl From<app_keys::Error> for Error {
    fn from(_: app_keys::Error) -> Self {
        Error
    }
}

#![cfg_attr(rustfmt, rustfmt_skip)]
// Copyright2020-2021 Google LLC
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

use std::time::Instant;
use super::command::AuthenticatorClientPinParameters;
use super::data_formats::{
    ok_or_missing, ClientPinSubCommand, CoseKey, GetAssertionHmacSecretInput, PinUvAuthProtocol,
};
use super::pin_protocol::{verify_pin_uv_auth_token, PinProtocol, SharedSecret};
use super::response::{AuthenticatorClientPinResponse, ResponseData};
use super::status_code::Ctap2StatusCode;
use super::token_state::PinUvAuthTokenState;
use crate::api::customization::Customization;
use crate::ctap::storage;
use crate::env::Env;
use std::boxed::Box;
use std::str;
use std::string::String;
use std::vec::Vec;
use ctap_crypto::hmac::hmac_256;
use ctap_crypto::sha256::Sha256;
use ctap_crypto::Hash256;
#[cfg(test)]
use enum_iterator::IntoEnumIterator;
use ctap_crypto::rng256::Rng256;
use subtle::ConstantTimeEq;

/// The prefix length of the PIN hash that is stored and compared.
///
/// The code assumes that this value is a multiple of the AES block length, fits
/// an u8 and is at most as long as a SHA256. The value is fixed for all PIN
/// protocols.
pub const PIN_AUTH_LENGTH: usize = 16;

/// The length of the pinUvAuthToken used throughout PIN protocols.
///
/// The code assumes that this value is a multiple of the AES block length. It
/// is fixed since CTAP2.1, and the specification suggests that it coincides
/// with the HMAC key length. Therefore a change would require a more general
/// HMAC implementation.
pub const PIN_TOKEN_LENGTH: usize = 32;

/// The length of the encrypted PINs when received by SetPin or ChangePin.
///
/// The code assumes that this value is a multiple of the AES block length. It
/// is fixed since CTAP2.1.
const PIN_PADDED_LENGTH: usize = 64;

/// Decrypts the new_pin_enc and outputs the found PIN.
fn decrypt_pin(
    shared_secret: &dyn SharedSecret,
    new_pin_enc: Vec<u8>,
) -> Result<Vec<u8>, Ctap2StatusCode> {
    let decrypted_pin = shared_secret.decrypt(&new_pin_enc)?;
    if decrypted_pin.len() != PIN_PADDED_LENGTH {
        return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
    }
    // In CTAP 2.1, the specification changed. The new wording might lead to
    // different behavior when there are non-zero bytes after zero bytes.
    // This implementation consistently ignores those degenerate cases.
    Ok(decrypted_pin.into_iter().take_while(|&c| c != 0).collect())
}

/// Stores a hash prefix of the new PIN in the persistent storage, if correct.
///
/// The new PIN is passed encrypted, so it is first decrypted and stripped from
/// padding. Next, it is checked against the PIN policy. Last, it is hashed and
/// truncated for persistent storage.
fn check_and_store_new_pin(
    env: &mut impl Env,
    shared_secret: &dyn SharedSecret,
    new_pin_enc: Vec<u8>,
) -> Result<(), Ctap2StatusCode> {
    let pin = decrypt_pin(shared_secret, new_pin_enc)?;
    let min_pin_length = storage::min_pin_length(env)? as usize;
    let pin_length = str::from_utf8(&pin).unwrap_or("").chars().count();
    if pin_length < min_pin_length || pin.len() == PIN_PADDED_LENGTH {
        return Err(Ctap2StatusCode::CTAP2_ERR_PIN_POLICY_VIOLATION);
    }
    let mut pin_hash = [0u8; PIN_AUTH_LENGTH];
    pin_hash.copy_from_slice(&Sha256::hash(&pin[..])[..PIN_AUTH_LENGTH]);
    // The PIN length is always < PIN_PADDED_LENGTH < 256.
    storage::set_pin(env, &pin_hash, pin_length as u8)?;
    Ok(())
}

#[cfg_attr(test, derive(IntoEnumIterator))]
pub enum PinPermission {
    // All variants should use integers with a single bit set.
    MakeCredential = 0x01,
    GetAssertion = 0x02,
    CredentialManagement = 0x04,
    _BioEnrollment = 0x08,
    LargeBlobWrite = 0x10,
    AuthenticatorConfiguration = 0x20,
}

pub struct ClientPin {
    pin_protocol_v1: PinProtocol,
    pin_protocol_v2: PinProtocol,
    consecutive_pin_mismatches: u8,
    pin_uv_auth_token_state: PinUvAuthTokenState,
}

impl ClientPin {
    pub fn new(rng: &mut impl Rng256) -> ClientPin {
        ClientPin {
            pin_protocol_v1: PinProtocol::new(rng),
            pin_protocol_v2: PinProtocol::new(rng),
            consecutive_pin_mismatches: 0,
            pin_uv_auth_token_state: PinUvAuthTokenState::new(),
        }
    }

    /// Gets a reference to the PIN protocol of the given version.
    fn get_pin_protocol(&self, pin_uv_auth_protocol: PinUvAuthProtocol) -> &PinProtocol {
        match pin_uv_auth_protocol {
            PinUvAuthProtocol::V1 => &self.pin_protocol_v1,
            PinUvAuthProtocol::V2 => &self.pin_protocol_v2,
        }
    }

    /// Gets a mutable reference to the PIN protocol of the given version.
    fn get_mut_pin_protocol(
        &mut self,
        pin_uv_auth_protocol: PinUvAuthProtocol,
    ) -> &mut PinProtocol {
        match pin_uv_auth_protocol {
            PinUvAuthProtocol::V1 => &mut self.pin_protocol_v1,
            PinUvAuthProtocol::V2 => &mut self.pin_protocol_v2,
        }
    }

    /// Computes the shared secret for the given version.
    fn get_shared_secret(
        &self,
        pin_uv_auth_protocol: PinUvAuthProtocol,
        key_agreement: CoseKey,
    ) -> Result<Box<dyn SharedSecret>, Ctap2StatusCode> {
        self.get_pin_protocol(pin_uv_auth_protocol)
            .decapsulate(key_agreement, pin_uv_auth_protocol)
    }

    /// Checks the given encrypted PIN hash against the stored PIN hash.
    ///
    /// Decrypts the encrypted pin_hash and compares it to the stored pin_hash.
    /// Resets or decreases the PIN retries, depending on success or failure.
    /// Also, in case of failure, the key agreement key is randomly reset.
    fn verify_pin_hash_enc(
        &mut self,
        env: &mut impl Env,
        pin_uv_auth_protocol: PinUvAuthProtocol,
        shared_secret: &dyn SharedSecret,
        pin_hash_enc: Vec<u8>,
    ) -> Result<(), Ctap2StatusCode> {
        match storage::pin_hash(env)? {
            Some(pin_hash) => {
                if self.consecutive_pin_mismatches >= 3 {
                    return Err(Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_BLOCKED);
                }
                storage::decr_pin_retries(env)?;
                let pin_hash_dec = shared_secret
                    .decrypt(&pin_hash_enc)
                    .map_err(|_| Ctap2StatusCode::CTAP2_ERR_PIN_INVALID)?;

                if !bool::from(pin_hash.ct_eq(&pin_hash_dec)) {
                    // this lines ensures that the equality check above works in Rust v1.72.
                    log::trace!("ct_eq: {:?}", bool::from(pin_hash.ct_eq(&pin_hash_dec)));
                    self.get_mut_pin_protocol(pin_uv_auth_protocol)
                        .regenerate(env.rng());
                    if storage::pin_retries(env)? == 0 {
                        return Err(Ctap2StatusCode::CTAP2_ERR_PIN_BLOCKED);
                    }
                    self.consecutive_pin_mismatches += 1;
                    if self.consecutive_pin_mismatches >= 3 {
                        return Err(Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_BLOCKED);
                    }
                    return Err(Ctap2StatusCode::CTAP2_ERR_PIN_INVALID);
                }
            }
            // This status code is not explicitly mentioned in the specification.
            None => return Err(Ctap2StatusCode::CTAP2_ERR_PUAT_REQUIRED),
        }
        storage::reset_pin_retries(env)?;
        self.consecutive_pin_mismatches = 0;
        Ok(())
    }

    fn process_get_pin_retries(
        &self,
        env: &mut impl Env,
    ) -> Result<AuthenticatorClientPinResponse, Ctap2StatusCode> {
        Ok(AuthenticatorClientPinResponse {
            key_agreement: None,
            pin_uv_auth_token: None,
            retries: Some(storage::pin_retries(env)? as u64),
            power_cycle_state: Some(self.consecutive_pin_mismatches >= 3),
        })
    }

    fn process_get_key_agreement(
        &self,
        client_pin_params: AuthenticatorClientPinParameters,
    ) -> Result<AuthenticatorClientPinResponse, Ctap2StatusCode> {
        let key_agreement = Some(
            self.get_pin_protocol(client_pin_params.pin_uv_auth_protocol)
                .get_public_key(),
        );
        Ok(AuthenticatorClientPinResponse {
            key_agreement,
            pin_uv_auth_token: None,
            retries: None,
            power_cycle_state: None,
        })
    }

    fn process_set_pin(
        &mut self,
        env: &mut impl Env,
        client_pin_params: AuthenticatorClientPinParameters,
    ) -> Result<(), Ctap2StatusCode> {
        let AuthenticatorClientPinParameters {
            pin_uv_auth_protocol,
            key_agreement,
            pin_uv_auth_param,
            new_pin_enc,
            ..
        } = client_pin_params;
        let key_agreement = ok_or_missing(key_agreement)?;
        let pin_uv_auth_param = ok_or_missing(pin_uv_auth_param)?;
        let new_pin_enc = ok_or_missing(new_pin_enc)?;

        if storage::pin_hash(env)?.is_some() {
            return Err(Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID);
        }
        let shared_secret = self.get_shared_secret(pin_uv_auth_protocol, key_agreement)?;
        shared_secret.verify(&new_pin_enc, &pin_uv_auth_param)?;

        check_and_store_new_pin(env, shared_secret.as_ref(), new_pin_enc)?;
        storage::reset_pin_retries(env)?;
        Ok(())
    }

    fn process_change_pin(
        &mut self,
        env: &mut impl Env,
        client_pin_params: AuthenticatorClientPinParameters,
    ) -> Result<(), Ctap2StatusCode> {
        let AuthenticatorClientPinParameters {
            pin_uv_auth_protocol,
            key_agreement,
            pin_uv_auth_param,
            new_pin_enc,
            pin_hash_enc,
            ..
        } = client_pin_params;
        let key_agreement = ok_or_missing(key_agreement)?;
        let pin_uv_auth_param = ok_or_missing(pin_uv_auth_param)?;
        let new_pin_enc = ok_or_missing(new_pin_enc)?;
        let pin_hash_enc = ok_or_missing(pin_hash_enc)?;

        if storage::pin_retries(env)? == 0 {
            return Err(Ctap2StatusCode::CTAP2_ERR_PIN_BLOCKED);
        }
        let shared_secret = self.get_shared_secret(pin_uv_auth_protocol, key_agreement)?;
        let mut auth_param_data = new_pin_enc.clone();
        auth_param_data.extend(&pin_hash_enc);
        shared_secret.verify(&auth_param_data, &pin_uv_auth_param)?;
        self.verify_pin_hash_enc(
            env,
            pin_uv_auth_protocol,
            shared_secret.as_ref(),
            pin_hash_enc,
        )?;

        check_and_store_new_pin(env, shared_secret.as_ref(), new_pin_enc)?;
        self.pin_protocol_v1.reset_pin_uv_auth_token(env.rng());
        self.pin_protocol_v2.reset_pin_uv_auth_token(env.rng());
        Ok(())
    }

    fn process_get_pin_token(
        &mut self,
        env: &mut impl Env,
        client_pin_params: AuthenticatorClientPinParameters,
        now: Instant,
    ) -> Result<AuthenticatorClientPinResponse, Ctap2StatusCode> {
        let AuthenticatorClientPinParameters {
            pin_uv_auth_protocol,
            key_agreement,
            pin_hash_enc,
            permissions,
            permissions_rp_id,
            ..
        } = client_pin_params;
        let key_agreement = ok_or_missing(key_agreement)?;
        let pin_hash_enc = ok_or_missing(pin_hash_enc)?;
        if permissions.is_some() || permissions_rp_id.is_some() {
            return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
        }

        if storage::pin_retries(env)? == 0 {
            return Err(Ctap2StatusCode::CTAP2_ERR_PIN_BLOCKED);
        }
        let shared_secret = self.get_shared_secret(pin_uv_auth_protocol, key_agreement)?;
        self.verify_pin_hash_enc(
            env,
            pin_uv_auth_protocol,
            shared_secret.as_ref(),
            pin_hash_enc,
        )?;
        if storage::has_force_pin_change(env)? {
            return Err(Ctap2StatusCode::CTAP2_ERR_PIN_INVALID);
        }

        self.pin_protocol_v1.reset_pin_uv_auth_token(env.rng());
        self.pin_protocol_v2.reset_pin_uv_auth_token(env.rng());
        self.pin_uv_auth_token_state
            .begin_using_pin_uv_auth_token(now);
        self.pin_uv_auth_token_state.set_default_permissions();
        let pin_uv_auth_token = shared_secret.encrypt(
            env.rng(),
            self.get_pin_protocol(pin_uv_auth_protocol)
                .get_pin_uv_auth_token(),
        )?;

        Ok(AuthenticatorClientPinResponse {
            key_agreement: None,
            pin_uv_auth_token: Some(pin_uv_auth_token),
            retries: None,
            power_cycle_state: None,
        })
    }

    fn process_get_pin_uv_auth_token_using_uv_with_permissions(
        &self,
        // If you want to support local user verification, implement this function.
        // Lacking a fingerprint reader, this subcommand is currently unsupported.
        _client_pin_params: AuthenticatorClientPinParameters,
    ) -> Result<AuthenticatorClientPinResponse, Ctap2StatusCode> {
        // User verification is only supported through PIN currently.
        Err(Ctap2StatusCode::CTAP2_ERR_INVALID_SUBCOMMAND)
    }

    fn process_get_uv_retries(&self) -> Result<AuthenticatorClientPinResponse, Ctap2StatusCode> {
        // User verification is only supported through PIN currently.
        Err(Ctap2StatusCode::CTAP2_ERR_INVALID_SUBCOMMAND)
    }

    fn process_get_pin_uv_auth_token_using_pin_with_permissions(
        &mut self,
        env: &mut impl Env,
        mut client_pin_params: AuthenticatorClientPinParameters,
        now: Instant,
    ) -> Result<AuthenticatorClientPinResponse, Ctap2StatusCode> {
        // Mutating client_pin_params is just an optimization to move it into
        // process_get_pin_token, without cloning permissions_rp_id here.
        // getPinToken requires permissions* to be None.
        let permissions = ok_or_missing(client_pin_params.permissions.take())?;
        let permissions_rp_id = client_pin_params.permissions_rp_id.take();

        if permissions == 0 {
            return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
        }
        // This check is not mentioned protocol steps, but mentioned in a side note.
        if permissions & 0x03 != 0 && permissions_rp_id.is_none() {
            return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
        }

        let response = self.process_get_pin_token(env, client_pin_params, now)?;
        self.pin_uv_auth_token_state.set_permissions(permissions);
        self.pin_uv_auth_token_state
            .set_permissions_rp_id(permissions_rp_id);

        Ok(response)
    }

    /// Processes the authenticatorClientPin command.
    pub fn process_command(
        &mut self,
        env: &mut impl Env,
        client_pin_params: AuthenticatorClientPinParameters,
        now: Instant,
    ) -> Result<ResponseData, Ctap2StatusCode> {
        if !env.customization().allows_pin_protocol_v1()
            && client_pin_params.pin_uv_auth_protocol == PinUvAuthProtocol::V1
        {
            return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
        }
        let response = match client_pin_params.sub_command {
            ClientPinSubCommand::GetPinRetries => Some(self.process_get_pin_retries(env)?),
            ClientPinSubCommand::GetKeyAgreement => {
                Some(self.process_get_key_agreement(client_pin_params)?)
            }
            ClientPinSubCommand::SetPin => {
                self.process_set_pin(env, client_pin_params)?;
                None
            }
            ClientPinSubCommand::ChangePin => {
                self.process_change_pin(env, client_pin_params)?;
                None
            }
            ClientPinSubCommand::GetPinToken => {
                Some(self.process_get_pin_token(env, client_pin_params, now)?)
            }
            ClientPinSubCommand::GetPinUvAuthTokenUsingUvWithPermissions => Some(
                self.process_get_pin_uv_auth_token_using_uv_with_permissions(client_pin_params)?,
            ),
            ClientPinSubCommand::GetUvRetries => Some(self.process_get_uv_retries()?),
            ClientPinSubCommand::GetPinUvAuthTokenUsingPinWithPermissions => Some(
                self.process_get_pin_uv_auth_token_using_pin_with_permissions(
                    env,
                    client_pin_params,
                    now,
                )?,
            ),
        };
        Ok(ResponseData::AuthenticatorClientPin(response))
    }

    /// Verifies the HMAC for the pinUvAuthToken of the given version.
    pub fn verify_pin_uv_auth_token(
        &self,
        hmac_contents: &[u8],
        pin_uv_auth_param: &[u8],
        pin_uv_auth_protocol: PinUvAuthProtocol,
    ) -> Result<(), Ctap2StatusCode> {
        if !self.pin_uv_auth_token_state.is_in_use() {
            return Err(Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID);
        }
        verify_pin_uv_auth_token(
            self.get_pin_protocol(pin_uv_auth_protocol)
                .get_pin_uv_auth_token(),
            hmac_contents,
            pin_uv_auth_param,
            pin_uv_auth_protocol,
        )
    }

    /// Resets all held state.
    pub fn reset(&mut self, rng: &mut impl Rng256) {
        self.pin_protocol_v1.regenerate(rng);
        self.pin_protocol_v1.reset_pin_uv_auth_token(rng);
        self.pin_protocol_v2.regenerate(rng);
        self.pin_protocol_v2.reset_pin_uv_auth_token(rng);
        self.consecutive_pin_mismatches = 0;
        self.pin_uv_auth_token_state.stop_using_pin_uv_auth_token();
    }

    /// Verifies, computes and encrypts the HMAC-secret outputs.
    ///
    /// The salt_enc is
    /// - verified with the shared secret and salt_auth,
    /// - decrypted with the shared secret,
    /// - HMAC'ed with cred_random.
    /// The length of the output matches salt_enc and has to be 1 or 2 blocks of
    /// 32 byte.
    pub fn process_hmac_secret(
        &self,
        rng: &mut impl Rng256,
        hmac_secret_input: GetAssertionHmacSecretInput,
        cred_random: &[u8; 32],
    ) -> Result<Vec<u8>, Ctap2StatusCode> {
        let GetAssertionHmacSecretInput {
            key_agreement,
            salt_enc,
            salt_auth,
            pin_uv_auth_protocol,
        } = hmac_secret_input;
        let shared_secret = self
            .get_pin_protocol(pin_uv_auth_protocol)
            .decapsulate(key_agreement, pin_uv_auth_protocol)?;
        shared_secret.verify(&salt_enc, &salt_auth)?;

        let decrypted_salts = shared_secret.decrypt(&salt_enc)?;
        if decrypted_salts.len() != 32 && decrypted_salts.len() != 64 {
            return Err(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER);
        }
        let mut output = hmac_256::<Sha256>(cred_random, &decrypted_salts[..32]).to_vec();
        if decrypted_salts.len() == 64 {
            let mut output2 = hmac_256::<Sha256>(cred_random, &decrypted_salts[32..]).to_vec();
            output.append(&mut output2);
        }
        shared_secret.encrypt(rng, &output)
    }

    /// Consumes flags and permissions related to the pinUvAuthToken.
    pub fn clear_token_flags(&mut self) {
        self.pin_uv_auth_token_state.clear_user_verified_flag();
        self.pin_uv_auth_token_state
            .clear_pin_uv_auth_token_permissions_except_lbw();
    }

    /// Updates the running timers, triggers timeout events.
    pub fn update_timeouts(&mut self, now: Instant) {
        self.pin_uv_auth_token_state
            .pin_uv_auth_token_usage_timer_observer(now);
    }

    /// Checks if user verification is cached for use of the pinUvAuthToken.
    pub fn check_user_verified_flag(&mut self) -> Result<(), Ctap2StatusCode> {
        if self.pin_uv_auth_token_state.get_user_verified_flag_value() {
            Ok(())
        } else {
            Err(Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID)
        }
    }

    /// Check if the required command's token permission is granted.
    pub fn has_permission(&self, permission: PinPermission) -> Result<(), Ctap2StatusCode> {
        self.pin_uv_auth_token_state.has_permission(permission)
    }

    /// Check if no RP ID is associated with the token permission.
    pub fn has_no_rp_id_permission(&self) -> Result<(), Ctap2StatusCode> {
        self.pin_uv_auth_token_state.has_no_permissions_rp_id()
    }

    /// Check if no or the passed RP ID is associated with the token permission.
    pub fn has_no_or_rp_id_permission(&mut self, rp_id: &str) -> Result<(), Ctap2StatusCode> {
        self.pin_uv_auth_token_state
            .has_no_permissions_rp_id()
            .or_else(|_| self.pin_uv_auth_token_state.has_permissions_rp_id(rp_id))
    }

    /// Check if no RP ID is associated with the token permission, or it matches the hash.
    pub fn has_no_or_rp_id_hash_permission(
        &self,
        rp_id_hash: &[u8],
    ) -> Result<(), Ctap2StatusCode> {
        self.pin_uv_auth_token_state
            .has_no_permissions_rp_id()
            .or_else(|_| {
                self.pin_uv_auth_token_state
                    .has_permissions_rp_id_hash(rp_id_hash)
            })
    }

    /// Check if the passed RP ID is associated with the token permission.
    ///
    /// If no RP ID is associated, associate the passed RP ID as a side effect.
    pub fn ensure_rp_id_permission(&mut self, rp_id: &str) -> Result<(), Ctap2StatusCode> {
        if self
            .pin_uv_auth_token_state
            .has_no_permissions_rp_id()
            .is_ok()
        {
            self.pin_uv_auth_token_state
                .set_permissions_rp_id(Some(String::from(rp_id)));
            return Ok(());
        }
        self.pin_uv_auth_token_state.has_permissions_rp_id(rp_id)
    }

    #[cfg(test)]
    pub fn new_test(
        key_agreement_key: ctap_crypto::ecdh::SecKey,
        pin_uv_auth_token: [u8; PIN_TOKEN_LENGTH],
        pin_uv_auth_protocol: PinUvAuthProtocol,
    ) -> ClientPin {
        let mut env = crate::env::test::TestEnv::new();
        let (key_agreement_key_v1, key_agreement_key_v2) = match pin_uv_auth_protocol {
            PinUvAuthProtocol::V1 => (key_agreement_key, ctap_crypto::ecdh::SecKey::gensk(env.rng())),
            PinUvAuthProtocol::V2 => (crypto::ecdh::SecKey::gensk(env.rng()), key_agreement_key),
        };
        let mut pin_uv_auth_token_state = PinUvAuthTokenState::new();
        pin_uv_auth_token_state.set_permissions(0xFF);
        pin_uv_auth_token_state.begin_using_pin_uv_auth_token(Instant::new(0));
        ClientPin {
            pin_protocol_v1: PinProtocol::new_test(key_agreement_key_v1, pin_uv_auth_token),
            pin_protocol_v2: PinProtocol::new_test(key_agreement_key_v2, pin_uv_auth_token),
            consecutive_pin_mismatches: 0,
            pin_uv_auth_token_state,
        }
    }
}

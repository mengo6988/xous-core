#![cfg_attr(rustfmt, rustfmt_skip)]
// Copyright2019-2021 Google LLC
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

#[cfg(feature="xous")]
pub mod key; // allows us to access the table of key names so we can inspect the contents of OpenSK's database
#[cfg(not(feature="xous"))]
mod key;

use crate::api::attestation_store::{self, AttestationStore};
use crate::api::customization::Customization;
use crate::api::key_store::KeyStore;
use crate::ctap::client_pin::PIN_AUTH_LENGTH;
use crate::ctap::data_formats::{
    extract_array, extract_text_string, PublicKeyCredentialSource, PublicKeyCredentialUserEntity,
};
use crate::ctap::status_code::Ctap2StatusCode;
use crate::ctap::key_material;
use crate::env::Env;
use std::string::String;
use std::vec;
use std::vec::Vec;
use crate::api::app_keys::{self, APPKEY_CRED_RANDOM};
use crate::store::{StoreError, StoreUpdate};
use arrayref::array_ref;
use core::convert::TryInto;
use ctap_crypto::hmac::hmac_256;
use ctap_crypto::rng256::Rng256;
use ctap_crypto::sha256::Sha256;
use cbor::cbor_array_vec;

/// Wrapper for PIN properties.
struct PinProperties {
    /// 16 byte prefix of SHA256 of the currently set PIN.
    hash: [u8; PIN_AUTH_LENGTH],

    /// Length of the current PIN in code points.
    code_point_length: u8,
}

/// Initializes the store by creating missing objects.
pub fn init(env: &mut impl Env) -> Result<(), Ctap2StatusCode> {
    // Generate and store the CredRandom seed if it is missing (first boot).
    cred_random_seed(env)?;
    // Master keys too, so first-boot slot writes happen at startup rather than mid-request.
    env.key_store().key_handle_encryption()?;
    env.key_store().key_handle_authentication()?;
    Ok(())
}

/// Reads the CredRandom seed from app-key slot `APPKEY_CRED_RANDOM`, creating it on first boot.
fn cred_random_seed(env: &mut impl Env) -> Result<[u8; 32], Ctap2StatusCode> {
    let fresh = env.rng().gen_uniform_u8x32();
    app_keys::read_or_create(env.app_keys(), APPKEY_CRED_RANDOM, || fresh)
        .map_err(|_| Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
}

/// Returns the credential at the given key.
///
/// # Errors
///
/// Returns `CTAP2_ERR_VENDOR_INTERNAL_ERROR` if the key does not hold a valid credential.
pub fn get_credential(
    env: &mut impl Env,
    key: usize,
) -> Result<PublicKeyCredentialSource, Ctap2StatusCode> {
    let min_key = key::CREDENTIALS.start;
    if key < min_key || key >= min_key + env.customization().max_supported_resident_keys() {
        return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
    }
    let credential_entry = env
        .store()
        .find(key)?
        .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)?;
    deserialize_credential(&credential_entry)
        .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)
}

/// Finds the key and value for a given credential ID.
///
/// # Errors
///
/// Returns `CTAP2_ERR_NO_CREDENTIALS` if the credential is not found.
pub fn find_credential_item(
    env: &mut impl Env,
    credential_id: &[u8],
) -> Result<(usize, PublicKeyCredentialSource), Ctap2StatusCode> {
    let mut iter_result = Ok(());
    let iter = iter_credentials(env, &mut iter_result)?;
    let mut credentials: Vec<(usize, PublicKeyCredentialSource)> = iter
        .filter(|(_, credential)| credential.credential_id == credential_id)
        .collect();
    iter_result?;
    if credentials.len() > 1 {
        return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
    }
    credentials
        .pop()
        .ok_or(Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS)
}

/// Returns the first matching credential.
///
/// Returns `None` if no credentials are matched or if `check_cred_protect` is set and the first
/// matched credential requires user verification.
pub fn find_credential(
    env: &mut impl Env,
    rp_id: &str,
    credential_id: &[u8],
) -> Result<Option<PublicKeyCredentialSource>, Ctap2StatusCode> {
    let credential = match find_credential_item(env, credential_id) {
        Err(Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS) => return Ok(None),
        Err(e) => return Err(e),
        Ok((_key, credential)) => credential,
    };
    if credential.rp_id != rp_id {
        return Ok(None);
    }
    Ok(Some(credential))
}

/// Stores or updates a credential.
///
/// If a credential with the same RP id and user handle already exists, it is replaced.
pub fn store_credential(
    env: &mut impl Env,
    new_credential: PublicKeyCredentialSource,
) -> Result<(), Ctap2StatusCode> {
    let max_supported_resident_keys = env.customization().max_supported_resident_keys();
    // Holds the key of the existing credential if this is an update.
    let mut old_key = None;
    let min_key = key::CREDENTIALS.start;
    // Holds whether a key is used (indices are shifted by min_key).
    let mut keys = vec![false; max_supported_resident_keys];
    let mut iter_result = Ok(());
    let iter = iter_credentials(env, &mut iter_result)?;
    for (key, credential) in iter {
        if key < min_key || key - min_key >= max_supported_resident_keys || keys[key - min_key] {
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
        }
        keys[key - min_key] = true;
        if credential.rp_id == new_credential.rp_id
            && credential.user_handle == new_credential.user_handle
        {
            if old_key.is_some() {
                return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
            }
            old_key = Some(key);
        }
    }
    iter_result?;
    if old_key.is_none() && keys.iter().filter(|&&x| x).count() >= max_supported_resident_keys {
        return Err(Ctap2StatusCode::CTAP2_ERR_KEY_STORE_FULL);
    }
    let key = match old_key {
        // This is a new credential being added, we need to allocate a free key. We choose the
        // first available key.
        None => key::CREDENTIALS
            .take(max_supported_resident_keys)
            .find(|key| !keys[key - min_key])
            .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)?,
        // This is an existing credential being updated, we reuse its key.
        Some(x) => x,
    };
    let value = serialize_credential(new_credential)?;
    env.store().insert(key, &value)?;
    Ok(())
}

/// Deletes a credential.
///
/// # Errors
///
/// Returns `CTAP2_ERR_NO_CREDENTIALS` if the credential is not found.
pub fn delete_credential(env: &mut impl Env, credential_id: &[u8]) -> Result<(), Ctap2StatusCode> {
    let (key, _) = find_credential_item(env, credential_id)?;
    Ok(env.store().remove(key)?)
}

/// Updates a credential's user information.
///
/// # Errors
///
/// Returns `CTAP2_ERR_NO_CREDENTIALS` if the credential is not found.
pub fn update_credential(
    env: &mut impl Env,
    credential_id: &[u8],
    user: PublicKeyCredentialUserEntity,
) -> Result<(), Ctap2StatusCode> {
    let (key, mut credential) = find_credential_item(env, credential_id)?;
    credential.user_name = user.user_name;
    credential.user_display_name = user.user_display_name;
    credential.user_icon = user.user_icon;
    let value = serialize_credential(credential)?;
    Ok(env.store().insert(key, &value)?)
}

/// Returns the number of credentials.
pub fn count_credentials(env: &mut impl Env) -> Result<usize, Ctap2StatusCode> {
    let mut count = 0;
    for handle in env.store().iter()? {
        count += key::CREDENTIALS.contains(&handle?.get_key()) as usize;
    }
    Ok(count)
}

/// Returns the estimated number of credentials that can still be stored.
pub fn remaining_credentials(env: &mut impl Env) -> Result<usize, Ctap2StatusCode> {
    env.customization()
        .max_supported_resident_keys()
        .checked_sub(count_credentials(env)?)
        .ok_or(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR)
}

/// Iterates through the credentials.
///
/// If an error is encountered during iteration, it is written to `result`.
pub fn iter_credentials<'a, E: Env>(
    env: &'a mut E,
    result: &'a mut Result<(), Ctap2StatusCode>,
) -> Result<IterCredentials<'a>, Ctap2StatusCode> {
    IterCredentials::new(env.store(), result)
}

/// Returns the next creation order.
pub fn new_creation_order(env: &mut impl Env) -> Result<u64, Ctap2StatusCode> {
    let mut iter_result = Ok(());
    let iter = iter_credentials(env, &mut iter_result)?;
    let max = iter.map(|(_, credential)| credential.creation_order).max();
    iter_result?;
    Ok(max.unwrap_or(0).wrapping_add(1))
}

/// Returns the global signature counter.
///
/// Always 0: WebAuthn allows a zero counter for authenticators without one, and a RAM counter that
/// resets on reboot would look like a cloned key to relying parties.
pub fn global_signature_counter(_env: &mut impl Env) -> Result<u32, Ctap2StatusCode> {
    Ok(0)
}

/// Returns the CredRandom secret for hmac-secret.
///
/// OpenSK stores two random halves (with and without UV). We persist one 32-byte seed and derive
/// each half as HMAC-SHA256(seed, [has_uv]).
pub fn cred_random_secret(env: &mut impl Env, has_uv: bool) -> Result<[u8; 32], Ctap2StatusCode> {
    let seed = cred_random_seed(env)?;
    Ok(hmac_256::<Sha256>(&seed, &[has_uv as u8]))
}

/// Reads the PIN properties and wraps them into PinProperties.
fn pin_properties(env: &mut impl Env) -> Result<Option<PinProperties>, Ctap2StatusCode> {
    let pin_properties = match env.store().find(key::PIN_PROPERTIES)? {
        None => return Ok(None),
        Some(pin_properties) => pin_properties,
    };
    const PROPERTIES_LENGTH: usize = PIN_AUTH_LENGTH + 1;
    match pin_properties.len() {
        PROPERTIES_LENGTH => Ok(Some(PinProperties {
            hash: *array_ref![pin_properties, 1, PIN_AUTH_LENGTH],
            code_point_length: pin_properties[0],
        })),
        _ => Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR),
    }
}

/// Returns the PIN hash if defined.
pub fn pin_hash(env: &mut impl Env) -> Result<Option<[u8; PIN_AUTH_LENGTH]>, Ctap2StatusCode> {
    Ok(pin_properties(env)?.map(|p| p.hash))
}

/// Returns the length of the currently set PIN if defined.
pub fn pin_code_point_length(env: &mut impl Env) -> Result<Option<u8>, Ctap2StatusCode> {
    Ok(pin_properties(env)?.map(|p| p.code_point_length))
}

/// Sets the PIN hash and length.
///
/// If it was already defined, it is updated.
pub fn set_pin(
    env: &mut impl Env,
    pin_hash: &[u8; PIN_AUTH_LENGTH],
    pin_code_point_length: u8,
) -> Result<(), Ctap2StatusCode> {
    let mut pin_properties = [0; 1 + PIN_AUTH_LENGTH];
    pin_properties[0] = pin_code_point_length;
    pin_properties[1..].clone_from_slice(pin_hash);
    Ok(env.store().transaction(&[
        StoreUpdate::Insert {
            key: key::PIN_PROPERTIES,
            value: &pin_properties[..],
        },
        StoreUpdate::Remove {
            key: key::FORCE_PIN_CHANGE,
        },
    ])?)
}

/// Returns the number of remaining PIN retries.
pub fn pin_retries(env: &mut impl Env) -> Result<u8, Ctap2StatusCode> {
    match env.store().find(key::PIN_RETRIES)? {
        None => Ok(env.customization().max_pin_retries()),
        Some(value) if value.len() == 1 => Ok(value[0]),
        _ => Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR),
    }
}

/// Decrements the number of remaining PIN retries.
pub fn decr_pin_retries(env: &mut impl Env) -> Result<(), Ctap2StatusCode> {
    let old_value = pin_retries(env)?;
    let new_value = old_value.saturating_sub(1);
    if new_value != old_value {
        env.store().insert(key::PIN_RETRIES, &[new_value])?;
    }
    Ok(())
}

/// Resets the number of remaining PIN retries.
pub fn reset_pin_retries(env: &mut impl Env) -> Result<(), Ctap2StatusCode> {
    Ok(env.store().remove(key::PIN_RETRIES)?)
}

/// Returns the minimum PIN length.
pub fn min_pin_length(env: &mut impl Env) -> Result<u8, Ctap2StatusCode> {
    match env.store().find(key::MIN_PIN_LENGTH)? {
        None => Ok(env.customization().default_min_pin_length()),
        Some(value) if value.len() == 1 => Ok(value[0]),
        _ => Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR),
    }
}

/// Sets the minimum PIN length.
pub fn set_min_pin_length(env: &mut impl Env, min_pin_length: u8) -> Result<(), Ctap2StatusCode> {
    Ok(env.store().insert(key::MIN_PIN_LENGTH, &[min_pin_length])?)
}

/// Returns the list of RP IDs that are used to check if reading the minimum PIN length is
/// allowed.
pub fn min_pin_length_rp_ids(env: &mut impl Env) -> Result<Vec<String>, Ctap2StatusCode> {
    let rp_ids = env.store().find(key::MIN_PIN_LENGTH_RP_IDS)?.map_or_else(
        || Some(env.customization().default_min_pin_length_rp_ids()),
        |value| deserialize_min_pin_length_rp_ids(&value),
    );
    debug_assert!(rp_ids.is_some());
    Ok(rp_ids.unwrap_or_default())
}

/// Sets the list of RP IDs that are used to check if reading the minimum PIN length is allowed.
pub fn set_min_pin_length_rp_ids(
    env: &mut impl Env,
    min_pin_length_rp_ids: Vec<String>,
) -> Result<(), Ctap2StatusCode> {
    let mut min_pin_length_rp_ids = min_pin_length_rp_ids;
    for rp_id in env.customization().default_min_pin_length_rp_ids() {
        if !min_pin_length_rp_ids.contains(&rp_id) {
            min_pin_length_rp_ids.push(rp_id);
        }
    }
    if min_pin_length_rp_ids.len() > env.customization().max_rp_ids_length() {
        return Err(Ctap2StatusCode::CTAP2_ERR_KEY_STORE_FULL);
    }
    Ok(env.store().insert(
        key::MIN_PIN_LENGTH_RP_IDS,
        &serialize_min_pin_length_rp_ids(min_pin_length_rp_ids)?,
    )?)
}

/// Returns the AAGUID, a constant.
pub fn aaguid(_env: &mut impl Env) -> Result<[u8; key_material::AAGUID_LENGTH], Ctap2StatusCode> {
    Ok(*key_material::AAGUID)
}

/// Resets the store as for a CTAP reset.
///
/// In particular persistent entries are not reset.
pub fn reset(env: &mut impl Env) -> Result<(), Ctap2StatusCode> {
    env.store().clear(key::NUM_PERSISTENT_KEYS)?;
    env.key_store().reset()?;
    init(env)?;
    Ok(())
}

/// Returns whether the PIN needs to be changed before its next usage.
pub fn has_force_pin_change(env: &mut impl Env) -> Result<bool, Ctap2StatusCode> {
    match env.store().find(key::FORCE_PIN_CHANGE)? {
        None => Ok(false),
        Some(value) if value.is_empty() => Ok(true),
        _ => Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR),
    }
}

/// Marks the PIN as outdated with respect to the new PIN policy.
pub fn force_pin_change(env: &mut impl Env) -> Result<(), Ctap2StatusCode> {
    Ok(env.store().insert(key::FORCE_PIN_CHANGE, &[])?)
}

/// Returns whether enterprise attestation is enabled.
pub fn enterprise_attestation(env: &mut impl Env) -> Result<bool, Ctap2StatusCode> {
    match env.store().find(key::ENTERPRISE_ATTESTATION)? {
        None => Ok(false),
        Some(value) if value.is_empty() => Ok(true),
        _ => Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR),
    }
}

/// Marks enterprise attestation as enabled.
pub fn enable_enterprise_attestation(env: &mut impl Env) -> Result<(), Ctap2StatusCode> {
    if env
        .attestation_store()
        .get(&attestation_store::Id::Enterprise)?
        .is_none()
    {
        return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
    }
    if !enterprise_attestation(env)? {
        env.store().insert(key::ENTERPRISE_ATTESTATION, &[])?;
    }
    Ok(())
}

/// Returns whether alwaysUv is enabled.
pub fn has_always_uv(env: &mut impl Env) -> Result<bool, Ctap2StatusCode> {
    if env.customization().enforce_always_uv() {
        return Ok(true);
    }
    match env.store().find(key::ALWAYS_UV)? {
        None => Ok(false),
        Some(value) if value.is_empty() => Ok(true),
        _ => Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR),
    }
}

/// Enables alwaysUv, when disabled, and vice versa.
pub fn toggle_always_uv(env: &mut impl Env) -> Result<(), Ctap2StatusCode> {
    if env.customization().enforce_always_uv() {
        return Err(Ctap2StatusCode::CTAP2_ERR_OPERATION_DENIED);
    }
    if has_always_uv(env)? {
        Ok(env.store().remove(key::ALWAYS_UV)?)
    } else {
        Ok(env.store().insert(key::ALWAYS_UV, &[])?)
    }
}

impl From<StoreError> for Ctap2StatusCode {
    fn from(error: StoreError) -> Ctap2StatusCode {
        match error {}
    }
}

/// Iterator for credentials.
pub struct IterCredentials<'a> {
    /// The store being iterated.
    store: &'a crate::store::Store,

    /// The store iterator.
    iter: crate::store::StoreIter<'a>,

    /// The iteration result.
    ///
    /// It starts as success and gets written at most once with an error if something fails. The
    /// iteration stops as soon as an error is encountered.
    result: &'a mut Result<(), Ctap2StatusCode>,
}

impl<'a> IterCredentials<'a> {
    /// Creates a credential iterator.
    fn new(
        store: &'a crate::store::Store,
        result: &'a mut Result<(), Ctap2StatusCode>,
    ) -> Result<Self, Ctap2StatusCode> {
        let iter = store.iter()?;
        Ok(IterCredentials {
            store,
            iter,
            result,
        })
    }

    /// Marks the iteration as failed if the content is absent.
    ///
    /// For convenience, the function takes and returns ownership instead of taking a shared
    /// reference and returning nothing. This permits to use it in both expressions and statements
    /// instead of statements only.
    fn unwrap<T>(&mut self, x: Option<T>) -> Option<T> {
        if x.is_none() {
            *self.result = Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
        }
        x
    }
}

impl<'a> Iterator for IterCredentials<'a> {
    type Item = (usize, PublicKeyCredentialSource);

    fn next(&mut self) -> Option<(usize, PublicKeyCredentialSource)> {
        if self.result.is_err() {
            return None;
        }
        while let Some(next) = self.iter.next() {
            let handle = self.unwrap(next.ok())?;
            let key = handle.get_key();
            if !key::CREDENTIALS.contains(&key) {
                continue;
            }
            let value = self.unwrap(handle.get_value(self.store).ok())?;
            let credential = self.unwrap(deserialize_credential(&value))?;
            return Some((key, credential));
        }
        None
    }
}

/// Deserializes a credential from storage representation.
pub fn deserialize_credential(data: &[u8]) -> Option<PublicKeyCredentialSource> {
    let cbor = super::cbor_read(data).ok()?;
    cbor.try_into().ok()
}

/// Serializes a credential to storage representation.
pub fn serialize_credential(credential: PublicKeyCredentialSource) -> Result<Vec<u8>, Ctap2StatusCode> {
    let mut data = Vec::new();
    super::cbor_write(credential.into(), &mut data)?;
    Ok(data)
}

/// Deserializes a list of RP IDs from storage representation.
fn deserialize_min_pin_length_rp_ids(data: &[u8]) -> Option<Vec<String>> {
    let cbor = super::cbor_read(data).ok()?;
    extract_array(cbor)
        .ok()?
        .into_iter()
        .map(extract_text_string)
        .collect::<Result<Vec<String>, Ctap2StatusCode>>()
        .ok()
}

/// Serializes a list of RP IDs to storage representation.
fn serialize_min_pin_length_rp_ids(rp_ids: Vec<String>) -> Result<Vec<u8>, Ctap2StatusCode> {
    let mut data = Vec::new();
    super::cbor_write(cbor_array_vec!(rp_ids), &mut data)?;
    Ok(data)
}

//! Host tests for the passkey CTAP core: CBOR in, CBOR out, no USB.
//! Run with `cargo test -p passkey --features hosted`.
use std::time::Instant;

use cbor::{cbor_array, cbor_bool, cbor_map, Value};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use passkey::api::app_keys::{APPKEY_CRED_RANDOM, APPKEY_MASTER_KEYS};
use passkey::ctap::status_code::Ctap2StatusCode;
use passkey::ctap::{Channel, CtapState};
use passkey::env::hosted::{HostedAppKeys, HostedEnv};

const RP_ID: &str = "webauthn.io";
const CLIENT_DATA_HASH: [u8; 32] = [0x5a; 32];
const CHANNEL: Channel = Channel::MainHid([1, 2, 3, 4]);

struct Authenticator {
    env: HostedEnv,
    state: CtapState,
}

impl Authenticator {
    /// Boots over the given slots, like the passkey process starting up.
    fn boot(app_keys: HostedAppKeys) -> Self {
        let mut env = HostedEnv::new(app_keys);
        let state = CtapState::new(&mut env, Instant::now()).expect("boot");
        Authenticator { env, state }
    }

    fn send(&mut self, command: u8, params: Option<Value>) -> Vec<u8> {
        let mut request = vec![command];
        if let Some(params) = params {
            cbor::write(params, &mut request).expect("encode request");
        }
        self.state.process_command(&mut self.env, &request, CHANNEL, Instant::now())
    }
}

fn make_credential_params(rk: bool) -> Value {
    cbor_map! {
        0x01 => CLIENT_DATA_HASH.to_vec(),
        0x02 => cbor_map! { "id" => RP_ID },
        0x03 => cbor_map! { "id" => vec![0x11u8; 16], "name" => "alice" },
        0x04 => cbor_array![cbor_map! { "alg" => -7, "type" => "public-key" }],
        0x07 => cbor_map! { "rk" => cbor_bool!(rk) },
    }
}

fn get_assertion_params(credential_id: &[u8]) -> Value {
    cbor_map! {
        0x01 => RP_ID,
        0x02 => CLIENT_DATA_HASH.to_vec(),
        0x03 => cbor_array![cbor_map! { "id" => credential_id.to_vec(), "type" => "public-key" }],
    }
}

/// Returns the value at integer key `key` of a CBOR map.
fn get(map: &Value, key: u64) -> &Value {
    match map {
        Value::Map(entries) => entries
            .iter()
            .find(|(k, _)| *k == Value::Unsigned(key))
            .map(|(_, v)| v)
            .expect("key present"),
        _ => panic!("not a map"),
    }
}

fn bytes(value: &Value) -> &[u8] {
    match value {
        Value::ByteString(b) => b,
        _ => panic!("not a byte string"),
    }
}

/// Parses an OK response body.
fn ok_body(response: &[u8]) -> Value {
    assert_eq!(response[0], Ctap2StatusCode::CTAP2_OK as u8, "status {:#04x}", response[0]);
    cbor::read(&response[1..]).expect("response cbor")
}

/// makeCredential, returning (credential ID, public key).
fn register(authenticator: &mut Authenticator) -> (Vec<u8>, VerifyingKey) {
    let body = ok_body(&authenticator.send(0x01, Some(make_credential_params(false))));
    let auth_data = bytes(get(&body, 0x02));
    // rpIdHash(32) flags(1) signCount(4) aaguid(16) credIdLen(2) credId COSE_Key
    assert_eq!(&auth_data[33..37], &[0, 0, 0, 0], "signature counter is always 0");
    let id_len = u16::from_be_bytes([auth_data[53], auth_data[54]]) as usize;
    let credential_id = auth_data[55..55 + id_len].to_vec();
    let cose_key = cbor::read(&auth_data[55 + id_len..]).expect("cose key");
    let coordinate = |label: i64| match &cose_key {
        Value::Map(entries) => entries
            .iter()
            .find(|(k, _)| *k == Value::Negative(label))
            .map(|(_, v)| bytes(v).to_vec())
            .expect("coordinate"),
        _ => panic!("cose key not a map"),
    };
    let point = p256::EncodedPoint::from_affine_coordinates(
        p256::FieldBytes::from_slice(&coordinate(-2)),
        p256::FieldBytes::from_slice(&coordinate(-3)),
        false,
    );
    let public_key = VerifyingKey::from_encoded_point(&point).expect("valid P-256 point");
    (credential_id, public_key)
}

/// getAssertion with `credential_id`, verifying the signature with `public_key`.
fn authenticate(authenticator: &mut Authenticator, credential_id: &[u8], public_key: &VerifyingKey) {
    let body = ok_body(&authenticator.send(0x02, Some(get_assertion_params(credential_id))));
    let auth_data = bytes(get(&body, 0x02));
    assert_eq!(auth_data[32] & 0x01, 0x01, "UP flag set");
    assert_eq!(&auth_data[33..37], &[0, 0, 0, 0], "signature counter is always 0");
    let signature = Signature::from_der(bytes(get(&body, 0x03))).expect("DER signature");
    let mut signed = auth_data.to_vec();
    signed.extend_from_slice(&CLIENT_DATA_HASH);
    public_key.verify(&signed, &signature).expect("signature verifies");
}

#[test]
fn make_credential_then_get_assertion_verifies() {
    let mut authenticator = Authenticator::boot(HostedAppKeys::default());
    let (credential_id, public_key) = register(&mut authenticator);
    authenticate(&mut authenticator, &credential_id, &public_key);
}

#[test]
fn first_boot_fills_the_app_key_slots() {
    let mut authenticator = Authenticator::boot(HostedAppKeys::default());
    let slots = &passkey::env::Env::app_keys(&mut authenticator.env).0;
    for index in APPKEY_MASTER_KEYS.iter().chain([APPKEY_CRED_RANDOM].iter()) {
        let slot = slots.get(index).expect("slot written on first boot");
        assert!(!passkey::api::app_keys::is_blank(slot));
    }
}

#[test]
fn credential_survives_restart() {
    let mut first = Authenticator::boot(HostedAppKeys::default());
    let (credential_id, public_key) = register(&mut first);
    let slots = passkey::env::Env::app_keys(&mut first.env).clone();
    drop(first);

    let mut second = Authenticator::boot(slots);
    authenticate(&mut second, &credential_id, &public_key);
}

#[test]
fn credential_from_other_device_is_rejected() {
    let mut first = Authenticator::boot(HostedAppKeys::default());
    let (credential_id, _) = register(&mut first);

    let mut other = Authenticator::boot(HostedAppKeys::default());
    let response = other.send(0x02, Some(get_assertion_params(&credential_id)));
    assert_eq!(response, vec![Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS as u8]);
}

#[test]
fn resident_key_is_rejected() {
    let mut authenticator = Authenticator::boot(HostedAppKeys::default());
    let response = authenticator.send(0x01, Some(make_credential_params(true)));
    assert_eq!(response, vec![Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_OPTION as u8]);
}

#[test]
fn get_info_advertises_no_resident_keys() {
    let mut authenticator = Authenticator::boot(HostedAppKeys::default());
    let body = ok_body(&authenticator.send(0x04, None));
    let options = get(&body, 0x04);
    let rk = match options {
        Value::Map(entries) => entries
            .iter()
            .find(|(k, _)| *k == Value::TextString("rk".into()))
            .map(|(_, v)| v.clone()),
        _ => None,
    };
    assert_eq!(rk, Some(cbor_bool!(false)));
}

#[test]
fn malformed_cbor_returns_ctap_error() {
    let mut authenticator = Authenticator::boot(HostedAppKeys::default());
    let invalid_cbor = Ctap2StatusCode::CTAP2_ERR_INVALID_CBOR as u8;
    for command in [0x01u8, 0x02, 0x06] {
        // 0xff is a stray "break" byte; 0xa1 0x01 is a map cut off before its value.
        for garbage in [&[0xffu8][..], &[0xa1, 0x01], &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]] {
            let mut request = vec![command];
            request.extend_from_slice(garbage);
            let response =
                authenticator.state.process_command(&mut authenticator.env, &request, CHANNEL, Instant::now());
            assert_eq!(response, vec![invalid_cbor], "command {command:#04x} input {garbage:02x?}");
        }
    }
    // Well-formed CBOR of the wrong shape is a CTAP error too, not a panic.
    let response = authenticator.send(0x01, Some(cbor_array![1, 2, 3]));
    assert_eq!(response.len(), 1);
    assert_ne!(response[0], Ctap2StatusCode::CTAP2_OK as u8);
    // An empty request.
    let response = authenticator.state.process_command(&mut authenticator.env, &[], CHANNEL, Instant::now());
    assert_eq!(response, vec![Ctap2StatusCode::CTAP2_ERR_MISSING_PARAMETER as u8]);
}

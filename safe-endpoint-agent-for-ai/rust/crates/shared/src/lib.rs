use anyhow::Result;
use hmac::{Hmac, Mac};
use rand::RngCore;
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::env;
use std::time::{SystemTime, UNIX_EPOCH};

// RFC 8032 test vector 1. Used only for local development when no key is
// configured; production startup rejects these defaults.
pub const DEFAULT_SIGNING_SEED_HEX: &str =
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
pub const DEFAULT_SIGNING_PUBLIC_KEY_HEX: &str =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
pub const PASSWORD_ITERATIONS: u32 = 210_000;

type HmacSha256 = Hmac<Sha256>;

pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub fn random_hex(byte_count: usize) -> String {
    let mut bytes = vec![0u8; byte_count];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn env_or(key: &str, default: &str) -> String {
    match env::var(key) {
        Ok(value) if !value.is_empty() => value,
        _ => default.to_string(),
    }
}

pub fn signing_seed_hex() -> String {
    env_or("SHIRUDO_ED25519_PRIVATE_KEY", DEFAULT_SIGNING_SEED_HEX)
}

pub fn signing_public_key_hex() -> String {
    env_or("SHIRUDO_ED25519_PUBLIC_KEY", DEFAULT_SIGNING_PUBLIC_KEY_HEX)
}

pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(value)?)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (left_byte, right_byte) in left.iter().zip(right.iter()) {
        difference |= left_byte ^ right_byte;
    }
    difference == 0
}

fn manifest_payload(manifest: &Value) -> Result<Vec<u8>> {
    let mut unsigned = manifest.clone();
    if let Some(object) = unsigned.as_object_mut() {
        object.remove("signature");
    }
    canonical_bytes(&unsigned)
}

pub fn sign_manifest(manifest: &Value) -> Result<Value> {
    let seed = hex::decode(signing_seed_hex())?;
    let key_pair = Ed25519KeyPair::from_seed_unchecked(&seed)
        .map_err(|error| anyhow::anyhow!("invalid signing seed: {error}"))?;
    let signature = key_pair.sign(&manifest_payload(manifest)?);
    let mut signed = manifest.clone();
    match signed.as_object_mut() {
        Some(object) => {
            object.insert(
                "signature".to_string(),
                Value::String(hex::encode(signature.as_ref())),
            );
            Ok(signed)
        }
        None => Err(anyhow::anyhow!("manifest must be a JSON object")),
    }
}

pub fn verify_manifest(manifest: &Value) -> bool {
    let signature = match manifest.get("signature").and_then(Value::as_str) {
        Some(value) => value,
        None => return false,
    };
    let signature = match hex::decode(signature) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let public_key = match hex::decode(signing_public_key_hex()) {
        Ok(value) => value,
        Err(_) => return false,
    };
    let payload = match manifest_payload(manifest) {
        Ok(value) => value,
        Err(_) => return false,
    };
    UnparsedPublicKey::new(&ED25519, &public_key)
        .verify(&payload, &signature)
        .is_ok()
}

fn pbkdf2_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let prf = |data: &[u8]| {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
        mac.update(data);
        let mut block = [0u8; 32];
        block.copy_from_slice(&mac.finalize().into_bytes());
        block
    };
    let mut first = Vec::with_capacity(salt.len() + 4);
    first.extend_from_slice(salt);
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut previous = prf(&first);
    let mut derived = previous;
    for _ in 1..iterations.max(1) {
        previous = prf(&previous);
        for (derived_byte, previous_byte) in derived.iter_mut().zip(previous.iter()) {
            *derived_byte ^= *previous_byte;
        }
    }
    derived
}

pub fn hash_password(password: &str) -> String {
    let salt = random_hex(16);
    let digest = pbkdf2_sha256_32(password.as_bytes(), salt.as_bytes(), PASSWORD_ITERATIONS);
    format!(
        "pbkdf2-sha256${}${}${}",
        PASSWORD_ITERATIONS,
        salt,
        hex::encode(digest)
    )
}

pub fn verify_password(password: &str, encoded: &str) -> bool {
    let parts: Vec<&str> = encoded.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2-sha256" {
        return false;
    }
    let iterations = match parts[1].parse::<u32>() {
        Ok(value) if (1..=10_000_000).contains(&value) => value,
        _ => return false,
    };
    let expected = match hex::decode(parts[3]) {
        Ok(value) if value.len() == 32 => value,
        _ => return false,
    };
    let actual = pbkdf2_sha256_32(password.as_bytes(), parts[2].as_bytes(), iterations);
    constant_time_eq(&actual, &expected)
}

pub fn object() -> Map<String, Value> {
    Map::new()
}

pub fn json_object(fields: Vec<(&str, Value)>) -> Value {
    let mut map = object();
    for (key, value) in fields {
        map.insert(key.to_string(), value);
    }
    Value::Object(map)
}

pub fn as_string(value: Option<&Value>) -> Option<String> {
    value.and_then(Value::as_str).map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_manifest_round_trip() {
        let manifest = serde_json::json!({"upatch_id": "u-1", "package": "demo"});
        let signed = sign_manifest(&manifest).unwrap();
        assert!(verify_manifest(&signed));
        let mut tampered = signed.clone();
        tampered["package"] = Value::String("tampered".to_string());
        assert!(!verify_manifest(&tampered));
    }

    #[test]
    fn password_hash_verifies() {
        let encoded = hash_password("correct horse battery staple");
        assert!(verify_password("correct horse battery staple", &encoded));
        assert!(!verify_password("wrong password", &encoded));
        assert!(!verify_password("x", "not-a-hash"));
    }
}

//! Per-relay host identity. The private scalar is encrypted with the current Windows user's DPAPI key.
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::PathBuf,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    },
};
use yubirelay_protocol::{decode_base64url, encode_base64url};

#[derive(Deserialize, Serialize)]
struct Stored {
    relay_url: String,
    pair_id: String,
    device_id: String,
    protected_key: String,
    #[serde(default)]
    protected_peer_key: Option<String>,
}
pub struct Identity {
    pub pair_id: String,
    pub device_id: String,
    key: SigningKey,
    pub peer_public_key: Option<String>,
}
impl Identity {
    pub fn generate() -> Self {
        Self {
            pair_id: String::new(),
            device_id: String::new(),
            key: SigningKey::random(&mut OsRng),
            peer_public_key: None,
        }
    }
    pub fn public_key(&self) -> String {
        encode_base64url(self.key.verifying_key().to_encoded_point(false).as_bytes())
    }
    pub fn proof(&self, nonce: &str) -> String {
        let message = format!(
            "YubiKeyRelay-v2\nhost\n{}\n{}\n{nonce}",
            self.pair_id, self.device_id
        );
        let signature: Signature = self.key.sign(message.as_bytes());
        encode_base64url(&signature.to_bytes())
    }
    pub fn recovery_proof(&self, nonce: &str) -> String {
        let message = format!("YubiKeyRelay-v2\nrecover\nhost\n{nonce}");
        let signature: Signature = self.key.sign(message.as_bytes());
        encode_base64url(&signature.to_bytes())
    }
    pub fn sign(&self, message: &[u8]) -> String {
        let signature: Signature = self.key.sign(message);
        encode_base64url(&signature.to_bytes())
    }
}
fn path(name: &str) -> Option<PathBuf> {
    let namespace = "YubiRelayHost";
    env::var_os("LOCALAPPDATA").map(|root| PathBuf::from(root).join(namespace).join(name))
}
fn dpapi(input: &[u8], encrypt: bool) -> Option<Vec<u8>> {
    let mut input = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into().ok()?,
        pbData: input.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        if encrypt {
            CryptProtectData(
                &mut input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &mut input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return None;
    }
    let result =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    unsafe {
        LocalFree(output.pbData.cast());
    }
    Some(result)
}
fn load_at(relay_url: &str, file: PathBuf) -> Option<Identity> {
    let stored: Stored = serde_json::from_slice(&fs::read(file).ok()?).ok()?;
    if stored.relay_url != relay_url {
        return None;
    }
    let protected = decode_base64url(&stored.protected_key, 4096).ok()?;
    let raw = dpapi(&protected, false)?;
    let key = SigningKey::from_slice(&raw).ok()?;
    let peer_public_key = match stored.protected_peer_key {
        Some(value) => {
            let protected = decode_base64url(&value, 4096).ok()?;
            Some(String::from_utf8(dpapi(&protected, false)?).ok()?)
        }
        None => None,
    };
    Some(Identity {
        pair_id: stored.pair_id,
        device_id: stored.device_id,
        key,
        peer_public_key,
    })
}
pub fn load(relay_url: &str) -> Option<Identity> {
    load_at(relay_url, path("activation.json")?)
}
pub fn load_pending(relay_url: &str) -> Option<Identity> {
    load_at(relay_url, path("pending-activation.json")?)
}
fn save_at(relay_url: &str, identity: &Identity, path: PathBuf) -> Result<(), &'static str> {
    let protected =
        dpapi(&identity.key.to_bytes(), true).ok_or("Не удалось защитить ключ устройства")?;
    let protected_peer_key = match &identity.peer_public_key {
        Some(key) => Some(encode_base64url(
            &dpapi(key.as_bytes(), true).ok_or("Не удалось защитить ключ пары")?,
        )),
        None => None,
    };
    let stored = Stored {
        relay_url: relay_url.into(),
        pair_id: identity.pair_id.clone(),
        device_id: identity.device_id.clone(),
        protected_key: encode_base64url(&protected),
        protected_peer_key,
    };
    fs::create_dir_all(path.parent().ok_or("Нет папки настроек")?)
        .map_err(|_| "Не удалось сохранить активацию")?;
    let serialized = serde_json::to_vec(&stored).map_err(|_| "Не удалось сохранить активацию")?;
    fs::write(path, serialized).map_err(|_| "Не удалось сохранить активацию")
}
pub fn save(relay_url: &str, identity: &Identity) -> Result<(), &'static str> {
    save_at(
        relay_url,
        identity,
        path("activation.json").ok_or("Нет профиля Windows")?,
    )
}
pub fn save_pending(relay_url: &str, identity: &Identity) -> Result<(), &'static str> {
    save_at(
        relay_url,
        identity,
        path("pending-activation.json").ok_or("Нет профиля Windows")?,
    )
}
pub fn clear_pending() {
    if let Some(path) = path("pending-activation.json") {
        let _ = fs::remove_file(path);
    }
}
pub fn clear() {
    clear_pending();
    if let Some(path) = path("activation.json") {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validated_host_url;

    #[test]
    fn active_and_pending_keys_are_scoped_to_the_configured_relay() {
        let address = "wss://relay.example/host";
        let dir = env::temp_dir().join(format!("yr-host-port-{}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        for file in ["activation.json", "pending-activation.json"] {
            assert_eq!(validated_host_url(address).unwrap(), address);
            let mut identity = Identity::generate();
            if file == "activation.json" {
                identity.device_id = "device".into();
                identity.pair_id = "pair".into();
                identity.peer_public_key = Some(Identity::generate().public_key());
            }
            let file = dir.join(file);
            save_at(address, &identity, file.clone()).unwrap();
            let saved = fs::read(&file).unwrap();
            let restored = load_at(address, file.clone()).unwrap();
            assert!(restored.public_key() == identity.public_key());
            assert!(restored.peer_public_key == identity.peer_public_key);
            assert!(
                restored.device_id == identity.device_id && restored.pair_id == identity.pair_id
            );
            assert!(saved == fs::read(&file).unwrap());
            for other in ["wss://other.example/host", "wss://relay.example:8443/host"] {
                assert!(load_at(other, file.clone()).is_none());
            }
            fs::remove_file(file).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }
}

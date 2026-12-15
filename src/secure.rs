//! Signed WebAuthn payloads. Routing metadata remains visible to the trusted relay.
use crate::activation::Identity;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use yubirelay_protocol::{
    decode_base64url, decode_json_body, encode_json_body, parse_envelope, serialize_envelope,
    Envelope, MessageType as Kind, Payload, WebAuthnRequestPayload, WebAuthnResultPayload,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedBody {
    body_b64u: String,
    signature: String,
}

fn key_bytes(value: &str) -> Option<Vec<u8>> {
    let bytes = decode_base64url(value, 65).ok()?;
    if bytes.len() != 65 || VerifyingKey::from_sec1_bytes(&bytes).is_err() {
        return None;
    }
    Some(bytes)
}

pub fn fingerprint(host_key: &str, client_key: &str) -> Option<String> {
    let host = key_bytes(host_key)?;
    let client = key_bytes(client_key)?;
    let mut hash = Sha256::new();
    hash.update(b"YubiKeyRelay-pair-v1\0");
    hash.update(host);
    hash.update(client);
    let bytes = hash.finalize();
    Some(
        bytes[..12]
            .chunks(2)
            .map(|chunk| format!("{:02X}{:02X}", chunk[0], chunk[1]))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

fn signed_message(env: &Envelope, origin: &str, body_b64u: &str) -> Vec<u8> {
    let kind = match env.kind {
        Kind::WebAuthnCreate => "webauthn.create",
        Kind::WebAuthnGet => "webauthn.get",
        Kind::WebAuthnResult => "webauthn.result",
        _ => unreachable!("signed WebAuthn kind"),
    };
    format!(
        "YubiKeyRelay-signed-v1\n{}\n{}\n{}\n{}\n{}\n{}",
        env.session_id, env.request_id, kind, env.expires_at, origin, body_b64u
    )
    .into_bytes()
}

fn verify(peer_public_key: &str, message: &[u8], signature: &str) -> Option<()> {
    let key = VerifyingKey::from_sec1_bytes(&key_bytes(peer_public_key)?).ok()?;
    let bytes = decode_base64url(signature, 64).ok()?;
    let signature = Signature::from_slice(&bytes).ok()?;
    key.verify(message, &signature).ok()
}

pub fn signed_result(wire: &str, now: u64, identity: &Identity) -> Option<String> {
    let mut env = parse_envelope(wire, now).ok()?;
    if env.kind != Kind::WebAuthnResult {
        return None;
    }
    let Payload::WebAuthnResult(payload) = &env.payload else {
        return None;
    };
    let body = payload.body_b64u.clone();
    let signature = identity.sign(&signed_message(&env, "", &body));
    let wrapper = encode_json_body(
        &serde_json::to_value(SignedBody {
            body_b64u: body,
            signature,
        })
        .ok()?,
    )
    .ok()?;
    env.payload = Payload::WebAuthnResult(WebAuthnResultPayload { body_b64u: wrapper });
    serialize_envelope(&env, now).ok()
}

pub fn verified_request(wire: &str, now: u64, peer_public_key: &str) -> Option<String> {
    let mut env = parse_envelope(wire, now).ok()?;
    if !matches!(env.kind, Kind::WebAuthnCreate | Kind::WebAuthnGet) {
        return None;
    }
    let Payload::WebAuthnRequest(payload) = &env.payload else {
        return None;
    };
    let origin = payload.origin.clone();
    let raw = decode_base64url(&payload.body_b64u, 128 * 1024).ok()?;
    let body: SignedBody = serde_json::from_slice(&raw).ok()?;
    verify(
        peer_public_key,
        &signed_message(&env, &origin, &body.body_b64u),
        &body.signature,
    )?;
    decode_json_body(&body.body_b64u).ok()?;
    env.payload = Payload::WebAuthnRequest(WebAuthnRequestPayload {
        origin,
        body_b64u: body.body_b64u,
    });
    serialize_envelope(&env, now).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use yubirelay_protocol::{id_from_random, VERSION};

    #[test]
    fn signed_request_rejects_modified_origin_and_body() {
        let client = Identity::generate();
        let session_id = id_from_random([1; 16]);
        let request_id = id_from_random([2; 16]);
        let body_b64u = encode_json_body(&json!({"rpId":"example.com"})).unwrap();
        let mut env = Envelope {
            v: VERSION,
            session_id,
            request_id,
            kind: Kind::WebAuthnGet,
            expires_at: 1_800_000_060_000,
            payload: Payload::WebAuthnRequest(WebAuthnRequestPayload {
                origin: "https://example.com".into(),
                body_b64u: body_b64u.clone(),
            }),
        };
        let signature = client.sign(&signed_message(&env, "https://example.com", &body_b64u));
        let wrapped =
            encode_json_body(&json!({"body_b64u":body_b64u,"signature":signature})).unwrap();
        env.payload = Payload::WebAuthnRequest(WebAuthnRequestPayload {
            origin: "https://example.com".into(),
            body_b64u: wrapped,
        });
        let wire = serialize_envelope(&env, 1_800_000_000_000).unwrap();
        assert!(verified_request(&wire, 1_800_000_000_000, &client.public_key()).is_some());
        let wrong = wire.replace("https://example.com", "https://attacker.com");
        assert!(verified_request(&wrong, 1_800_000_000_000, &client.public_key()).is_none());
        assert!(
            verified_request(&wire, 1_800_000_000_000, &Identity::generate().public_key())
                .is_none()
        );
    }

    #[test]
    fn fingerprint_depends_on_both_keys_and_order() {
        let host = Identity::generate().public_key();
        let client = Identity::generate().public_key();
        let code = fingerprint(&host, &client).unwrap();
        assert_eq!(code.len(), 29);
        assert_ne!(code, fingerprint(&client, &host).unwrap());
        assert!(fingerprint("invalid", &client).is_none());
    }

    #[test]
    fn signed_result_binds_response_to_session_and_request() {
        let host = Identity::generate();
        let env = Envelope {
            v: VERSION,
            session_id: id_from_random([3; 16]),
            request_id: id_from_random([4; 16]),
            kind: Kind::WebAuthnResult,
            expires_at: 1_800_000_060_000,
            payload: Payload::WebAuthnResult(WebAuthnResultPayload {
                body_b64u: encode_json_body(&json!({"id":"credential"})).unwrap(),
            }),
        };
        let wire = serialize_envelope(&env, 1_800_000_000_000).unwrap();
        let signed = signed_result(&wire, 1_800_000_000_000, &host).unwrap();
        let signed = parse_envelope(&signed, 1_800_000_000_000).unwrap();
        let Payload::WebAuthnResult(payload) = &signed.payload else {
            panic!("result")
        };
        let raw = decode_base64url(&payload.body_b64u, 128 * 1024).unwrap();
        let body: SignedBody = serde_json::from_slice(&raw).unwrap();
        verify(
            &host.public_key(),
            &signed_message(&signed, "", &body.body_b64u),
            &body.signature,
        )
        .unwrap();
        let mut forged = signed;
        forged.request_id = id_from_random([5; 16]);
        assert!(verify(
            &host.public_key(),
            &signed_message(&forged, "", &body.body_b64u),
            &body.signature
        )
        .is_none());
    }
}

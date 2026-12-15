use std::collections::{HashMap, HashSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

pub const VERSION: u64 = 1;
pub const MAX_WIRE_BYTES: usize = 256 * 1024;
pub const MAX_BODY_BYTES: usize = 128 * 1024;
pub const MAX_TTL_MS: u64 = 180_000;
pub const MAX_PAIR_TTL_MS: u64 = 60_000;
pub const MAX_CLOCK_SKEW_MS: u64 = 10_000;
pub const MAX_SESSIONS: usize = 32;
pub const MAX_REQUESTS_PER_SESSION: usize = 256;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageType {
    #[serde(rename = "pair.request")]
    PairRequest,
    #[serde(rename = "pair.approve")]
    PairApprove,
    #[serde(rename = "pair.reject")]
    PairReject,
    #[serde(rename = "session.ready")]
    SessionReady,
    #[serde(rename = "device.status")]
    DeviceStatus,
    #[serde(rename = "webauthn.create")]
    WebAuthnCreate,
    #[serde(rename = "webauthn.get")]
    WebAuthnGet,
    #[serde(rename = "webauthn.result")]
    WebAuthnResult,
    #[serde(rename = "webauthn.error")]
    WebAuthnError,
    #[serde(rename = "webauthn.cancel")]
    WebAuthnCancel,
    #[serde(rename = "ping")]
    Ping,
    #[serde(rename = "pong")]
    Pong,
    #[serde(rename = "disconnect")]
    Disconnect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    NetworkLost,
    KeyMissing,
    Busy,
    PinRequired,
    PinInvalid,
    UserCancelled,
    Timeout,
    UnsupportedPlatform,
    SiteRejected,
    ProtocolError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    Missing,
    Ready,
    Busy,
    Error,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairRequestPayload {
    pub code: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPayload {
    pub code: ErrorCode,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceStatusPayload {
    pub status: DeviceState,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnRequestPayload {
    pub origin: String,
    pub body_b64u: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAuthnResultPayload {
    pub body_b64u: String,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Payload {
    PairRequest(PairRequestPayload),
    Empty(Empty),
    Error(ErrorPayload),
    DeviceStatus(DeviceStatusPayload),
    WebAuthnRequest(WebAuthnRequestPayload),
    WebAuthnResult(WebAuthnResultPayload),
}

#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    pub v: u64,
    pub session_id: String,
    pub request_id: String,
    pub kind: MessageType,
    pub expires_at: u64,
    pub payload: Payload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationError {
    InvalidEnvelope,
    UnsupportedVersion,
    Expired,
    Oversized,
    Duplicate,
    Limit,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEnvelope {
    v: u64,
    session_id: String,
    request_id: String,
    #[serde(rename = "type")]
    kind: MessageType,
    expires_at: u64,
    payload: Value,
}

// The host supplies 16 cryptographically random bytes from the OS RNG.
pub fn id_from_random(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn valid_uuid_v4(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                b.is_ascii_digit() || matches!(*b, b'a'..=b'f')
            }
        })
        && bytes[14] == b'4'
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
}

fn validate_common(
    wire: &WireEnvelope,
    now: u64,
    clock_skew_ms: u64,
) -> Result<(), ValidationError> {
    if wire.v != VERSION {
        return Err(ValidationError::UnsupportedVersion);
    }
    if !valid_uuid_v4(&wire.session_id) || !valid_uuid_v4(&wire.request_id) {
        return Err(ValidationError::InvalidEnvelope);
    }
    if wire.expires_at > MAX_SAFE_INTEGER || wire.expires_at <= now {
        return Err(ValidationError::Expired);
    }
    if wire.expires_at - now > MAX_TTL_MS + clock_skew_ms {
        return Err(ValidationError::InvalidEnvelope);
    }
    if wire.kind == MessageType::PairRequest
        && wire.expires_at - now > MAX_PAIR_TTL_MS + clock_skew_ms
    {
        return Err(ValidationError::InvalidEnvelope);
    }
    Ok(())
}

fn valid_origin(value: &str) -> bool {
    if value.is_empty() || value.len() > 2048 {
        return false;
    }
    let Ok(url) = Url::parse(value) else {
        return false;
    };
    if url.origin().ascii_serialization() != value {
        return false;
    }
    url.scheme() == "https"
        || (url.scheme() == "http"
            && matches!(
                url.host_str(),
                Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
            ))
}

pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_base64url(value: &str, max_bytes: usize) -> Result<Vec<u8>, ValidationError> {
    if value.len() > (max_bytes * 4).div_ceil(3) + 2 {
        return Err(ValidationError::Oversized);
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ValidationError::InvalidEnvelope);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ValidationError::InvalidEnvelope)?;
    if bytes.len() > max_bytes {
        return Err(ValidationError::Oversized);
    }
    if URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err(ValidationError::InvalidEnvelope);
    }
    Ok(bytes)
}

pub fn decode_json_body(value: &str) -> Result<Value, ValidationError> {
    let bytes = decode_base64url(value, MAX_BODY_BYTES)?;
    let parsed: Value =
        serde_json::from_slice(&bytes).map_err(|_| ValidationError::InvalidEnvelope)?;
    if !parsed.is_object() {
        return Err(ValidationError::InvalidEnvelope);
    }
    Ok(parsed)
}

pub fn encode_json_body(value: &Value) -> Result<String, ValidationError> {
    if !value.is_object() {
        return Err(ValidationError::InvalidEnvelope);
    }
    let bytes = serde_json::to_vec(value).map_err(|_| ValidationError::InvalidEnvelope)?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(ValidationError::Oversized);
    }
    Ok(encode_base64url(&bytes))
}

fn typed_payload(kind: MessageType, value: Value) -> Result<Payload, ValidationError> {
    let invalid = |_| ValidationError::InvalidEnvelope;
    match kind {
        MessageType::PairRequest => {
            let payload: PairRequestPayload = serde_json::from_value(value).map_err(invalid)?;
            let valid = (6..=12).contains(&payload.code.len())
                && payload
                    .code
                    .bytes()
                    .all(|b| matches!(b, b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'2'..=b'9'));
            if !valid {
                return Err(ValidationError::InvalidEnvelope);
            }
            Ok(Payload::PairRequest(payload))
        }
        MessageType::PairApprove
        | MessageType::SessionReady
        | MessageType::WebAuthnCancel
        | MessageType::Ping
        | MessageType::Pong => {
            let payload: Empty = serde_json::from_value(value).map_err(invalid)?;
            Ok(Payload::Empty(payload))
        }
        MessageType::PairReject | MessageType::WebAuthnError | MessageType::Disconnect => {
            let payload: ErrorPayload = serde_json::from_value(value).map_err(invalid)?;
            Ok(Payload::Error(payload))
        }
        MessageType::DeviceStatus => {
            let payload: DeviceStatusPayload = serde_json::from_value(value).map_err(invalid)?;
            Ok(Payload::DeviceStatus(payload))
        }
        MessageType::WebAuthnCreate | MessageType::WebAuthnGet => {
            let payload: WebAuthnRequestPayload = serde_json::from_value(value).map_err(invalid)?;
            if !valid_origin(&payload.origin) {
                return Err(ValidationError::InvalidEnvelope);
            }
            decode_json_body(&payload.body_b64u)?;
            Ok(Payload::WebAuthnRequest(payload))
        }
        MessageType::WebAuthnResult => {
            let payload: WebAuthnResultPayload = serde_json::from_value(value).map_err(invalid)?;
            decode_json_body(&payload.body_b64u)?;
            Ok(Payload::WebAuthnResult(payload))
        }
    }
}

fn has_duplicate_keys(wire: &str) -> bool {
    let bytes = wire.as_bytes();
    let mut scopes: Vec<HashSet<String>> = Vec::new();
    let mut start = 0;
    while start < bytes.len() {
        if bytes[start] == b'{' {
            scopes.push(HashSet::new());
            start += 1;
            continue;
        }
        if bytes[start] == b'}' {
            scopes.pop();
            start += 1;
            continue;
        }
        if bytes[start] != b'"' {
            start += 1;
            continue;
        }
        let mut end = start + 1;
        let mut escaped = false;
        while end < bytes.len() {
            let current = bytes[end];
            if escaped {
                escaped = false;
                end += 1;
                continue;
            }
            if current == b'\\' {
                escaped = true;
                end += 1;
                continue;
            }
            if current == b'"' {
                break;
            }
            end += 1;
        }
        if end >= bytes.len() {
            return true;
        }
        let mut following = end + 1;
        while following < bytes.len() && matches!(bytes[following], b' ' | b'\n' | b'\r' | b'\t') {
            following += 1;
        }
        if following < bytes.len() && bytes[following] == b':' {
            let Ok(key) = serde_json::from_slice::<String>(&bytes[start..=end]) else {
                return true;
            };
            let Some(seen) = scopes.last_mut() else {
                return true;
            };
            if !seen.insert(key) {
                return true;
            }
        }
        start = end + 1;
    }
    false
}

pub fn parse_envelope(wire: &str, now: u64) -> Result<Envelope, ValidationError> {
    if wire.len() > MAX_WIRE_BYTES {
        return Err(ValidationError::Oversized);
    }
    if has_duplicate_keys(wire) {
        return Err(ValidationError::InvalidEnvelope);
    }
    let raw: WireEnvelope =
        serde_json::from_str(wire).map_err(|_| ValidationError::InvalidEnvelope)?;
    validate_common(&raw, now, MAX_CLOCK_SKEW_MS)?;
    let payload = typed_payload(raw.kind, raw.payload)?;
    Ok(Envelope {
        v: raw.v,
        session_id: raw.session_id,
        request_id: raw.request_id,
        kind: raw.kind,
        expires_at: raw.expires_at,
        payload,
    })
}

pub fn serialize_envelope(envelope: &Envelope, now: u64) -> Result<String, ValidationError> {
    let payload = match (&envelope.kind, &envelope.payload) {
        (MessageType::PairRequest, Payload::PairRequest(p)) => serde_json::to_value(p),
        (
            MessageType::PairApprove
            | MessageType::SessionReady
            | MessageType::WebAuthnCancel
            | MessageType::Ping
            | MessageType::Pong,
            Payload::Empty(p),
        ) => serde_json::to_value(p),
        (
            MessageType::PairReject | MessageType::WebAuthnError | MessageType::Disconnect,
            Payload::Error(p),
        ) => serde_json::to_value(p),
        (MessageType::DeviceStatus, Payload::DeviceStatus(p)) => serde_json::to_value(p),
        (MessageType::WebAuthnCreate | MessageType::WebAuthnGet, Payload::WebAuthnRequest(p)) => {
            serde_json::to_value(p)
        }
        (MessageType::WebAuthnResult, Payload::WebAuthnResult(p)) => serde_json::to_value(p),
        _ => return Err(ValidationError::InvalidEnvelope),
    }
    .map_err(|_| ValidationError::InvalidEnvelope)?;
    let raw = WireEnvelope {
        v: envelope.v,
        session_id: envelope.session_id.clone(),
        request_id: envelope.request_id.clone(),
        kind: envelope.kind,
        expires_at: envelope.expires_at,
        payload,
    };
    validate_common(&raw, now, 0)?;
    let wire = serde_json::to_string(&raw).map_err(|_| ValidationError::InvalidEnvelope)?;
    parse_envelope(&wire, now)?;
    Ok(wire)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestKind {
    Pair,
    WebAuthn,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestState {
    Pending,
    Completed,
    Cancelled,
}
#[derive(Debug, Clone, Copy)]
struct Pending {
    kind: RequestKind,
    expires_at: u64,
    state: RequestState,
}

#[derive(Default)]
pub struct RequestTracker {
    sessions: HashMap<String, HashMap<String, Pending>>,
}

impl RequestTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, envelope: &Envelope, now: u64) -> Result<(), ValidationError> {
        serialize_envelope(envelope, now)?;
        let kind = match envelope.kind {
            MessageType::PairRequest => RequestKind::Pair,
            MessageType::WebAuthnCreate | MessageType::WebAuthnGet => RequestKind::WebAuthn,
            _ => return Err(ValidationError::InvalidEnvelope),
        };
        if !self.sessions.contains_key(&envelope.session_id) && self.sessions.len() >= MAX_SESSIONS
        {
            return Err(ValidationError::Limit);
        }
        let requests = self
            .sessions
            .entry(envelope.session_id.clone())
            .or_default();
        if requests.contains_key(&envelope.request_id) {
            return Err(ValidationError::Duplicate);
        }
        if requests.len() >= MAX_REQUESTS_PER_SESSION {
            return Err(ValidationError::Limit);
        }
        requests.insert(
            envelope.request_id.clone(),
            Pending {
                kind,
                expires_at: envelope.expires_at,
                state: RequestState::Pending,
            },
        );
        Ok(())
    }

    pub fn accept(&mut self, envelope: &Envelope, now: u64) -> Result<bool, ValidationError> {
        serialize_envelope(envelope, now)?;
        let Some(pending) = self
            .sessions
            .get_mut(&envelope.session_id)
            .and_then(|requests| requests.get_mut(&envelope.request_id))
        else {
            return Ok(false);
        };
        if pending.state != RequestState::Pending
            || now >= pending.expires_at
            || envelope.expires_at > pending.expires_at
        {
            return Ok(false);
        }
        match (pending.kind, envelope.kind) {
            (RequestKind::WebAuthn, MessageType::WebAuthnCancel) => {
                pending.state = RequestState::Cancelled;
                Ok(true)
            }
            (RequestKind::Pair, MessageType::PairApprove | MessageType::PairReject)
            | (RequestKind::WebAuthn, MessageType::WebAuthnResult | MessageType::WebAuthnError) => {
                pending.state = RequestState::Completed;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub fn close_session(&mut self, session_id: &str) {
        self.sessions.remove(session_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_keys_are_scoped_to_each_json_object() {
        assert!(!has_duplicate_keys(
            r#"{"type":"ping","payload":{"type":"nested"}}"#
        ));
        assert!(has_duplicate_keys(r#"{"payload":{"a":1,"\u0061":2}}"#));
    }

    const NOW: u64 = 1_800_000_000_000;
    const SESSION: &str = "123e4567-e89b-42d3-a456-426614174000";
    const REQUEST: &str = "123e4567-e89b-42d3-a456-426614174001";

    fn envelope(kind: MessageType, payload: Payload) -> Envelope {
        Envelope {
            v: VERSION,
            session_id: SESSION.into(),
            request_id: REQUEST.into(),
            kind,
            expires_at: NOW + 60_000,
            payload,
        }
    }

    #[test]
    fn round_trip_and_reject_fields() {
        let request = envelope(
            MessageType::WebAuthnGet,
            Payload::WebAuthnRequest(WebAuthnRequestPayload {
                origin: "https://example.test".into(),
                body_b64u: "e30".into(),
            }),
        );
        let wire = serialize_envelope(&request, NOW).unwrap();
        assert!(parse_envelope(&wire, NOW).unwrap() == request);
        let invalid = wire.replacen("\"payload\":", "\"extra\":1,\"payload\":", 1);
        assert_eq!(
            parse_envelope(&invalid, NOW).err(),
            Some(ValidationError::InvalidEnvelope)
        );
        assert_eq!(
            parse_envelope(&wire, NOW + 60_000).err(),
            Some(ValidationError::Expired)
        );
    }

    #[test]
    fn base64url_and_size() {
        let bytes = [0, 1, 2, 253, 254, 255];
        let encoded = encode_base64url(&bytes);
        assert_eq!(
            decode_base64url(&encoded, MAX_BODY_BYTES)
                .unwrap()
                .as_slice(),
            bytes.as_slice()
        );
        for invalid in ["Zg==", "Zg+", "Zh", "Z", " private "] {
            assert_eq!(
                decode_base64url(invalid, MAX_BODY_BYTES),
                Err(ValidationError::InvalidEnvelope)
            );
        }
        assert_eq!(
            decode_base64url(
                &encode_base64url(&vec![0; MAX_BODY_BYTES + 1]),
                MAX_BODY_BYTES
            ),
            Err(ValidationError::Oversized)
        );
        assert_eq!(
            decode_json_body("W10"),
            Err(ValidationError::InvalidEnvelope)
        );
    }

    #[test]
    fn version_and_id() {
        let request = envelope(MessageType::Ping, Payload::Empty(Empty {}));
        let mut wire: Value =
            serde_json::from_str(&serialize_envelope(&request, NOW).unwrap()).unwrap();
        wire["v"] = Value::from(2);
        assert_eq!(
            parse_envelope(&wire.to_string(), NOW).err(),
            Some(ValidationError::UnsupportedVersion)
        );
        wire["v"] = Value::from(1);
        wire["request_id"] = Value::from("not-an-id");
        assert_eq!(
            parse_envelope(&wire.to_string(), NOW).err(),
            Some(ValidationError::InvalidEnvelope)
        );
        assert!(valid_uuid_v4(&id_from_random([7; 16])));
        assert_eq!(
            parse_envelope(&"x".repeat(MAX_WIRE_BYTES + 1), NOW).err(),
            Some(ValidationError::Oversized)
        );
        let mut pair = envelope(
            MessageType::PairRequest,
            Payload::PairRequest(PairRequestPayload {
                code: "ABCD23".into(),
            }),
        );
        pair.expires_at = NOW + MAX_PAIR_TTL_MS + 1;
        assert_eq!(
            serialize_envelope(&pair, NOW).err(),
            Some(ValidationError::InvalidEnvelope)
        );
        let mut remote: Value = serde_json::from_str(
            &serialize_envelope(
                &envelope(
                    MessageType::PairRequest,
                    Payload::PairRequest(PairRequestPayload {
                        code: "ABCD23".into(),
                    }),
                ),
                NOW,
            )
            .unwrap(),
        )
        .unwrap();
        remote["expires_at"] = Value::from(NOW + MAX_PAIR_TTL_MS + 500);
        assert!(parse_envelope(&remote.to_string(), NOW).is_ok());
        remote["expires_at"] = Value::from(NOW + MAX_PAIR_TTL_MS + MAX_CLOCK_SKEW_MS + 1);
        assert_eq!(
            parse_envelope(&remote.to_string(), NOW).err(),
            Some(ValidationError::InvalidEnvelope)
        );
    }

    #[test]
    fn one_shot_cancel_and_late() {
        let request = envelope(
            MessageType::WebAuthnCreate,
            Payload::WebAuthnRequest(WebAuthnRequestPayload {
                origin: "https://example.test".into(),
                body_b64u: "e30".into(),
            }),
        );
        let response = envelope(
            MessageType::WebAuthnResult,
            Payload::WebAuthnResult(WebAuthnResultPayload {
                body_b64u: "e30".into(),
            }),
        );
        let cancel = envelope(MessageType::WebAuthnCancel, Payload::Empty(Empty {}));
        let mut tracker = RequestTracker::new();
        tracker.register(&request, NOW).unwrap();
        assert_eq!(
            tracker.register(&request, NOW),
            Err(ValidationError::Duplicate)
        );
        assert!(tracker.accept(&cancel, NOW + 1).unwrap());
        assert!(!tracker.accept(&response, NOW + 2).unwrap());
        tracker.close_session(SESSION);
        tracker.register(&request, NOW + 3).unwrap();
        let mut late = response;
        late.expires_at = NOW + 120_000;
        assert!(!tracker.accept(&late, NOW + 60_000).unwrap());
    }
}

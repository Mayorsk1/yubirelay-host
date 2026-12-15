//! Local Windows WebAuthn execution. Only the host calls this, after owner consent.
use std::{ptr::null_mut, slice};

use crate::RejectionReason;
use serde::Serialize;
use serde_json::{json, Value};
use url::Url;
use windows_sys::{
    core::GUID,
    Win32::{
        Devices::DeviceAndDriverInstallation::{
            SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo, SetupDiGetClassDevsW,
            SetupDiGetDeviceInstanceIdW, DIGCF_ALLCLASSES, DIGCF_PRESENT, SP_DEVINFO_DATA,
        },
        Foundation::HWND,
        Networking::WindowsWebServices::*,
    },
};
use yubirelay_protocol::{
    decode_base64url, decode_json_body, encode_base64url, ErrorCode, WebAuthnRequestPayload,
};

const MAX_NATIVE_BYTES: usize = 128 * 1024;

// windows-sys 0.61 stops at assertion v5. Windows WebAuthn API 9 adds these
// four fields in v6, after the complete v5 structure.
#[repr(C)]
struct AssertionV6 {
    base: WEBAUTHN_ASSERTION,
    cb_client_data_json: u32,
    pb_client_data_json: *mut u8,
    cb_authentication_response_json: u32,
    pb_authentication_response_json: *mut u8,
}

/// Checks only whether a USB device with Yubico's vendor ID is present.
/// WebAuthn capability is established by an approved operation, not this check.
pub fn yubikey_usb_present() -> Option<bool> {
    unsafe {
        let devices = SetupDiGetClassDevsW(
            null_mut(),
            null_mut(),
            null_mut(),
            DIGCF_PRESENT | DIGCF_ALLCLASSES,
        );
        if devices == -1 {
            return None;
        }
        let mut found = false;
        let mut index = 0;
        loop {
            let mut info = SP_DEVINFO_DATA {
                cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
                ..Default::default()
            };
            if SetupDiEnumDeviceInfo(devices, index, &mut info) == 0 {
                break;
            }
            let mut id = [0u16; 512];
            if SetupDiGetDeviceInstanceIdW(
                devices,
                &info,
                id.as_mut_ptr(),
                id.len() as u32,
                null_mut(),
            ) != 0
            {
                let end = id.iter().position(|&c| c == 0).unwrap_or(id.len());
                if String::from_utf16_lossy(&id[..end])
                    .to_ascii_uppercase()
                    .contains("VID_1050")
                {
                    found = true;
                    break;
                }
            }
            index += 1;
        }
        SetupDiDestroyDeviceInfoList(devices);
        Some(found)
    }
}

pub struct Request {
    pub origin: String,
    pub rp_id: String,
    pub challenge: String,
    pub timeout_ms: u32,
    pub uv: u32,
    pub operation: Operation,
}

#[derive(Serialize)]
struct CollectedClientData<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    challenge: &'a str,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

fn client_data_json(request: &Request) -> Result<Vec<u8>, ErrorCode> {
    serde_json::to_vec(&CollectedClientData {
        kind: if matches!(request.operation, Operation::Create { .. }) {
            "webauthn.create"
        } else {
            "webauthn.get"
        },
        challenge: &request.challenge,
        origin: &request.origin,
        cross_origin: false,
    })
    .map_err(|_| ErrorCode::ProtocolError)
}

pub enum Operation {
    Create {
        rp_name: String,
        user_id: Vec<u8>,
        user_name: String,
        display_name: String,
        resident: bool,
        prefer_resident: bool,
        cred_props: bool,
        attestation_preference: u32,
        exclude: Vec<Vec<u8>>,
    },
    Get {
        allow: Vec<Vec<u8>>,
    },
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str, ErrorCode> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(ErrorCode::ProtocolError)
}

fn ids(value: Option<&Value>) -> Result<Vec<Vec<u8>>, ErrorCode> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let items = value.as_array().ok_or(ErrorCode::ProtocolError)?;
    if items.len() > 16 {
        return Err(ErrorCode::ProtocolError);
    }
    items
        .iter()
        .map(|item| {
            if field(item, "type")? != "public-key" {
                return Err(ErrorCode::ProtocolError);
            }
            let id =
                decode_base64url(field(item, "id")?, 1024).map_err(|_| ErrorCode::ProtocolError)?;
            if id.is_empty() {
                return Err(ErrorCode::ProtocolError);
            }
            Ok(id)
        })
        .collect()
}

pub fn parse_request(payload: &WebAuthnRequestPayload, create: bool) -> Result<Request, ErrorCode> {
    let url = Url::parse(&payload.origin).map_err(|_| ErrorCode::ProtocolError)?;
    let host = url.host_str().ok_or(ErrorCode::ProtocolError)?;
    if payload.origin != url.origin().ascii_serialization()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https" || (url.scheme() == "http" && host == "localhost"))
    {
        return Err(ErrorCode::ProtocolError);
    }
    let body = decode_json_body(&payload.body_b64u).map_err(|_| ErrorCode::ProtocolError)?;
    let challenge = field(&body, "challenge")?.to_string();
    let challenge_bytes =
        decode_base64url(&challenge, 1024).map_err(|_| ErrorCode::ProtocolError)?;
    if challenge_bytes.len() < 16 {
        return Err(ErrorCode::ProtocolError);
    }
    let mut cred_props = false;
    if let Some(value) = body.get("extensions") {
        let extensions = value.as_object().ok_or(ErrorCode::ProtocolError)?;
        for (name, input) in extensions {
            match name.as_str() {
                "remoteDesktopClientOverride" => {
                    let fields = input.as_object().ok_or(ErrorCode::ProtocolError)?;
                    if fields.len() != 2
                        || fields.get("origin").and_then(Value::as_str)
                            != Some(payload.origin.as_str())
                        || fields
                            .get("sameOriginWithAncestors")
                            .and_then(Value::as_bool)
                            != Some(true)
                    {
                        return Err(ErrorCode::ProtocolError);
                    }
                }
                "credProps" if create => {
                    cred_props = input.as_bool() == Some(true);
                }
                // WebAuthn extensions are optional. An unsupported extension is
                // left unprocessed and receives no client or authenticator output.
                _ => {}
            }
        }
    }
    let rp_id = if create {
        let rp = body.get("rp").ok_or(ErrorCode::ProtocolError)?;
        match rp.get("id") {
            None => host,
            Some(_) => field(rp, "id")?,
        }
    } else {
        match body.get("rpId") {
            None => host,
            Some(_) => field(&body, "rpId")?,
        }
    };
    let valid_rp = if host == "localhost" {
        rp_id == "localhost"
    } else {
        matches!(url.host(), Some(url::Host::Domain(_)))
            && matches!(url::Host::parse(rp_id), Ok(url::Host::Domain(ref domain)) if domain == rp_id)
            && psl::domain_str(rp_id).is_some()
            && (rp_id == host || host.ends_with(&format!(".{rp_id}")))
    };
    if !valid_rp {
        return Err(ErrorCode::ProtocolError);
    }
    let timeout_ms = body
        .get("timeout")
        .and_then(Value::as_u64)
        .unwrap_or(120_000)
        .clamp(1_000, 120_000) as u32;
    let selection = body.get("authenticatorSelection");
    if selection
        .and_then(|s| s.get("authenticatorAttachment"))
        .and_then(Value::as_str)
        .is_some_and(|s| s != "cross-platform")
    {
        return Err(ErrorCode::UnsupportedPlatform);
    }
    let uv_text = if create {
        selection.and_then(|s| s.get("userVerification"))
    } else {
        body.get("userVerification")
    };
    let uv = match uv_text.and_then(Value::as_str).unwrap_or("preferred") {
        "required" => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        "preferred" => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED,
        "discouraged" => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
        _ => return Err(ErrorCode::ProtocolError),
    };
    let operation = if create {
        let attestation_preference = match body.get("attestation").and_then(Value::as_str) {
            Some("direct") => WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT,
            Some("indirect") => WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_INDIRECT,
            Some("enterprise") => return Err(ErrorCode::UnsupportedPlatform),
            // Unknown values are treated as absent by WebAuthn Level 3.
            _ => WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        };
        let params = body
            .get("pubKeyCredParams")
            .and_then(Value::as_array)
            .ok_or(ErrorCode::ProtocolError)?;
        if !params.iter().any(|p| {
            p.get("type").and_then(Value::as_str) == Some("public-key")
                && p.get("alg").and_then(Value::as_i64) == Some(-7)
        }) {
            return Err(ErrorCode::UnsupportedPlatform);
        }
        let requested_resident = selection
            .and_then(|s| s.get("residentKey"))
            .and_then(Value::as_str);
        let (resident, prefer_resident) = match requested_resident {
            Some("required") => (true, false),
            Some("discouraged") => (false, false),
            Some("preferred") => (false, true),
            None => (
                selection
                    .and_then(|s| s.get("requireResidentKey"))
                    .and_then(Value::as_bool)
                    == Some(true),
                false,
            ),
            Some(_) => return Err(ErrorCode::ProtocolError),
        };
        let rp = body.get("rp").ok_or(ErrorCode::ProtocolError)?;
        let user = body.get("user").ok_or(ErrorCode::ProtocolError)?;
        let user_id =
            decode_base64url(field(user, "id")?, 64).map_err(|_| ErrorCode::ProtocolError)?;
        if user_id.is_empty() {
            return Err(ErrorCode::ProtocolError);
        }
        Operation::Create {
            rp_name: field(rp, "name")?.to_string(),
            user_id,
            user_name: field(user, "name")?.to_string(),
            display_name: field(user, "displayName")?.to_string(),
            resident,
            prefer_resident,
            cred_props,
            attestation_preference,
            exclude: ids(body.get("excludeCredentials"))?,
        }
    } else {
        Operation::Get {
            allow: ids(body.get("allowCredentials"))?,
        }
    };
    Ok(Request {
        origin: payload.origin.clone(),
        rp_id: rp_id.to_string(),
        challenge,
        timeout_ms,
        uv,
        operation,
    })
}

/// UI-only fixed category. Never copies request fields or identifiers to the event stream.
pub fn rejection_reason(payload: &WebAuthnRequestPayload, code: ErrorCode) -> RejectionReason {
    if code != ErrorCode::UnsupportedPlatform {
        return RejectionReason::InvalidRequest;
    }
    let Ok(body) = decode_json_body(&payload.body_b64u) else {
        return RejectionReason::InvalidRequest;
    };
    if body
        .get("authenticatorSelection")
        .and_then(|selection| selection.get("authenticatorAttachment"))
        .and_then(Value::as_str)
        == Some("platform")
    {
        return RejectionReason::Platform;
    }
    RejectionReason::UnsupportedOptions
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

unsafe fn copy_native(ptr: *const u8, length: u32) -> Result<Vec<u8>, ErrorCode> {
    let len = length as usize;
    if ptr.is_null() || len == 0 || len > MAX_NATIVE_BYTES {
        return Err(ErrorCode::ProtocolError);
    }
    Ok(slice::from_raw_parts(ptr, len).to_vec())
}

fn native_error(hr: i32) -> ErrorCode {
    let name = unsafe {
        let ptr = WebAuthNGetErrorName(hr);
        if ptr.is_null() {
            String::new()
        } else {
            let mut len = 0;
            while len < 128 && *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(slice::from_raw_parts(ptr, len))
        }
    };
    #[cfg(test)]
    eprintln!("Windows WebAuthn error: {name} (HRESULT {hr:#010x})");
    if hr as u32 == 0x8001_011b {
        ErrorCode::UnsupportedPlatform
    } else if name.contains("NotAllowed") || name.contains("Abort") {
        ErrorCode::UserCancelled
    } else if name.contains("Timeout") {
        ErrorCode::Timeout
    } else if name.contains("InvalidState") {
        ErrorCode::SiteRejected
    } else if name.contains("NotSupported") {
        ErrorCode::UnsupportedPlatform
    } else if name.contains("NotFound") {
        ErrorCode::KeyMissing
    } else {
        ErrorCode::ProtocolError
    }
}

pub fn cancellation_id() -> Result<GUID, ErrorCode> {
    let mut id = GUID::default();
    let hr = unsafe { WebAuthNGetCancellationId(&mut id) };
    if hr < 0 {
        Err(native_error(hr))
    } else {
        Ok(id)
    }
}

pub fn cancel(id: &GUID) {
    unsafe {
        WebAuthNCancelCurrentOperation(id);
    }
}

fn credentials(ids: &[Vec<u8>]) -> Vec<WEBAUTHN_CREDENTIAL> {
    ids.iter()
        .map(|id| WEBAUTHN_CREDENTIAL {
            dwVersion: 1,
            cbId: id.len() as u32,
            pbId: id.as_ptr() as *mut u8,
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        })
        .collect()
}

pub fn execute(request: Request, hwnd: isize, cancel_id: GUID) -> Result<Value, ErrorCode> {
    let api_version = unsafe { WebAuthNGetApiVersionNumber() };
    if api_version < 2 {
        return Err(ErrorCode::UnsupportedPlatform);
    }
    // API 7 returns assertion v5; API 9 adds native response JSON in v6.
    if matches!(&request.operation, Operation::Get { .. }) && api_version < 7 {
        return Err(ErrorCode::UnsupportedPlatform);
    }
    if let Operation::Create {
        prefer_resident,
        cred_props,
        ..
    } = &request.operation
    {
        if (*prefer_resident || *cred_props) && api_version < 3 {
            return Err(ErrorCode::UnsupportedPlatform);
        }
    }
    let client_json = client_data_json(&request)?;
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: 1,
        cbClientDataJSON: client_json.len() as u32,
        pbClientDataJSON: client_json.as_ptr() as *mut u8,
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let rp_id = wide(&request.rp_id);
    let result = match request.operation {
        Operation::Create {
            rp_name,
            user_id,
            user_name,
            display_name,
            resident,
            prefer_resident,
            cred_props,
            attestation_preference,
            exclude,
        } => {
            let rp_name = wide(&rp_name);
            let user_name = wide(&user_name);
            let display_name = wide(&display_name);
            let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
                dwVersion: 1,
                pwszId: rp_id.as_ptr(),
                pwszName: rp_name.as_ptr(),
                pwszIcon: std::ptr::null(),
            };
            let user = WEBAUTHN_USER_ENTITY_INFORMATION {
                dwVersion: 1,
                cbId: user_id.len() as u32,
                pbId: user_id.as_ptr() as *mut u8,
                pwszName: user_name.as_ptr(),
                pwszIcon: std::ptr::null(),
                pwszDisplayName: display_name.as_ptr(),
            };
            let mut param = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
                dwVersion: 1,
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
            };
            let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
                cCredentialParameters: 1,
                pCredentialParameters: &mut param,
            };
            let mut excluded = credentials(&exclude);
            let mut options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
                dwVersion: if prefer_resident || cred_props { 4 } else { 2 },
                dwTimeoutMilliseconds: request.timeout_ms,
                CredentialList: WEBAUTHN_CREDENTIALS {
                    cCredentials: excluded.len() as u32,
                    pCredentials: if excluded.is_empty() {
                        null_mut()
                    } else {
                        excluded.as_mut_ptr()
                    },
                },
                dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
                bRequireResidentKey: i32::from(resident),
                bPreferResidentKey: i32::from(prefer_resident),
                dwUserVerificationRequirement: request.uv,
                dwAttestationConveyancePreference: attestation_preference,
                pCancellationId: &cancel_id as *const GUID as *mut GUID,
                ..Default::default()
            };
            let mut attestation = null_mut();
            let hr = unsafe {
                WebAuthNAuthenticatorMakeCredential(
                    hwnd as HWND,
                    &rp,
                    &user,
                    &params,
                    &client,
                    &mut options,
                    &mut attestation,
                )
            };
            let value = if hr < 0 {
                Err(native_error(hr))
            } else if attestation.is_null() {
                Err(ErrorCode::ProtocolError)
            } else {
                unsafe { create_result(&*attestation, &client_json, cred_props) }
            };
            if !attestation.is_null() {
                unsafe {
                    WebAuthNFreeCredentialAttestation(attestation);
                }
            }
            value
        }
        Operation::Get { allow } => {
            let mut allowed = credentials(&allow);
            let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
                dwVersion: 3,
                dwTimeoutMilliseconds: request.timeout_ms,
                CredentialList: WEBAUTHN_CREDENTIALS {
                    cCredentials: allowed.len() as u32,
                    pCredentials: if allowed.is_empty() {
                        null_mut()
                    } else {
                        allowed.as_mut_ptr()
                    },
                },
                dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
                dwUserVerificationRequirement: request.uv,
                pCancellationId: &cancel_id as *const GUID as *mut GUID,
                ..Default::default()
            };
            let mut assertion = null_mut();
            let hr = unsafe {
                WebAuthNAuthenticatorGetAssertion(
                    hwnd as HWND,
                    rp_id.as_ptr(),
                    &client,
                    &options,
                    &mut assertion,
                )
            };
            let value = if hr < 0 {
                Err(native_error(hr))
            } else if assertion.is_null() {
                Err(ErrorCode::ProtocolError)
            } else {
                unsafe { get_result(&*assertion, &client_json) }
            };
            if !assertion.is_null() {
                unsafe {
                    WebAuthNFreeAssertion(assertion);
                }
            }
            value
        }
    };
    result
}

unsafe fn create_result(
    a: &WEBAUTHN_CREDENTIAL_ATTESTATION,
    client: &[u8],
    cred_props: bool,
) -> Result<Value, ErrorCode> {
    let extension_results = if cred_props {
        if a.dwVersion < 4 {
            return Err(ErrorCode::UnsupportedPlatform);
        }
        json!({"credProps":{"rk":a.bResidentKey != 0}})
    } else {
        json!({})
    };
    let id = copy_native(a.pbCredentialId, a.cbCredentialId)?;
    let auth = copy_native(a.pbAuthenticatorData, a.cbAuthenticatorData)?;
    let object = copy_native(a.pbAttestationObject, a.cbAttestationObject)?;
    let pub_key = public_key_der(&auth)?;
    let id = encode_base64url(&id);
    Ok(json!({ "id": id, "rawId": id, "type": "public-key",
        "authenticatorAttachment": "cross-platform", "clientExtensionResults": extension_results,
        "response": { "clientDataJSON": encode_base64url(client),
            "authenticatorData": encode_base64url(&auth),
            "attestationObject": encode_base64url(&object),
            "publicKey": encode_base64url(&pub_key), "publicKeyAlgorithm": -7,
            "transports": transport_names(a.dwUsedTransport) } }))
}

unsafe fn get_result(a: &WEBAUTHN_ASSERTION, client: &[u8]) -> Result<Value, ErrorCode> {
    if a.dwVersion < 5 {
        return Err(ErrorCode::UnsupportedPlatform);
    }
    if a.dwVersion == 5 {
        return get_result_v5(a, client);
    }
    // Read the v6 tail only when Windows reports the matching structure version.
    let extended = &*(a as *const WEBAUTHN_ASSERTION as *const AssertionV6);
    let native_client = copy_native(extended.pb_client_data_json, extended.cb_client_data_json)
        .map_err(|code| {
            #[cfg(test)]
            eprintln!("get response: native client data unavailable");
            code
        })?;
    if native_client != client {
        #[cfg(test)]
        eprintln!("get response: native client data mismatch");
        return Err(ErrorCode::ProtocolError);
    }
    let id = encode_base64url(&copy_native(a.Credential.pbId, a.Credential.cbId)?);
    let auth = copy_native(a.pbAuthenticatorData, a.cbAuthenticatorData)?;
    let signature = copy_native(a.pbSignature, a.cbSignature)?;
    let raw = copy_native(
        extended.pb_authentication_response_json,
        extended.cb_authentication_response_json,
    )
    .map_err(|code| {
        #[cfg(test)]
        eprintln!("get response: Windows JSON unavailable");
        code
    })?;
    let native: Value = serde_json::from_slice(&raw).map_err(|_| {
        #[cfg(test)]
        eprintln!("get response: Windows JSON invalid");
        ErrorCode::ProtocolError
    })?;
    let response = native.get("response").ok_or(ErrorCode::ProtocolError)?;
    let checks = [
        (
            "rawId",
            native.get("rawId").and_then(Value::as_str) == Some(id.as_str()),
        ),
        (
            "id",
            native.get("id").and_then(Value::as_str) == Some(id.as_str()),
        ),
        (
            "type",
            native.get("type").and_then(Value::as_str) == Some("public-key"),
        ),
        (
            "attachment",
            native
                .get("authenticatorAttachment")
                .and_then(Value::as_str)
                == Some("cross-platform"),
        ),
        (
            "extensions",
            native
                .get("clientExtensionResults")
                .is_some_and(Value::is_object),
        ),
        (
            "clientDataJSON",
            response.get("clientDataJSON").and_then(Value::as_str)
                == Some(encode_base64url(client).as_str()),
        ),
        (
            "authenticatorData",
            response.get("authenticatorData").and_then(Value::as_str)
                == Some(encode_base64url(&auth).as_str()),
        ),
        (
            "signature",
            response.get("signature").and_then(Value::as_str)
                == Some(encode_base64url(&signature).as_str()),
        ),
        // Windows may serialize an absent user handle differently from cbUserId=0.
        (
            "userHandle",
            response.get("userHandle").is_some_and(|v| {
                v.is_null() || v.as_str().is_some_and(|s| decode_base64url(s, 64).is_ok())
            }),
        ),
    ];
    if checks.iter().any(|(_, valid)| !valid) {
        #[cfg(test)]
        for (field, valid) in checks {
            if !valid {
                eprintln!("get response: {field} mismatch");
            }
        }
        return Err(ErrorCode::ProtocolError);
    }
    Ok(native)
}

unsafe fn get_result_v5(a: &WEBAUTHN_ASSERTION, client: &[u8]) -> Result<Value, ErrorCode> {
    if a.dwUsedTransport & WEBAUTHN_CTAP_TRANSPORT_INTERNAL != 0 {
        return Err(ErrorCode::UnsupportedPlatform);
    }
    let id = encode_base64url(&copy_native(a.Credential.pbId, a.Credential.cbId)?);
    let auth = copy_native(a.pbAuthenticatorData, a.cbAuthenticatorData)?;
    let signature = copy_native(a.pbSignature, a.cbSignature)?;
    // A missing user handle is null in WebAuthn. A non-null, zero-length
    // Windows buffer represents an empty handle and must remain distinct.
    let user_handle = if a.pbUserId.is_null() {
        if a.cbUserId != 0 {
            return Err(ErrorCode::ProtocolError);
        }
        Value::Null
    } else if a.cbUserId > 64 {
        return Err(ErrorCode::ProtocolError);
    } else if a.cbUserId == 0 {
        Value::String(String::new())
    } else {
        Value::String(encode_base64url(&copy_native(a.pbUserId, a.cbUserId)?))
    };
    let mut result = json!({ "id": id, "rawId": id, "type": "public-key",
        "authenticatorAttachment": null, "clientExtensionResults": {},
        "response": { "clientDataJSON": encode_base64url(client),
            "authenticatorData": encode_base64url(&auth),
            "signature": encode_base64url(&signature),
            "userHandle": user_handle } });
    let external_transports = WEBAUTHN_CTAP_TRANSPORT_USB
        | WEBAUTHN_CTAP_TRANSPORT_NFC
        | WEBAUTHN_CTAP_TRANSPORT_BLE
        | WEBAUTHN_CTAP_TRANSPORT_HYBRID;
    if a.dwUsedTransport & external_transports != 0 {
        result["authenticatorAttachment"] = json!("cross-platform");
    }
    Ok(result)
}

fn transport_names(bits: u32) -> Vec<&'static str> {
    [
        (WEBAUTHN_CTAP_TRANSPORT_USB, "usb"),
        (WEBAUTHN_CTAP_TRANSPORT_NFC, "nfc"),
        (WEBAUTHN_CTAP_TRANSPORT_BLE, "ble"),
        (WEBAUTHN_CTAP_TRANSPORT_HYBRID, "hybrid"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| if bits & bit != 0 { Some(name) } else { None })
    .collect()
}

fn cbor_len(data: &[u8], offset: &mut usize, major: u8) -> Result<usize, ErrorCode> {
    let header = *data.get(*offset).ok_or(ErrorCode::ProtocolError)?;
    *offset += 1;
    if header >> 5 != major {
        return Err(ErrorCode::ProtocolError);
    }
    let additional = header & 31;
    let n = match additional {
        0..=23 => additional as usize,
        24 => {
            let v = *data.get(*offset).ok_or(ErrorCode::ProtocolError)? as usize;
            *offset += 1;
            v
        }
        25 => {
            let b = data
                .get(*offset..*offset + 2)
                .ok_or(ErrorCode::ProtocolError)?;
            *offset += 2;
            u16::from_be_bytes([b[0], b[1]]) as usize
        }
        _ => return Err(ErrorCode::ProtocolError),
    };
    Ok(n)
}
fn cbor_num(data: &[u8], offset: &mut usize) -> Result<i32, ErrorCode> {
    let major = data.get(*offset).ok_or(ErrorCode::ProtocolError)? >> 5;
    if major > 1 {
        return Err(ErrorCode::ProtocolError);
    }
    let n = cbor_len(data, offset, major)? as i32;
    Ok(if major == 0 { n } else { -1 - n })
}
fn cbor_bytes<'a>(data: &'a [u8], offset: &mut usize) -> Result<&'a [u8], ErrorCode> {
    let len = cbor_len(data, offset, 2)?;
    let value = data
        .get(*offset..*offset + len)
        .ok_or(ErrorCode::ProtocolError)?;
    *offset += len;
    Ok(value)
}
fn public_key_der(auth: &[u8]) -> Result<Vec<u8>, ErrorCode> {
    if auth.len() < 55 || auth[32] & 0x40 == 0 {
        return Err(ErrorCode::ProtocolError);
    }
    let mut offset = 53;
    let id_len = u16::from_be_bytes([auth[offset], auth[offset + 1]]) as usize;
    offset += 2 + id_len;
    let entries = cbor_len(auth, &mut offset, 5)?;
    if !(5..=16).contains(&entries) {
        return Err(ErrorCode::ProtocolError);
    }
    let (mut kty, mut alg, mut curve) = (0, 0, 0);
    let (mut x, mut y) = (None, None);
    for _ in 0..entries {
        let key = cbor_num(auth, &mut offset)?;
        if key == -2 {
            x = Some(cbor_bytes(auth, &mut offset)?);
        } else if key == -3 {
            y = Some(cbor_bytes(auth, &mut offset)?);
        } else {
            let value = cbor_num(auth, &mut offset)?;
            match key {
                1 => kty = value,
                3 => alg = value,
                -1 => curve = value,
                _ => {}
            }
        }
    }
    let (Some(x), Some(y)) = (x, y) else {
        return Err(ErrorCode::ProtocolError);
    };
    if kty != 2 || alg != -7 || curve != 1 || x.len() != 32 || y.len() != 32 {
        return Err(ErrorCode::UnsupportedPlatform);
    }
    let mut der = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
    ];
    der.extend_from_slice(x);
    der.extend_from_slice(y);
    Ok(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assertion_fixture(
        id: &mut [u8],
        auth: &mut [u8],
        signature: &mut [u8],
    ) -> WEBAUTHN_ASSERTION {
        WEBAUTHN_ASSERTION {
            dwVersion: 5,
            cbAuthenticatorData: auth.len() as u32,
            pbAuthenticatorData: auth.as_mut_ptr(),
            cbSignature: signature.len() as u32,
            pbSignature: signature.as_mut_ptr(),
            Credential: WEBAUTHN_CREDENTIAL {
                dwVersion: 1,
                cbId: id.len() as u32,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            },
            dwUsedTransport: WEBAUTHN_CTAP_TRANSPORT_USB,
            ..Default::default()
        }
    }

    #[test]
    fn api7_assertion_v5_serializes_native_fields_and_nullable_user_handle() {
        let mut id = [1u8; 16];
        let mut auth = [2u8; 37];
        let mut signature = [3u8; 70];
        let client = b"client-data";
        let mut assertion = assertion_fixture(&mut id, &mut auth, &mut signature);
        let result = unsafe { get_result(&assertion, client) }.expect("v5 assertion");
        assert!(result["id"] == encode_base64url(&id));
        assert!(result["rawId"] == result["id"]);
        assert!(result["type"] == "public-key");
        assert!(result["authenticatorAttachment"] == "cross-platform");
        assert!(result["clientExtensionResults"]
            .as_object()
            .is_some_and(|v| v.is_empty()));
        assert!(result["response"]["clientDataJSON"] == encode_base64url(client));
        assert!(result["response"]["authenticatorData"] == encode_base64url(&auth));
        assert!(result["response"]["signature"] == encode_base64url(&signature));
        assert!(result["response"]["userHandle"].is_null());

        let mut user = [4u8; 32];
        assertion.cbUserId = user.len() as u32;
        assertion.pbUserId = user.as_mut_ptr();
        let result = unsafe { get_result(&assertion, client) }.expect("v5 user handle");
        assert!(result["response"]["userHandle"] == encode_base64url(&user));

        assertion.cbUserId = 0;
        let result = unsafe { get_result(&assertion, client) }.expect("empty user handle");
        assert!(result["response"]["userHandle"] == "");
    }

    #[test]
    fn api7_assertion_v5_rejects_malformed_native_data_and_internal_transport() {
        let mut id = [1u8; 16];
        let mut auth = [2u8; 37];
        let mut signature = [3u8; 70];
        let mut assertion = assertion_fixture(&mut id, &mut auth, &mut signature);
        assertion.dwVersion = 4;
        assert!(matches!(
            unsafe { get_result(&assertion, b"client-data") },
            Err(ErrorCode::UnsupportedPlatform)
        ));
        assertion.dwVersion = 5;
        assertion.pbSignature = null_mut();
        assert!(matches!(
            unsafe { get_result(&assertion, b"client-data") },
            Err(ErrorCode::ProtocolError)
        ));
        assertion.pbSignature = signature.as_mut_ptr();
        assertion.pbUserId = null_mut();
        assertion.cbUserId = 1;
        assert!(matches!(
            unsafe { get_result(&assertion, b"client-data") },
            Err(ErrorCode::ProtocolError)
        ));
        assertion.cbUserId = 0;
        assertion.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_INTERNAL;
        assert!(matches!(
            unsafe { get_result(&assertion, b"client-data") },
            Err(ErrorCode::UnsupportedPlatform)
        ));
        assertion.dwUsedTransport = 0;
        let result = unsafe { get_result(&assertion, b"client-data") }
            .expect("unknown transport does not imply attachment");
        assert!(result["authenticatorAttachment"].is_null());
    }

    #[test]
    fn api9_assertion_v6_keeps_native_json_and_checks_client_data() {
        let mut id = [1u8; 16];
        let mut auth = [2u8; 37];
        let mut signature = [3u8; 70];
        let mut client = b"client-data".to_vec();
        let expected = json!({"id":encode_base64url(&id),"rawId":encode_base64url(&id),
            "type":"public-key","authenticatorAttachment":"cross-platform",
            "clientExtensionResults":{},"response":{
                "clientDataJSON":encode_base64url(&client),
                "authenticatorData":encode_base64url(&auth),
                "signature":encode_base64url(&signature),"userHandle":null}});
        let mut raw = serde_json::to_vec(&expected).expect("fixture JSON");
        let mut native = AssertionV6 {
            base: assertion_fixture(&mut id, &mut auth, &mut signature),
            cb_client_data_json: client.len() as u32,
            pb_client_data_json: client.as_mut_ptr(),
            cb_authentication_response_json: raw.len() as u32,
            pb_authentication_response_json: raw.as_mut_ptr(),
        };
        native.base.dwVersion = 6;
        let result = unsafe { get_result(&native.base, &client) }.expect("v6 assertion");
        assert!(result == expected);
        assert!(matches!(
            unsafe { get_result(&native.base, b"different-client-data") },
            Err(ErrorCode::ProtocolError)
        ));
    }

    #[test]
    fn usb_presence_check_runs_without_a_webauthn_request() {
        assert!(yubikey_usb_present().is_some());
    }
    use yubirelay_protocol::encode_json_body;
    fn payload(body: Value) -> WebAuthnRequestPayload {
        WebAuthnRequestPayload {
            origin: "http://localhost:8766".into(),
            body_b64u: encode_json_body(&body).unwrap(),
        }
    }
    #[test]
    fn client_data_uses_webauthn_field_order_for_limited_verifiers() {
        let challenge = encode_base64url(&[7; 32]);
        let create = payload(json!({"challenge":challenge,
            "rp":{"id":"localhost","name":"RP"},
            "user":{"id":encode_base64url(&[1;16]),"name":"user","displayName":"User"},
            "pubKeyCredParams":[{"type":"public-key","alg":-7}]}));
        let request = parse_request(&create, true).unwrap();
        let actual = String::from_utf8(client_data_json(&request).unwrap()).unwrap();
        assert_eq!(actual, format!(
            "{{\"type\":\"webauthn.create\",\"challenge\":\"{challenge}\",\"origin\":\"http://localhost:8766\",\"crossOrigin\":false}}"
        ));
        let get = payload(json!({"challenge":challenge,"rpId":"localhost"}));
        let request = parse_request(&get, false).unwrap();
        let actual = String::from_utf8(client_data_json(&request).unwrap()).unwrap();
        assert_eq!(actual, format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{challenge}\",\"origin\":\"http://localhost:8766\",\"crossOrigin\":false}}"
        ));
    }
    #[test]
    fn parses_local_rp_and_preserves_required_uv() {
        let p = payload(json!({ "challenge": encode_base64url(&[7;32]),
            "rp": {"id":"localhost","name":"RP"},
            "user": {"id":encode_base64url(&[1;16]),"name":"user","displayName":"User"},
            "pubKeyCredParams": [{"type":"public-key","alg":-7}],
            "authenticatorSelection": {"authenticatorAttachment":"cross-platform",
                "residentKey":"required","userVerification":"required"},
            "attestation":"none" }));
        let request = parse_request(&p, true).unwrap();
        assert_eq!(request.uv, WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED);
        assert!(matches!(
            request.operation,
            Operation::Create { resident: true, .. }
        ));
    }
    #[test]
    fn forwards_supported_attestation_preferences_without_substitution() {
        let mut body = json!({"challenge":encode_base64url(&[7;32]),
            "rp":{"id":"localhost","name":"RP"},
            "user":{"id":encode_base64url(&[1;16]),"name":"user","displayName":"User"},
            "pubKeyCredParams":[{"type":"public-key","alg":-7}]});
        for (mode, expected) in [
            ("direct", WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT),
            (
                "indirect",
                WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_INDIRECT,
            ),
            ("none", WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE),
            ("unknown", WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE),
        ] {
            body["attestation"] = json!(mode);
            let request = parse_request(&payload(body.clone()), true).unwrap();
            assert!(matches!(request.operation, Operation::Create {
                attestation_preference, ..
            } if attestation_preference == expected));
        }
        body["attestation"] = json!("enterprise");
        assert!(matches!(
            parse_request(&payload(body), true),
            Err(ErrorCode::UnsupportedPlatform)
        ));
    }
    #[test]
    fn rejects_origin_mismatch_and_ignores_unprocessed_extensions() {
        let mut p = payload(json!({"challenge":encode_base64url(&[7;32]),"rpId":"example.com"}));
        assert!(parse_request(&p, false).is_err());
        p = payload(
            json!({"challenge":encode_base64url(&[7;32]),"rpId":"localhost",
            "extensions":{"prf":{}}}),
        );
        assert!(parse_request(&p, false).is_ok());
    }
    #[test]
    fn rp_id_rejects_public_suffix_and_ip_address() {
        let challenge = encode_base64url(&[7; 32]);
        for (origin, rp_id, accepted) in [
            ("https://login.example.co.uk", "example.co.uk", true),
            ("https://login.example.co.uk", "co.uk", false),
            ("https://alice.github.io", "alice.github.io", true),
            ("https://alice.github.io", "github.io", false),
            ("https://192.0.2.42", "192.0.2.42", false),
            ("http://localhost:8766", "localhost", true),
        ] {
            let mut request = payload(json!({"challenge":challenge,"rpId":rp_id}));
            request.origin = origin.into();
            assert_eq!(parse_request(&request, false).is_ok(), accepted, "{origin}");
        }
    }
    #[test]
    fn accepts_only_matching_same_origin_remote_desktop_override() {
        let body = json!({"challenge":encode_base64url(&[7;32]),
            "rp":{"id":"localhost","name":"RP"},
            "user":{"id":encode_base64url(&[1;16]),"name":"user","displayName":"User"},
            "pubKeyCredParams":[{"type":"public-key","alg":-7}],
            "authenticatorSelection":{"authenticatorAttachment":"cross-platform",
                "residentKey":"discouraged"},"attestation":"none",
            "extensions":{"remoteDesktopClientOverride":{
                "origin":"http://localhost:8766","sameOriginWithAncestors":true}}});
        assert!(parse_request(&payload(body.clone()), true).is_ok());
        let mut foreign = body.clone();
        foreign["extensions"]["remoteDesktopClientOverride"]["origin"] =
            json!("https://other.example");
        assert!(matches!(
            parse_request(&payload(foreign), true),
            Err(ErrorCode::ProtocolError)
        ));
        let mut cross_origin = body.clone();
        cross_origin["extensions"]["remoteDesktopClientOverride"]["sameOriginWithAncestors"] =
            json!(false);
        assert!(matches!(
            parse_request(&payload(cross_origin), true),
            Err(ErrorCode::ProtocolError)
        ));
        let mut extra = body;
        extra["extensions"]["credProps"] = json!(true);
        let parsed = parse_request(&payload(extra.clone()), true).expect("credProps request");
        assert!(matches!(
            parsed.operation,
            Operation::Create {
                cred_props: true,
                ..
            }
        ));
        extra["extensions"]["prf"] = json!({});
        let optional = payload(extra);
        let parsed = parse_request(&optional, true).expect("optional extension ignored");
        assert!(matches!(
            parsed.operation,
            Operation::Create {
                cred_props: true,
                ..
            }
        ));
        let mut tampered = decode_json_body(&optional.body_b64u).unwrap();
        tampered["extensions"]["remoteDesktopClientOverride"]["origin"] =
            json!("https://other.example");
        assert!(matches!(
            parse_request(&payload(tampered), true),
            Err(ErrorCode::ProtocolError)
        ));
        let get = json!({"challenge":encode_base64url(&[8;32]),"rpId":"localhost",
            "allowCredentials":[],"extensions":{"remoteDesktopClientOverride":{
                "origin":"http://localhost:8766","sameOriginWithAncestors":true}}});
        assert!(parse_request(&payload(get), false).is_ok());
    }

    #[test]
    fn defaults_rp_id_and_supports_preferred_or_legacy_resident_key() {
        let mut body = json!({"challenge":encode_base64url(&[7;32]),
            "rp":{"name":"RP"},
            "user":{"id":encode_base64url(&[1;16]),"name":"user","displayName":"User"},
            "pubKeyCredParams":[{"type":"public-key","alg":-7}],
            "authenticatorSelection":{"residentKey":"preferred"},"attestation":"none"});
        let parsed = parse_request(&payload(body.clone()), true).expect("default RP ID");
        assert_eq!(parsed.rp_id, "localhost");
        assert!(matches!(
            parsed.operation,
            Operation::Create {
                resident: false,
                prefer_resident: true,
                ..
            }
        ));
        body["authenticatorSelection"] = json!({"requireResidentKey":true});
        let parsed = parse_request(&payload(body), true).expect("legacy resident key");
        assert!(matches!(
            parsed.operation,
            Operation::Create {
                resident: true,
                prefer_resident: false,
                ..
            }
        ));
        let get = json!({"challenge":encode_base64url(&[8;32]),"allowCredentials":[]});
        assert_eq!(
            parse_request(&payload(get), false).unwrap().rp_id,
            "localhost"
        );
    }
}

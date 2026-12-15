//! Local Windows WebAuthn execution. Only the host calls this, after owner consent.
use std::{ffi::c_void, ptr::null_mut, slice};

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

// Microsoft webauthn.h specifies assertion v1 for API 1 and 2. The
// windows-sys type includes the longer v5 tail, which must not be referenced
// when Windows allocated an earlier version.
#[repr(C)]
struct AssertionV1 {
    dw_version: u32,
    cb_authenticator_data: u32,
    pb_authenticator_data: *mut u8,
    cb_signature: u32,
    pb_signature: *mut u8,
    credential: WEBAUTHN_CREDENTIAL,
    cb_user_id: u32,
    pb_user_id: *mut u8,
}

// API 1 and 2 return attestation v3. Its transport is available, while
// bResidentKey is only present in v4 and later.
#[repr(C)]
struct AttestationPrefix {
    dw_version: u32,
    pwsz_format_type: *const u16,
    cb_authenticator_data: u32,
    pb_authenticator_data: *mut u8,
    cb_attestation: u32,
    pb_attestation: *mut u8,
    dw_attestation_decode_type: u32,
    pv_attestation_decode: *mut c_void,
    cb_attestation_object: u32,
    pb_attestation_object: *mut u8,
    cb_credential_id: u32,
    pb_credential_id: *mut u8,
    extensions: WEBAUTHN_EXTENSIONS,
}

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
                // The host does not negotiate credProtect. An enforced policy
                // must fail before Windows creates a credential on any API.
                "enforceCredentialProtectionPolicy" if create => match input.as_bool() {
                    Some(false) => {}
                    Some(true) => return Err(ErrorCode::UnsupportedPlatform),
                    None => return Err(ErrorCode::ProtocolError),
                },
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

// API 1 and 2 have no preferred-resident option and do not report credProps.
// Both are optional: allow a server-side credential and omit extension output
// when Windows cannot report the resident-key property.
fn creation_compatibility(
    api_version: u32,
    prefer_resident: bool,
    cred_props: bool,
) -> (u32, bool, bool) {
    if api_version >= 3 && (prefer_resident || cred_props) {
        (4, prefer_resident, cred_props)
    } else {
        (2, false, false)
    }
}

pub fn execute(request: Request, hwnd: isize, cancel_id: GUID) -> Result<Value, ErrorCode> {
    let api_version = unsafe { WebAuthNGetApiVersionNumber() };
    if api_version == 0 {
        return Err(ErrorCode::UnsupportedPlatform);
    }
    // API 1 and 2 support the same baseline options and cancellation.
    // The only addition in API 2 is credProtect, which is not requested.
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
            let (options_version, native_prefer_resident, report_cred_props) =
                creation_compatibility(api_version, prefer_resident, cred_props);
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
                dwVersion: options_version,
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
                bPreferResidentKey: i32::from(native_prefer_resident),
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
                unsafe { create_result(attestation, &client_json, report_cred_props) }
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
                unsafe { get_result(assertion, &client_json) }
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
    a: *const WEBAUTHN_CREDENTIAL_ATTESTATION,
    client: &[u8],
    cred_props: bool,
) -> Result<Value, ErrorCode> {
    if a.is_null() {
        return Err(ErrorCode::ProtocolError);
    }
    let version = a.cast::<u32>().read();
    if version < 3 {
        return Err(ErrorCode::UnsupportedPlatform);
    }
    let base = &*a.cast::<AttestationPrefix>();
    let transport = a
        .cast::<u8>()
        .add(std::mem::offset_of!(
            WEBAUTHN_CREDENTIAL_ATTESTATION,
            dwUsedTransport
        ))
        .cast::<u32>()
        .read();
    let extension_results = if cred_props {
        if version < 4 {
            return Err(ErrorCode::UnsupportedPlatform);
        }
        let resident = a
            .cast::<u8>()
            .add(std::mem::offset_of!(
                WEBAUTHN_CREDENTIAL_ATTESTATION,
                bResidentKey
            ))
            .cast::<i32>()
            .read();
        json!({"credProps":{"rk":resident != 0}})
    } else {
        json!({})
    };
    if transport & WEBAUTHN_CTAP_TRANSPORT_INTERNAL != 0 {
        return Err(ErrorCode::UnsupportedPlatform);
    }
    let id = copy_native(base.pb_credential_id, base.cb_credential_id)?;
    let auth = copy_native(base.pb_authenticator_data, base.cb_authenticator_data)?;
    let object = copy_native(base.pb_attestation_object, base.cb_attestation_object)?;
    let pub_key = public_key_der(&auth)?;
    let id = encode_base64url(&id);
    let mut result = json!({ "id": id, "rawId": id, "type": "public-key",
        "clientExtensionResults": extension_results,
        "response": { "clientDataJSON": encode_base64url(client),
            "authenticatorData": encode_base64url(&auth),
            "attestationObject": encode_base64url(&object),
            "publicKey": encode_base64url(&pub_key), "publicKeyAlgorithm": -7,
            "transports": transport_names(transport) } });
    set_known_attachment(&mut result, Some(transport));
    Ok(result)
}

unsafe fn get_result(a: *const WEBAUTHN_ASSERTION, client: &[u8]) -> Result<Value, ErrorCode> {
    if a.is_null() {
        return Err(ErrorCode::ProtocolError);
    }
    // Read the version before constructing a Rust reference. Older Windows
    // versions may allocate only the v1 prefix, shorter than windows-sys v5.
    let version = a.cast::<u32>().read();
    match version {
        1..=3 => return get_result_base(&*a.cast::<AssertionV1>(), client, None),
        4 => {
            let transport = a
                .cast::<u8>()
                .add(std::mem::offset_of!(WEBAUTHN_ASSERTION, dwUsedTransport))
                .cast::<u32>()
                .read();
            return get_result_base(&*a.cast::<AssertionV1>(), client, Some(transport));
        }
        5 => {
            let v5 = &*a;
            return get_result_base(&*a.cast::<AssertionV1>(), client, Some(v5.dwUsedTransport));
        }
        6.. => {}
        _ => return Err(ErrorCode::UnsupportedPlatform),
    }
    // Cast the original pointer before borrowing either the full object
    // or its prefix. Never widen a reference to the shorter v5 subobject.
    let extended = &*a.cast::<AssertionV6>();
    let a = &extended.base;
    if a.dwUsedTransport & WEBAUTHN_CTAP_TRANSPORT_INTERNAL != 0 {
        return Err(ErrorCode::UnsupportedPlatform);
    }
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
    let mut native: Value = serde_json::from_slice(&raw).map_err(|_| {
        #[cfg(test)]
        eprintln!("get response: Windows JSON invalid");
        ErrorCode::ProtocolError
    })?;
    // With no JSON attachment, require independent evidence of an
    // external transport. Do not invent a value or accept a conflicting one.
    match native.get("authenticatorAttachment") {
        Some(Value::String(s)) if s == "cross-platform" => {}
        None | Some(Value::Null) if external_transport(a.dwUsedTransport) => {
            native
                .as_object_mut()
                .ok_or(ErrorCode::ProtocolError)?
                .remove("authenticatorAttachment");
        }
        _ => return Err(ErrorCode::ProtocolError),
    }
    let response = native.get("response").ok_or(ErrorCode::ProtocolError)?;
    let handle_ok = match a.cbUserId {
        // Windows may encode zero bytes as an omitted field, null, or
        // an empty string. Keep the native JSON representation intact.
        0 => match response.get("userHandle") {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => s.is_empty(),
            _ => false,
        },
        1..=64 => {
            let bytes = copy_native(a.pbUserId, a.cbUserId)?;
            response.get("userHandle").and_then(Value::as_str)
                == Some(encode_base64url(&bytes).as_str())
        }
        _ => false,
    };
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
        ("userHandle", handle_ok),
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

unsafe fn get_result_base(
    a: &AssertionV1,
    client: &[u8],
    used_transport: Option<u32>,
) -> Result<Value, ErrorCode> {
    if used_transport.is_some_and(|bits| bits & WEBAUTHN_CTAP_TRANSPORT_INTERNAL != 0) {
        return Err(ErrorCode::UnsupportedPlatform);
    }
    let id = encode_base64url(&copy_native(a.credential.pbId, a.credential.cbId)?);
    let auth = copy_native(a.pb_authenticator_data, a.cb_authenticator_data)?;
    let signature = copy_native(a.pb_signature, a.cb_signature)?;
    // A missing user handle is null in WebAuthn. A non-null, zero-length
    // Windows buffer represents an empty handle and must remain distinct.
    let user_handle = if a.pb_user_id.is_null() {
        if a.cb_user_id != 0 {
            return Err(ErrorCode::ProtocolError);
        }
        Value::Null
    } else if a.cb_user_id > 64 {
        return Err(ErrorCode::ProtocolError);
    } else if a.cb_user_id == 0 {
        Value::String(String::new())
    } else {
        Value::String(encode_base64url(&copy_native(a.pb_user_id, a.cb_user_id)?))
    };
    let mut result = json!({ "id": id, "rawId": id, "type": "public-key",
        "clientExtensionResults": {},
        "response": { "clientDataJSON": encode_base64url(client),
            "authenticatorData": encode_base64url(&auth),
            "signature": encode_base64url(&signature),
            "userHandle": user_handle } });
    set_known_attachment(&mut result, used_transport);
    Ok(result)
}

// Chromium accepts an omitted attachment but rejects explicit JSON null.
// Older Windows APIs may not report a transport. Never guess it.
fn set_known_attachment(result: &mut Value, used_transport: Option<u32>) {
    if used_transport.is_some_and(external_transport) {
        result["authenticatorAttachment"] = json!("cross-platform");
    }
}

fn external_transport(bits: u32) -> bool {
    let external_transports = WEBAUTHN_CTAP_TRANSPORT_USB
        | WEBAUTHN_CTAP_TRANSPORT_NFC
        | WEBAUTHN_CTAP_TRANSPORT_BLE
        | WEBAUTHN_CTAP_TRANSPORT_HYBRID;
    bits & external_transports != 0 && bits & WEBAUTHN_CTAP_TRANSPORT_INTERNAL == 0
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

    #[test]
    fn make_options_follow_windows_capabilities() {
        // All releases can use make options v2. The preferred-resident flag
        // and resident-key result are both available starting with API 3.
        for api in 1..=9 {
            assert_eq!(creation_compatibility(api, false, false), (2, false, false));
        }
        for api in [1, 2] {
            for (prefer, props) in [(true, false), (false, true), (true, true)] {
                assert_eq!(
                    creation_compatibility(api, prefer, props),
                    (2, false, false)
                );
            }
        }
        for api in 3..=9 {
            assert_eq!(creation_compatibility(api, true, false), (4, true, false));
            assert_eq!(creation_compatibility(api, false, true), (4, false, true));
            assert_eq!(creation_compatibility(api, true, true), (4, true, true));
        }
    }

    #[test]
    fn required_credential_protection_is_never_silently_ignored() {
        let mut body = json!({"challenge":encode_base64url(&[7;32]),
            "rp":{"id":"localhost","name":"RP"},
            "user":{"id":encode_base64url(&[1;16]),"name":"user","displayName":"User"},
            "pubKeyCredParams":[{"type":"public-key","alg":-7}],
            "extensions":{"credentialProtectionPolicy":"userVerificationRequired",
                "enforceCredentialProtectionPolicy":true}});
        assert!(matches!(
            parse_request(&payload(body.clone()), true),
            Err(ErrorCode::UnsupportedPlatform)
        ));
        body["extensions"]["enforceCredentialProtectionPolicy"] = json!(false);
        assert!(parse_request(&payload(body), true).is_ok());
    }

    #[test]
    fn api2_creation_ignores_only_optional_capabilities() {
        assert_eq!(creation_compatibility(2, true, true), (2, false, false));
        assert_eq!(creation_compatibility(2, false, true), (2, false, false));
        assert_eq!(creation_compatibility(2, true, false), (2, false, false));
        assert_eq!(creation_compatibility(3, true, true), (4, true, true));
        assert_eq!(creation_compatibility(3, false, true), (4, false, true));
        assert_eq!(creation_compatibility(9, false, false), (2, false, false));
    }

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

    fn assertion_v1_fixture(id: &mut [u8], auth: &mut [u8], signature: &mut [u8]) -> AssertionV1 {
        AssertionV1 {
            dw_version: 1,
            cb_authenticator_data: auth.len() as u32,
            pb_authenticator_data: auth.as_mut_ptr(),
            cb_signature: signature.len() as u32,
            pb_signature: signature.as_mut_ptr(),
            credential: WEBAUTHN_CREDENTIAL {
                dwVersion: 1,
                cbId: id.len() as u32,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            },
            cb_user_id: 0,
            pb_user_id: null_mut(),
        }
    }

    #[test]
    fn api2_assertion_v1_uses_only_its_prefix_and_preserves_user_handle() {
        assert_eq!(
            std::mem::size_of::<AssertionV1>(),
            std::mem::offset_of!(WEBAUTHN_ASSERTION, Extensions)
        );
        let mut id = [1u8; 16];
        let mut auth = [2u8; 37];
        let mut signature = [3u8; 70];
        let client = b"client-data";
        let mut v1 = assertion_v1_fixture(&mut id, &mut auth, &mut signature);
        let parse = |value: &AssertionV1| unsafe {
            get_result((value as *const AssertionV1).cast(), client)
        };
        let result = parse(&v1).expect("v1 assertion");
        assert_eq!(result["id"], encode_base64url(&id));
        assert_eq!(result["rawId"], result["id"]);
        assert_eq!(result["type"], "public-key");
        assert!(result.get("authenticatorAttachment").is_none());
        assert_eq!(result["clientExtensionResults"], json!({}));
        assert_eq!(
            result["response"]["clientDataJSON"],
            encode_base64url(client)
        );
        assert_eq!(
            result["response"]["authenticatorData"],
            encode_base64url(&auth)
        );
        assert_eq!(
            result["response"]["signature"],
            encode_base64url(&signature)
        );
        assert!(result["response"]["userHandle"].is_null());

        let mut user = [4u8; 32];
        v1.cb_user_id = user.len() as u32;
        v1.pb_user_id = user.as_mut_ptr();
        let result = parse(&v1).expect("v1 user handle");
        assert_eq!(result["response"]["userHandle"], encode_base64url(&user));
        v1.cb_user_id = 0;
        let result = parse(&v1).expect("v1 empty user handle");
        assert_eq!(result["response"]["userHandle"], "");
    }

    #[test]
    fn api2_assertion_v1_rejects_invalid_native_buffers() {
        let mut id = [1u8; 16];
        let mut auth = [2u8; 37];
        let mut signature = [3u8; 70];
        let mut v1 = assertion_v1_fixture(&mut id, &mut auth, &mut signature);
        let parse = |value: &AssertionV1| unsafe {
            get_result((value as *const AssertionV1).cast(), b"client-data")
        };
        v1.pb_signature = null_mut();
        assert!(matches!(parse(&v1), Err(ErrorCode::ProtocolError)));
        v1.pb_signature = signature.as_mut_ptr();
        v1.cb_user_id = 1;
        assert!(matches!(parse(&v1), Err(ErrorCode::ProtocolError)));
        v1.cb_user_id = 65;
        v1.pb_user_id = id.as_mut_ptr();
        assert!(matches!(parse(&v1), Err(ErrorCode::ProtocolError)));
        v1.dw_version = 0;
        assert!(matches!(parse(&v1), Err(ErrorCode::UnsupportedPlatform)));
    }

    #[test]
    fn api1_to_8_use_only_the_reported_assertion_fields() {
        let mut id = [1u8; 16];
        let mut auth = [2u8; 37];
        let mut signature = [3u8; 70];
        let mut native = assertion_fixture(&mut id, &mut auth, &mut signature);
        // API 1–2: v1, 3: v2, 4–5: v3, 6: v4, 7–8: v5.
        for version in [1, 2, 3, 4, 5] {
            native.dwVersion = version;
            for bits in [
                0,
                WEBAUTHN_CTAP_TRANSPORT_USB,
                WEBAUTHN_CTAP_TRANSPORT_INTERNAL,
            ] {
                native.dwUsedTransport = bits;
                let output = unsafe { get_result(&native, b"client-data") };
                if version >= 4 && bits == WEBAUTHN_CTAP_TRANSPORT_INTERNAL {
                    assert!(matches!(output, Err(ErrorCode::UnsupportedPlatform)));
                    continue;
                }
                let output = output.expect("supported assertion");
                if version >= 4 && bits == WEBAUTHN_CTAP_TRANSPORT_USB {
                    assert!(
                        output
                            .get("authenticatorAttachment")
                            .and_then(Value::as_str)
                            == Some("cross-platform")
                    );
                } else {
                    assert!(output.get("authenticatorAttachment").is_none());
                }
            }
        }
    }

    #[test]
    fn assertion_v4_reads_transport_only_after_version_check() {
        #[repr(C)]
        struct AssertionV4Test {
            base: AssertionV1,
            extensions: WEBAUTHN_EXTENSIONS,
            cb_cred_large_blob: u32,
            pb_cred_large_blob: *mut u8,
            dw_cred_large_blob_status: u32,
            p_hmac_secret: *mut WEBAUTHN_HMAC_SECRET_SALT,
            used_transport: u32,
        }
        assert_eq!(
            std::mem::offset_of!(AssertionV4Test, used_transport),
            std::mem::offset_of!(WEBAUTHN_ASSERTION, dwUsedTransport)
        );
        let mut id = [1u8; 16];
        let mut auth = [2u8; 37];
        let mut signature = [3u8; 70];
        let mut v4 = AssertionV4Test {
            base: assertion_v1_fixture(&mut id, &mut auth, &mut signature),
            extensions: WEBAUTHN_EXTENSIONS::default(),
            cb_cred_large_blob: 0,
            pb_cred_large_blob: null_mut(),
            dw_cred_large_blob_status: 0,
            p_hmac_secret: null_mut(),
            used_transport: WEBAUTHN_CTAP_TRANSPORT_INTERNAL,
        };
        v4.base.dw_version = 4;
        let parse = |value: &AssertionV4Test| unsafe {
            get_result((value as *const AssertionV4Test).cast(), b"client-data")
        };
        assert!(matches!(parse(&v4), Err(ErrorCode::UnsupportedPlatform)));
        v4.used_transport = WEBAUTHN_CTAP_TRANSPORT_USB;
        let result = parse(&v4).expect("v4 USB assertion");
        assert_eq!(result["authenticatorAttachment"], "cross-platform");
    }

    #[test]
    fn api2_attestation_v3_uses_only_available_fields() {
        #[repr(C)]
        struct AttestationV3Test {
            prefix: AttestationPrefix,
            used_transport: u32,
        }
        #[repr(C)]
        struct AttestationV4Test {
            prefix: AttestationPrefix,
            used_transport: u32,
            b_ep_att: i32,
            b_large_blob_supported: i32,
            b_resident_key: i32,
        }
        assert_eq!(
            std::mem::size_of::<AttestationPrefix>(),
            std::mem::offset_of!(WEBAUTHN_CREDENTIAL_ATTESTATION, dwUsedTransport)
        );
        assert_eq!(
            std::mem::offset_of!(AttestationV4Test, b_resident_key),
            std::mem::offset_of!(WEBAUTHN_CREDENTIAL_ATTESTATION, bResidentKey)
        );
        let mut auth = vec![0u8; 55];
        auth[32] = 0x40;
        // Attested data with a synthetic ES256 public key.
        auth.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        auth.extend_from_slice(&[7u8; 32]);
        auth.extend_from_slice(&[0x22, 0x58, 0x20]);
        auth.extend_from_slice(&[8u8; 32]);
        let mut id = [1u8; 16];
        let mut object = [0xa0u8];
        let mut v3 = AttestationV3Test {
            prefix: AttestationPrefix {
                dw_version: 3,
                pwsz_format_type: std::ptr::null(),
                cb_authenticator_data: auth.len() as u32,
                pb_authenticator_data: auth.as_mut_ptr(),
                cb_attestation: 0,
                pb_attestation: null_mut(),
                dw_attestation_decode_type: 0,
                pv_attestation_decode: null_mut(),
                cb_attestation_object: object.len() as u32,
                pb_attestation_object: object.as_mut_ptr(),
                cb_credential_id: id.len() as u32,
                pb_credential_id: id.as_mut_ptr(),
                extensions: WEBAUTHN_EXTENSIONS::default(),
            },
            used_transport: WEBAUTHN_CTAP_TRANSPORT_USB,
        };
        let raw = (&v3 as *const AttestationV3Test).cast::<WEBAUTHN_CREDENTIAL_ATTESTATION>();
        let result = unsafe { create_result(raw, b"client-data", false) }.expect("v3 attestation");
        assert_eq!(result["id"], encode_base64url(&id));
        assert_eq!(result["authenticatorAttachment"], "cross-platform");
        assert_eq!(result["clientExtensionResults"], json!({}));
        assert_eq!(
            result["response"]["clientDataJSON"],
            encode_base64url(b"client-data")
        );
        assert_eq!(
            result["response"]["attestationObject"],
            encode_base64url(&object)
        );
        assert_eq!(result["response"]["transports"], json!(["usb"]));
        assert!(matches!(
            unsafe { create_result(raw, b"client-data", true) },
            Err(ErrorCode::UnsupportedPlatform)
        ));
        v3.used_transport = WEBAUTHN_CTAP_TRANSPORT_INTERNAL;
        assert!(matches!(
            unsafe { create_result(raw, b"client-data", false) },
            Err(ErrorCode::UnsupportedPlatform)
        ));
        v3.used_transport = 0;
        let result =
            unsafe { create_result(raw, b"client-data", false) }.expect("unknown transport");
        assert!(result.get("authenticatorAttachment").is_none());

        let mut v4 = AttestationV4Test {
            prefix: AttestationPrefix {
                dw_version: 4,
                ..v3.prefix
            },
            used_transport: WEBAUTHN_CTAP_TRANSPORT_USB,
            b_ep_att: 0,
            b_large_blob_supported: 0,
            b_resident_key: 1,
        };
        let raw = (&v4 as *const AttestationV4Test).cast::<WEBAUTHN_CREDENTIAL_ATTESTATION>();
        let result =
            unsafe { create_result(raw, b"client-data", true) }.expect("v4 resident key extension");
        assert_eq!(result["clientExtensionResults"]["credProps"]["rk"], true);
        // Versions 4–8 share this prefix. No test reads a later version's tail.
        for version in 4..=8 {
            v4.prefix.dw_version = version;
            v4.used_transport = 0;
            v4.b_resident_key = 0;
            let ptr = std::ptr::addr_of!(v4).cast();
            let result = unsafe { create_result(ptr, b"client-data", true) }.expect("registration");
            assert!(result.get("authenticatorAttachment").is_none());
            assert_eq!(result["clientExtensionResults"]["credProps"]["rk"], false);
            v4.used_transport = WEBAUTHN_CTAP_TRANSPORT_INTERNAL;
            assert!(matches!(
                unsafe { create_result(std::ptr::addr_of!(v4).cast(), b"client-data", false) },
                Err(ErrorCode::UnsupportedPlatform)
            ));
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
        assertion.dwVersion = 0;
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
        assert!(result.get("authenticatorAttachment").is_none());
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
        let result = unsafe { get_result(std::ptr::addr_of!(native).cast(), &client) }
            .expect("v6 assertion");
        assert!(result == expected);
        assert!(matches!(
            unsafe { get_result(std::ptr::addr_of!(native).cast(), b"different-client-data") },
            Err(ErrorCode::ProtocolError)
        ));
    }

    #[test]
    fn api9_native_json_matches_transport_and_user_handle() {
        let mut id = [1u8; 16];
        let mut auth = [2u8; 37];
        let mut signature = [3u8; 70];
        let mut client = b"client-data".to_vec();
        let mut body = json!({"id":encode_base64url(&id),"rawId":encode_base64url(&id),
            "type":"public-key","authenticatorAttachment":"cross-platform",
            "clientExtensionResults":{},"response":{"clientDataJSON":encode_base64url(&client),
            "authenticatorData":encode_base64url(&auth),"signature":encode_base64url(&signature)}});
        let mut base = assertion_fixture(&mut id, &mut auth, &mut signature);
        base.dwVersion = 6;
        let mut check = |base: WEBAUTHN_ASSERTION, body: &Value| {
            let mut raw = serde_json::to_vec(body).unwrap();
            let native = AssertionV6 {
                base,
                cb_client_data_json: client.len() as u32,
                pb_client_data_json: client.as_mut_ptr(),
                cb_authentication_response_json: raw.len() as u32,
                pb_authentication_response_json: raw.as_mut_ptr(),
            };
            unsafe { get_result(std::ptr::addr_of!(native).cast(), &client) }
        };
        assert!(check(base, &body).is_ok());
        body["response"]["userHandle"] = json!("");
        assert!(check(base, &body).is_ok());
        body["response"]["userHandle"] = json!("AA");
        assert!(check(base, &body).is_err());
        body["response"]["userHandle"] = Value::Null;
        base.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_INTERNAL | WEBAUTHN_CTAP_TRANSPORT_USB;
        assert!(matches!(
            check(base, &body),
            Err(ErrorCode::UnsupportedPlatform)
        ));
        base.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_INTERNAL;
        assert!(matches!(
            check(base, &body),
            Err(ErrorCode::UnsupportedPlatform)
        ));
        base.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_USB;
        body["authenticatorAttachment"] = json!("platform");
        assert!(check(base, &body).is_err());
        body["authenticatorAttachment"] = Value::Null;
        let output = check(base, &body).expect("known external transport");
        assert!(output.get("authenticatorAttachment").is_none());
        body.as_object_mut()
            .unwrap()
            .remove("authenticatorAttachment");
        assert!(check(base, &body).is_ok());
        base.dwUsedTransport = 0;
        assert!(check(base, &body).is_err());
        base.dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_USB;
        body["authenticatorAttachment"] = json!("cross-platform");
        let mut user = [4u8; 32];
        base.cbUserId = user.len() as u32;
        assert!(check(base, &body).is_err());
        base.pbUserId = user.as_mut_ptr();
        assert!(check(base, &body).is_err());
        body["response"]["userHandle"] = json!(encode_base64url(&[5u8; 32]));
        assert!(check(base, &body).is_err());
        body["response"]["userHandle"] = json!(encode_base64url(&user));
        assert!(check(base, &body).is_ok());
        base.cbUserId = 65;
        assert!(check(base, &body).is_err());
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

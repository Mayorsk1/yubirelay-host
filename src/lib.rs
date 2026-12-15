//! Windows host connection, owner consent, and local authenticator execution.
mod activation;
mod agent;
mod secure;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicI64, AtomicIsize, AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{SinkExt, StreamExt};
use rand::{rngs::OsRng, RngCore};
use tokio::{net::TcpStream, sync::mpsc, time::timeout};
use tokio_native_tls::TlsConnector;
use tokio_tungstenite::{client_async, tungstenite::Message};
use url::Url;
use yubirelay_protocol::{
    encode_json_body, id_from_random, parse_envelope, serialize_envelope, Empty, Envelope,
    ErrorCode, ErrorPayload, MessageType as Kind, Payload, WebAuthnRequestPayload,
    WebAuthnResultPayload, MAX_CLOCK_SKEW_MS, MAX_TTL_MS, VERSION,
};

static CLOCK_OFFSET_MS: AtomicI64 = AtomicI64::new(0);
pub fn has_activation(url: &str) -> bool {
    activation::load(url).is_some()
}
fn has_stored_key(url: &str) -> bool {
    activation::load(url).is_some() || activation::load_pending(url).is_some()
}
pub fn forget_activation() {
    activation::clear();
}
pub fn check_yubikey_usb() -> Option<bool> {
    agent::yubikey_usb_present()
}

pub fn validated_host_url(raw: &str) -> Result<String, &'static str> {
    if raw.len() > 512 || raw.trim() != raw {
        return Err("Неверный адрес relay");
    }
    let parsed = Url::parse(raw).map_err(|_| "Неверный адрес relay")?;
    if parsed.scheme() != "wss"
        || parsed.path() != "/host"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.host_str().is_none()
    {
        return Err("Требуется адрес wss://…/host");
    }
    Ok(parsed.to_string())
}

/// Identifies one prompt in this process, including across transport reconnects.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PromptId(u64);

impl PromptId {
    pub fn fresh() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum UiCommand {
    Connect,
    Refresh,
    Configure(String),
    Activate(String),
    ApprovePair(PromptId),
    RejectPair(PromptId),
    ApproveOperation(PromptId),
    RejectOperation(PromptId),
    ApproveFingerprint(PromptId),
    RejectFingerprint(PromptId),
    Disconnect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationKind {
    Create,
    Get,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectionReason {
    Platform,
    UnsupportedOptions,
    InvalidRequest,
}

pub enum UiEvent {
    Connecting,
    RelayReady,
    NeedActivation,
    Activated,
    Offer {
        code: String,
    },
    Pairing {
        prompt: PromptId,
    },
    AwaitingSession,
    Connected,
    VerifyPair {
        fingerprint: String,
        prompt: PromptId,
    },
    PairVerified,
    Operation {
        kind: OperationKind,
        prompt: PromptId,
    },
    OperationCancelled,
    OperationUnavailable(RejectionReason),
    OperationExecuting,
    OperationComplete {
        success: bool,
        key_missing: bool,
    },
    Disconnected,
    Error(&'static str),
}

struct Offer {
    code: String,
    session_id: String,
    expires_at: u64,
}
struct Pair {
    prompt: PromptId,
    session_id: String,
    request_id: String,
    approved: bool,
    expires_at: u64,
}
struct Operation {
    prompt: PromptId,
    session_id: String,
    request_id: String,
    kind: OperationKind,
    expires_at: u64,
    request: Option<WebAuthnRequestPayload>,
    running: bool,
    cancelled: bool,
}

#[derive(Default)]
pub struct HostState {
    authenticated: bool,
    offer: Option<Offer>,
    pair: Option<Pair>,
    session_id: Option<String>,
    operation: Option<Operation>,
    used_requests: HashMap<String, u64>,
}

pub struct Update {
    pub wire: Option<String>,
    pub event: Option<UiEvent>,
    pub reconnect: bool,
    pub disconnect: bool,
    execute: Option<(PromptId, agent::Request)>,
    cancel: bool,
}

impl Update {
    fn idle() -> Self {
        Self {
            wire: None,
            event: None,
            reconnect: false,
            disconnect: false,
            execute: None,
            cancel: false,
        }
    }
    fn event(event: UiEvent) -> Self {
        Self {
            wire: None,
            event: Some(event),
            reconnect: false,
            disconnect: false,
            execute: None,
            cancel: false,
        }
    }
    fn wire(wire: String, event: Option<UiEvent>) -> Self {
        Self {
            wire: Some(wire),
            event,
            reconnect: false,
            disconnect: false,
            execute: None,
            cancel: false,
        }
    }
}

fn local_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_millis() as u64
}
fn now() -> u64 {
    (i128::from(local_now()) + i128::from(CLOCK_OFFSET_MS.load(Ordering::Relaxed)))
        .clamp(0, i128::from(u64::MAX)) as u64
}
fn uuid() -> String {
    let mut bytes = [0; 16];
    OsRng.fill_bytes(&mut bytes);
    id_from_random(bytes)
}
fn retry_delay(attempt: u32, random: u32) -> Duration {
    let base = 500u64.saturating_mul(1u64 << attempt.min(6)).min(30_000);
    Duration::from_millis(base + u64::from(random) % (base / 4 + 1))
}
fn retryable_connection_error(message: &str) -> bool {
    matches!(
        message,
        "Тайм-аут подключения"
            | "Не удалось подключиться к relay"
            | "Тайм-аут TLS"
            | "Тайм-аут WebSocket"
            | "Ошибка WebSocket relay"
            | "Тайм-аут авторизации"
            | "Сервер закрыл авторизацию"
            | "Ошибка авторизации"
            | "Соединение с relay потеряно"
            | "Сервер занят"
    )
}
fn outbound(session_id: &str, request_id: &str, kind: Kind, payload: Payload, now: u64) -> String {
    serialize_envelope(
        &Envelope {
            v: VERSION,
            session_id: session_id.into(),
            request_id: request_id.into(),
            kind,
            expires_at: now + 60_000,
            payload,
        },
        now,
    )
    .expect("host-generated envelope")
}
fn empty(session_id: &str, request_id: &str, kind: Kind, now: u64) -> String {
    outbound(session_id, request_id, kind, Payload::Empty(Empty {}), now)
}
fn error(session_id: &str, request_id: &str, kind: Kind, code: ErrorCode, now: u64) -> String {
    outbound(
        session_id,
        request_id,
        kind,
        Payload::Error(ErrorPayload { code }),
        now,
    )
}

impl HostState {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn new_authenticated() -> Self {
        Self {
            authenticated: true,
            ..Self::default()
        }
    }

    pub fn on_wire(&mut self, wire: &str, time: u64) -> Result<Update, &'static str> {
        let env = parse_envelope(wire, time).map_err(|_| "Некорректное сообщение relay")?;
        self.used_requests.retain(|_, until| time < *until);
        match env.kind {
            Kind::PairRequest => {
                let Payload::PairRequest(p) = env.payload else {
                    return Err("Некорректный запрос pairing");
                };
                if self.offer.is_none() && self.pair.is_none() && self.session_id.is_none() {
                    self.offer = Some(Offer {
                        code: p.code.clone(),
                        session_id: env.session_id,
                        expires_at: env.expires_at,
                    });
                    Ok(Update::event(UiEvent::Offer { code: p.code }))
                } else if let Some(offer) = &self.offer {
                    if offer.code != p.code
                        || offer.session_id != env.session_id
                        || self.pair.is_some()
                    {
                        return Err("Чужой запрос pairing");
                    }
                    let prompt = PromptId::fresh();
                    self.pair = Some(Pair {
                        prompt,
                        session_id: env.session_id,
                        request_id: env.request_id,
                        approved: false,
                        expires_at: env.expires_at,
                    });
                    Ok(Update::event(UiEvent::Pairing { prompt }))
                } else {
                    Err("Неожиданный запрос pairing")
                }
            }
            Kind::SessionReady => {
                if self.authenticated && self.pair.is_none() && self.session_id.is_none() {
                    self.session_id = Some(env.session_id);
                    return Ok(Update::event(UiEvent::Connected));
                }
                let Some(pair) = self.pair.take() else {
                    return Err("Нет подтверждённого pairing");
                };
                if !pair.approved
                    || pair.session_id != env.session_id
                    || pair.request_id != env.request_id
                {
                    return Err("Чужое подтверждение сессии");
                }
                self.session_id = Some(pair.session_id);
                self.offer = None;
                Ok(Update::event(UiEvent::Connected))
            }
            Kind::WebAuthnCreate | Kind::WebAuthnGet => {
                if self.session_id.as_deref() != Some(&env.session_id) {
                    return Err("Операция вне сессии");
                }
                if self.operation.is_some() {
                    return Ok(Update::wire(
                        error(
                            &env.session_id,
                            &env.request_id,
                            Kind::WebAuthnError,
                            ErrorCode::Busy,
                            time,
                        ),
                        None,
                    ));
                }
                if self.used_requests.contains_key(&env.request_id)
                    || self.used_requests.len() >= 256
                {
                    return Err("Повторный ID операции");
                }
                let kind = if env.kind == Kind::WebAuthnCreate {
                    OperationKind::Create
                } else {
                    OperationKind::Get
                };
                let Payload::WebAuthnRequest(request) = env.payload else {
                    return Err("Некорректный WebAuthn-запрос");
                };
                self.used_requests.insert(
                    env.request_id.clone(),
                    env.expires_at
                        .saturating_add(MAX_TTL_MS + MAX_CLOCK_SKEW_MS),
                );
                let prompt = PromptId::fresh();
                self.operation = Some(Operation {
                    prompt,
                    session_id: env.session_id,
                    request_id: env.request_id,
                    kind,
                    expires_at: env.expires_at,
                    request: Some(request),
                    running: false,
                    cancelled: false,
                });
                Ok(Update::event(UiEvent::Operation { kind, prompt }))
            }
            Kind::WebAuthnCancel => {
                if self.session_id.as_deref() != Some(&env.session_id) {
                    return Err("Чужая отмена");
                }
                let Some(op) = self
                    .operation
                    .as_mut()
                    .filter(|op| op.request_id == env.request_id)
                else {
                    return if self.used_requests.contains_key(&env.request_id) {
                        Ok(Update::idle())
                    } else {
                        Err("Нет операции для отмены")
                    };
                };
                if op.running {
                    op.cancelled = true;
                    let mut update = Update::event(UiEvent::OperationCancelled);
                    update.cancel = true;
                    Ok(update)
                } else {
                    self.operation = None;
                    Ok(Update::event(UiEvent::OperationCancelled))
                }
            }
            Kind::Ping => Ok(Update::wire(
                empty(&env.session_id, &env.request_id, Kind::Pong, time),
                None,
            )),
            Kind::PairReject => {
                if self.pair.as_ref().is_none_or(|p| {
                    p.session_id != env.session_id || p.request_id != env.request_id
                }) {
                    return Err("Чужой отказ pairing");
                }
                self.pair = None;
                self.offer = None;
                Ok(Update {
                    wire: None,
                    event: Some(UiEvent::Disconnected),
                    reconnect: true,
                    disconnect: false,
                    execute: None,
                    cancel: false,
                })
            }
            Kind::Disconnect => {
                if self.session_id.as_deref() != Some(&env.session_id) {
                    return Err("Чужое отключение");
                }
                let authenticated = self.authenticated;
                *self = if authenticated {
                    Self::new_authenticated()
                } else {
                    Self::new()
                };
                let mut update = Update::event(if authenticated {
                    UiEvent::RelayReady
                } else {
                    UiEvent::Disconnected
                });
                update.cancel = true;
                Ok(update)
            }
            _ => Err("Неожиданное сообщение relay"),
        }
    }

    pub fn on_command(&mut self, command: UiCommand, time: u64) -> Update {
        match command {
            UiCommand::ApprovePair(prompt) => {
                let Some(pair) = self.pair.as_mut().filter(|pair| pair.prompt == prompt) else {
                    return Update::idle();
                };
                if time >= pair.expires_at {
                    self.pair = None;
                    return Update {
                        wire: None,
                        event: Some(UiEvent::Error("Срок подключения истёк")),
                        reconnect: true,
                        disconnect: false,
                        execute: None,
                        cancel: false,
                    };
                }
                if pair.approved {
                    return Update::event(UiEvent::Error("Подключение уже подтверждено"));
                }
                pair.approved = true;
                Update::wire(
                    empty(&pair.session_id, &pair.request_id, Kind::PairApprove, time),
                    Some(UiEvent::AwaitingSession),
                )
            }
            UiCommand::RejectPair(prompt) => {
                let Some(pair) = self
                    .pair
                    .take_if(|pair| pair.prompt == prompt && !pair.approved)
                else {
                    return Update::idle();
                };
                self.offer = None;
                Update {
                    wire: Some(error(
                        &pair.session_id,
                        &pair.request_id,
                        Kind::PairReject,
                        ErrorCode::UserCancelled,
                        time,
                    )),
                    event: Some(UiEvent::Disconnected),
                    reconnect: true,
                    disconnect: false,
                    execute: None,
                    cancel: false,
                }
            }
            UiCommand::ApproveOperation(prompt) | UiCommand::RejectOperation(prompt) => {
                let Some(op) = self.operation.as_mut().filter(|op| op.prompt == prompt) else {
                    return Update::idle();
                };
                if op.running || op.cancelled {
                    return Update::event(UiEvent::Error("Операция уже выполняется"));
                }
                if time >= op.expires_at {
                    self.operation = None;
                    return Update::event(UiEvent::Error("Срок операции истёк"));
                }
                if command == UiCommand::RejectOperation(prompt) {
                    let op = self.operation.take().expect("checked above");
                    return Update::wire(
                        error(
                            &op.session_id,
                            &op.request_id,
                            Kind::WebAuthnError,
                            ErrorCode::UserCancelled,
                            time,
                        ),
                        Some(UiEvent::OperationCancelled),
                    );
                }
                let request = op.request.take().expect("pending request");
                match agent::parse_request(&request, op.kind == OperationKind::Create) {
                    Ok(request) => {
                        op.running = true;
                        let mut update = Update::event(UiEvent::OperationExecuting);
                        update.execute = Some((prompt, request));
                        update
                    }
                    Err(code) => {
                        let reason = agent::rejection_reason(&request, code);
                        let op = self.operation.take().expect("checked above");
                        Update::wire(
                            error(
                                &op.session_id,
                                &op.request_id,
                                Kind::WebAuthnError,
                                code,
                                time,
                            ),
                            Some(UiEvent::OperationUnavailable(reason)),
                        )
                    }
                }
            }
            UiCommand::Refresh => Update {
                wire: self.disconnect_frame(time),
                event: Some(UiEvent::Disconnected),
                reconnect: true,
                disconnect: false,
                execute: None,
                cancel: true,
            },
            UiCommand::Disconnect => Update {
                wire: self.disconnect_frame(time),
                event: Some(UiEvent::Disconnected),
                reconnect: false,
                disconnect: true,
                execute: None,
                cancel: true,
            },
            UiCommand::Connect => Update::event(UiEvent::Error("Уже подключаемся")),
            UiCommand::ApproveFingerprint(_) | UiCommand::RejectFingerprint(_) => Update::idle(),
            UiCommand::Configure(_) => Update::event(UiEvent::Error("Уже подключаемся")),
            UiCommand::Activate(_) => Update::event(UiEvent::Error("Уже подключаемся")),
        }
    }

    fn disconnect_frame(&self, time: u64) -> Option<String> {
        self.session_id.as_ref().map(|id| {
            error(
                id,
                &uuid(),
                Kind::Disconnect,
                ErrorCode::UserCancelled,
                time,
            )
        })
    }

    pub fn has_pending_pair(&self) -> bool {
        self.pair.as_ref().is_some_and(|pair| !pair.approved)
    }
    pub fn pending_operation(&self) -> Option<OperationKind> {
        self.operation
            .as_ref()
            .filter(|op| !op.running && !op.cancelled)
            .map(|op| op.kind)
    }
    pub fn is_connected(&self) -> bool {
        self.session_id.is_some()
    }
    pub fn offer_expired(&self, time: u64) -> bool {
        self.session_id.is_none()
            && (self.offer.as_ref().is_some_and(|o| time >= o.expires_at)
                || self.pair.as_ref().is_some_and(|p| time >= p.expires_at))
    }

    fn finish_operation(
        &mut self,
        prompt: PromptId,
        result: Result<serde_json::Value, ErrorCode>,
        time: u64,
    ) -> Option<Update> {
        let op = self
            .operation
            .take_if(|op| op.prompt == prompt && op.running)?;
        if op.cancelled {
            return None;
        }
        let (wire, success, key_missing) = if time >= op.expires_at {
            (
                error(
                    &op.session_id,
                    &op.request_id,
                    Kind::WebAuthnError,
                    ErrorCode::Timeout,
                    time,
                ),
                false,
                false,
            )
        } else {
            match result {
                Ok(body) => match encode_json_body(&body) {
                    Ok(body_b64u) => (
                        outbound(
                            &op.session_id,
                            &op.request_id,
                            Kind::WebAuthnResult,
                            Payload::WebAuthnResult(WebAuthnResultPayload { body_b64u }),
                            time,
                        ),
                        true,
                        false,
                    ),
                    Err(_) => (
                        error(
                            &op.session_id,
                            &op.request_id,
                            Kind::WebAuthnError,
                            ErrorCode::ProtocolError,
                            time,
                        ),
                        false,
                        false,
                    ),
                },
                Err(code) => (
                    error(
                        &op.session_id,
                        &op.request_id,
                        Kind::WebAuthnError,
                        code,
                        time,
                    ),
                    false,
                    code == ErrorCode::KeyMissing,
                ),
            }
        };
        Some(Update::wire(
            wire,
            Some(UiEvent::OperationComplete {
                success,
                key_missing,
            }),
        ))
    }
}

pub async fn run_host(
    url: String,
    connector: native_tls::TlsConnector,
    commands: mpsc::UnboundedReceiver<UiCommand>,
    events: mpsc::UnboundedSender<UiEvent>,
) {
    run_host_with_window(
        url,
        connector,
        commands,
        events,
        Arc::new(AtomicIsize::new(0)),
    )
    .await;
}

enum ConnectionExit {
    Reconnect,
    Stop,
    Configure(String),
}

async fn auth_reply(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_native_tls::TlsStream<TcpStream>>,
) -> Result<serde_json::Value, &'static str> {
    let message = timeout(Duration::from_secs(10), ws.next())
        .await
        .map_err(|_| "Тайм-аут авторизации")?
        .ok_or("Сервер закрыл авторизацию")?
        .map_err(|_| "Ошибка авторизации")?;
    let text = match message {
        Message::Text(text) => text,
        Message::Close(_) => return Err("Сервер закрыл авторизацию"),
        _ => return Err("Некорректный ответ авторизации"),
    };
    if text.len() > 4096 {
        return Err("Некорректный ответ авторизации");
    }
    serde_json::from_str(&text).map_err(|_| "Некорректный ответ авторизации")
}

async fn authenticate_host(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_native_tls::TlsStream<TcpStream>>,
    url: &str,
    activation_code: &mut Option<String>,
    events: &mpsc::UnboundedSender<UiEvent>,
) -> Result<activation::Identity, &'static str> {
    CLOCK_OFFSET_MS.store(0, Ordering::Relaxed);
    let challenge = auth_reply(ws).await?;
    let nonce = challenge
        .get("nonce")
        .and_then(|v| v.as_str())
        .filter(|_| challenge.get("type").and_then(|v| v.as_str()) == Some("auth.challenge"))
        .ok_or("Некорректный вызов авторизации")?;
    if let Some(server_time) = challenge.get("server_time_ms").and_then(|v| v.as_u64()) {
        let offset = i128::from(server_time) - i128::from(local_now());
        let offset = offset.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        CLOCK_OFFSET_MS.store(offset, Ordering::Relaxed);
    }
    let activating = activation_code.is_some();
    let mut identity = if let Some(code) = activation_code.as_deref() {
        let identity = activation::Identity::generate();
        activation::save_pending(url, &identity)?;
        let frame = serde_json::json!({"type":"auth.activate", "code":code,
            "public_key":identity.public_key()})
        .to_string();
        // A send failure may occur after delivery. Recover using the saved identity.
        *activation_code = None;
        ws.send(Message::Text(frame.into()))
            .await
            .map_err(|_| "Соединение с relay потеряно")?;
        identity
    } else if let Some(identity) = activation::load_pending(url) {
        ws.send(Message::Text(
            serde_json::json!({"type":"auth.recover",
                "public_key":identity.public_key(),
                "signature":identity.recovery_proof(nonce)})
            .to_string()
            .into(),
        ))
        .await
        .map_err(|_| "Соединение с relay потеряно")?;
        identity
    } else {
        activation::load(url).ok_or("Нужен код активации")?
    };
    if identity.device_id.is_empty() {
        let reply = auth_reply(ws).await?;
        if reply.get("type").and_then(|v| v.as_str()) != Some("auth.activated") {
            if reply.get("type").and_then(|v| v.as_str()) == Some("auth.denied")
                && matches!(
                    reply.get("reason").and_then(|v| v.as_str()),
                    Some("storage_error" | "durability_unconfirmed")
                )
            {
                return Err("Сервер не подтвердил сохранение активации");
            }
            if activating
                && reply.get("type").and_then(|v| v.as_str()) == Some("auth.denied")
                && reply.get("reason").and_then(|v| v.as_str()) == Some("invalid")
            {
                activation::clear_pending();
            }
            return Err(if activating {
                "Код активации отклонён"
            } else {
                "Не удалось восстановить активацию"
            });
        }
        identity.pair_id = reply
            .get("pair_id")
            .and_then(|v| v.as_str())
            .ok_or("Некорректный ответ активации")?
            .to_owned();
        identity.device_id = reply
            .get("device_id")
            .and_then(|v| v.as_str())
            .ok_or("Некорректный ответ активации")?
            .to_owned();
        activation::save(url, &identity)?;
        activation::clear_pending();
        let _ = events.send(UiEvent::Activated);
    }
    ws.send(Message::Text(
        serde_json::json!({"type":"auth.proof",
        "device_id":identity.device_id,"signature":identity.proof(nonce),"secure_v1":true})
        .to_string()
        .into(),
    ))
    .await
    .map_err(|_| "Соединение с relay потеряно")?;
    let reply = auth_reply(ws).await?;
    if reply.get("type").and_then(|v| v.as_str()) != Some("auth.ok") {
        return Err(match reply.get("reason").and_then(|v| v.as_str()) {
            Some("revoked") => "Активация отозвана",
            Some("capacity" | "role_occupied") => "Сервер занят",
            Some("version_mismatch") => "Обновите хост и расширение до одной версии",
            _ => "Авторизация устройства отклонена",
        });
    }
    Ok(identity)
}

pub async fn run_host_with_window(
    url: String,
    connector: native_tls::TlsConnector,
    mut commands: mpsc::UnboundedReceiver<UiCommand>,
    events: mpsc::UnboundedSender<UiEvent>,
    window: Arc<AtomicIsize>,
) {
    let mut url = url;
    let busy = Arc::new(AtomicBool::new(false));
    let legacy_test = std::env::var("YUBIRELAY_LEGACY_TEST").as_deref() == Ok("1");
    while let Some(command) = commands.recv().await {
        let mut activation_code = None;
        match command {
            UiCommand::Connect | UiCommand::Refresh => {}
            UiCommand::Activate(code) => {
                if code.len() != 27 {
                    let _ = events.send(UiEvent::Error("Неверный код активации"));
                    continue;
                }
                activation_code = Some(code);
            }
            UiCommand::Configure(next) => match validated_host_url(&next) {
                Ok(checked) => url = checked,
                Err(message) => {
                    let _ = events.send(UiEvent::Error(message));
                    continue;
                }
            },
            UiCommand::Disconnect => {
                let _ = events.send(UiEvent::Disconnected);
                continue;
            }
            _ => {
                let _ = events.send(UiEvent::Error("Нет соединения с relay"));
                continue;
            }
        }
        if !legacy_test && !has_stored_key(&url) && activation_code.is_none() {
            let _ = events.send(UiEvent::NeedActivation);
            continue;
        }
        let mut attempts = 0;
        loop {
            match run_connection(
                &url,
                &connector,
                &mut commands,
                &events,
                &window,
                &busy,
                if legacy_test {
                    None
                } else {
                    Some(&mut activation_code)
                },
            )
            .await
            {
                Ok(ConnectionExit::Reconnect) => {
                    if has_stored_key(&url) {
                        activation_code = None;
                    }
                    attempts = 0;
                    continue;
                }
                Ok(ConnectionExit::Configure(next)) => {
                    url = next;
                    activation_code = None;
                    if !legacy_test && !has_stored_key(&url) {
                        let _ = events.send(UiEvent::NeedActivation);
                        break;
                    }
                    attempts = 0;
                    continue;
                }
                Ok(ConnectionExit::Stop) => break,
                Err(message) => {
                    let _ = events.send(UiEvent::Disconnected);
                    let _ = events.send(UiEvent::Error(message));
                    if message == "Активация отозвана" {
                        activation::clear();
                        let _ = events.send(UiEvent::NeedActivation);
                    }
                    if !retryable_connection_error(message) {
                        break;
                    }
                    let delay = retry_delay(attempts, OsRng.next_u32());
                    attempts = (attempts + 1).min(6);
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {},
                        command = commands.recv() => match command {
                            Some(UiCommand::Disconnect) => break,
                            Some(UiCommand::Connect | UiCommand::Refresh) => { attempts = 0; },
                            Some(UiCommand::Activate(code)) => {
                                if code.len() == 27 {
                                    activation_code = Some(code);
                                    attempts = 0;
                                } else {
                                    let _ = events.send(UiEvent::Error("Неверный код активации"));
                                }
                            },
                            Some(UiCommand::Configure(next)) => match validated_host_url(&next) {
                                Ok(checked) => { url = checked; activation_code = None; attempts = 0; },
                                Err(message) => { let _ = events.send(UiEvent::Error(message)); },
                            },
                            Some(_) => { let _ = events.send(UiEvent::Error("Нет соединения с relay")); },
                            None => return,
                        },
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct ActiveCancellation {
    id: Option<(PromptId, windows_sys::core::GUID)>,
    requested: bool,
}
impl ActiveCancellation {
    fn matches(&self, prompt: PromptId) -> bool {
        self.id.is_some_and(|(current, _)| current == prompt)
    }
    fn finish(&mut self, prompt: PromptId) -> bool {
        if !self.matches(prompt) {
            return false;
        }
        self.id = None;
        self.requested = false;
        true
    }
    fn request(&mut self) {
        if self.requested {
            return;
        }
        if let Some((_, id)) = self.id {
            self.requested = true;
            std::thread::spawn(move || agent::cancel(&id));
        }
    }
}
impl Drop for ActiveCancellation {
    fn drop(&mut self) {
        self.request();
    }
}

async fn run_connection(
    url: &str,
    connector: &native_tls::TlsConnector,
    commands: &mut mpsc::UnboundedReceiver<UiCommand>,
    events: &mpsc::UnboundedSender<UiEvent>,
    window: &Arc<AtomicIsize>,
    busy: &Arc<AtomicBool>,
    activation_code: Option<&mut Option<String>>,
) -> Result<ConnectionExit, &'static str> {
    let parsed = Url::parse(url).map_err(|_| "Неверный адрес relay")?;
    if parsed.scheme() != "wss"
        || parsed.path() != "/host"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("Требуется адрес wss://…/host");
    }
    let host = parsed.host_str().ok_or("В адресе relay нет хоста")?;
    let port = parsed
        .port_or_known_default()
        .ok_or("В адресе relay нет порта")?;
    let _ = events.send(UiEvent::Connecting);
    let socket = timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .map_err(|_| "Тайм-аут подключения")?
        .map_err(|_| "Не удалось подключиться к relay")?;
    let tls = timeout(
        Duration::from_secs(10),
        TlsConnector::from(connector.clone()).connect(host, socket),
    )
    .await
    .map_err(|_| "Тайм-аут TLS")?
    .map_err(|_| "Ошибка TLS-сертификата relay")?;
    let (mut ws, _) = timeout(Duration::from_secs(10), client_async(url, tls))
        .await
        .map_err(|_| "Тайм-аут WebSocket")?
        .map_err(|_| "Ошибка WebSocket relay")?;
    let mut identity = if let Some(code) = activation_code {
        let identity = authenticate_host(&mut ws, url, code, events).await?;
        let _ = events.send(UiEvent::RelayReady);
        Some(identity)
    } else {
        None
    };
    let mut state = if identity.is_some() {
        HostState::new_authenticated()
    } else {
        HostState::new()
    };
    let mut peer_key: Option<String> = None;
    let mut peer_approved = false;
    let mut pending_fingerprint: Option<(PromptId, String)> = None;
    let mut active = ActiveCancellation::default();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel();
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = timer.tick() => {
                if state.offer_expired(now()) { let _ = ws.close(None).await; return Ok(ConnectionExit::Reconnect); }
                if state.operation.as_ref().is_some_and(|op| op.running && active.matches(op.prompt) && now() >= op.expires_at) {
                    active.request();
                }
            }
            command = commands.recv() => {
                let Some(command) = command else { let _ = ws.close(None).await; return Ok(ConnectionExit::Stop); };
                if let UiCommand::ApproveFingerprint(prompt) | UiCommand::RejectFingerprint(prompt) = command {
                    if state.session_id.is_none() || pending_fingerprint.take_if(|(pending, _)| *pending == prompt).is_none() {
                        continue;
                    }
                    if command == UiCommand::RejectFingerprint(prompt) {
                        let _ = events.send(UiEvent::Disconnected);
                        let _ = ws.close(None).await;
                        return Ok(ConnectionExit::Stop);
                    }
                    if let (Some(peer), Some(identity)) = (peer_key.as_ref(), identity.as_mut()) {
                        identity.peer_public_key = Some(peer.clone());
                        activation::save(url, identity)?;
                        peer_approved = true;
                        let _ = events.send(UiEvent::PairVerified);
                    }
                    continue;
                }
                if let UiCommand::Configure(next) = command {
                    let checked = match validated_host_url(&next) {
                        Ok(checked) => checked,
                        Err(message) => { let _ = events.send(UiEvent::Error(message)); continue; },
                    };
                    let update = state.on_command(UiCommand::Refresh, now());
                    active.request();
                    if let Some(event) = update.event { let _ = events.send(event); }
                    if let Some(wire) = update.wire { let _ = ws.send(Message::Text(wire.into())).await; }
                    let _ = ws.close(None).await;
                    return Ok(ConnectionExit::Configure(checked));
                }
                let update = state.on_command(command, now());
                if update.cancel { active.request(); }
                if let Some(event) = update.event { let _ = events.send(event); }
                if let Some(wire) = update.wire { ws.send(Message::Text(wire.into())).await.map_err(|_| "Соединение с relay потеряно")?; }
                if let Some((prompt, request)) = update.execute {
                    if busy.swap(true, Ordering::SeqCst) {
                        if let Some(failed) = state.finish_operation(prompt, Err(ErrorCode::Busy), now()) {
                            if let Some(event) = failed.event { let _ = events.send(event); }
                            if let Some(wire) = failed.wire { ws.send(Message::Text(wire.into())).await.map_err(|_| "Соединение с relay потеряно")?; }
                        }
                    } else { match agent::cancellation_id() {
                        Ok(id) => {
                            active.id = Some((prompt, id));
                            active.requested = false;
                            let tx = done_tx.clone();
                            let busy = busy.clone();
                            let hwnd = window.load(Ordering::SeqCst);
                            tokio::task::spawn_blocking(move || {
                                let result = agent::execute(request, hwnd, id);
                                busy.store(false, Ordering::SeqCst);
                                let _ = tx.send((prompt, result));
                            });
                        }
                        Err(code) => {
                            busy.store(false, Ordering::SeqCst);
                            if let Some(failed) = state.finish_operation(prompt, Err(code), now()) {
                                if let Some(event) = failed.event { let _ = events.send(event); }
                                if let Some(wire) = failed.wire { ws.send(Message::Text(wire.into())).await.map_err(|_| "Соединение с relay потеряно")?; }
                            }
                        }
                    }}
                }
                if update.reconnect || update.disconnect {
                    let _ = ws.close(None).await;
                    return Ok(if update.reconnect { ConnectionExit::Reconnect } else { ConnectionExit::Stop });
                }
            }
            Some((prompt, result)) = done_rx.recv() => {
                if !active.finish(prompt) {
                    continue;
                }
                if let Some(update) = state.finish_operation(prompt, result, now()) {
                    if let Some(event) = update.event { let _ = events.send(event); }
                    if let Some(wire) = update.wire {
                        let wire = if let Some(identity) = identity.as_ref() {
                            let env = parse_envelope(&wire, now()).map_err(|_| "Некорректное сообщение relay")?;
                            if env.kind == Kind::WebAuthnResult {
                                secure::signed_result(&wire, now(), identity).ok_or("Не удалось подписать ответ")?
                            } else { wire }
                        } else { wire.to_string() };
                        ws.send(Message::Text(wire.into())).await.map_err(|_| "Соединение с relay потеряно")?;
                    }
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Text(wire))) => {
                        if wire.contains("\"auth.peer\"") && identity.is_some() {
                            let peer: serde_json::Value = serde_json::from_str(&wire)
                                .map_err(|_| "Некорректный ключ пары")?;
                            if peer.get("type").and_then(|v| v.as_str()) != Some("auth.peer")
                                || peer_key.is_some() || state.session_id.is_some() {
                                return Err("Некорректный ключ пары");
                            }
                            let key = peer.get("peer_public_key").and_then(|v| v.as_str())
                                .ok_or("Некорректный ключ пары")?;
                            let fingerprint = secure::fingerprint(
                                &identity.as_ref().unwrap().public_key(), key)
                                .ok_or("Некорректный ключ пары")?;
                            if identity.as_ref().unwrap().peer_public_key.as_deref() == Some(key) {
                                peer_approved = true;
                            } else {
                                pending_fingerprint = Some((PromptId::fresh(), fingerprint));
                            }
                            peer_key = Some(key.to_owned());
                            continue;
                        }
                        let incoming = parse_envelope(&wire, now())
                            .map_err(|_| "Некорректное сообщение relay")?;
                        if incoming.kind == Kind::SessionReady && identity.is_some() && peer_key.is_none() {
                            return Err("Relay не передал ключ второй стороны");
                        }
                        let wire = if matches!(incoming.kind, Kind::WebAuthnCreate | Kind::WebAuthnGet)
                            && identity.is_some() {
                            if !peer_approved { return Err("Сначала подтвердите отпечаток пары"); }
                            secure::verified_request(&wire, now(), peer_key.as_deref().unwrap())
                                .ok_or("Подпись запроса не совпала")?
                        } else { wire.to_string() };
                        if active.id.is_some() || busy.load(Ordering::SeqCst) {
                            let incoming = parse_envelope(&wire, now()).map_err(|_| "Некорректное сообщение relay")?;
                            if matches!(incoming.kind, Kind::WebAuthnCreate | Kind::WebAuthnGet)
                                && state.session_id.as_deref() == Some(incoming.session_id.as_str()) {
                                let response = error(&incoming.session_id, &incoming.request_id,
                                    Kind::WebAuthnError, ErrorCode::Busy, now());
                                ws.send(Message::Text(response.into())).await.map_err(|_| "Соединение с relay потеряно")?;
                                continue;
                            }
                        }
                        let update = state.on_wire(&wire, now())?;
                        if incoming.kind == Kind::Disconnect {
                            peer_key = None;
                            peer_approved = false;
                            pending_fingerprint = None;
                        }
                        if update.cancel && (incoming.kind == Kind::Disconnect ||
                            state.operation.as_ref().is_some_and(|op| active.matches(op.prompt))) {
                            active.request();
                        }
                        if let Some(event) = update.event { let _ = events.send(event); }
                        if incoming.kind == Kind::SessionReady {
                            if let Some((prompt, fingerprint)) = pending_fingerprint.as_ref() {
                                let _ = events.send(UiEvent::VerifyPair { fingerprint: fingerprint.clone(), prompt: *prompt });
                            }
                        }
                        if let Some(wire) = update.wire { ws.send(Message::Text(wire.into())).await.map_err(|_| "Соединение с relay потеряно")?; }
                        if update.reconnect || update.disconnect {
                            let _ = ws.close(None).await;
                            return Ok(if update.reconnect { ConnectionExit::Reconnect } else { ConnectionExit::Stop });
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => { ws.send(Message::Pong(payload)).await.map_err(|_| "Соединение с relay потеряно")?; }
                    Some(Ok(Message::Pong(_))) => {},
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => { return Err("Соединение с relay потеряно"); },
                    Some(Ok(_)) => return Err("Неожиданный бинарный WebSocket кадр"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yubirelay_protocol::{encode_json_body, PairRequestPayload, WebAuthnRequestPayload};
    const NOW: u64 = 1_800_000_000_000;
    #[test]
    fn relay_address_accepts_only_a_clean_host_wss_url() {
        assert_eq!(
            validated_host_url("wss://relay.example.test:9443/host").unwrap(),
            "wss://relay.example.test:9443/host"
        );
        for invalid in [
            "ws://relay.example.test/host",
            "wss://relay.example.test/client",
            "wss://user:pass@relay.example.test/host",
            "wss://relay.example.test/host?token=secret",
            "wss://relay.example.test/host#fragment",
            " wss://relay.example.test/host",
        ] {
            assert!(validated_host_url(invalid).is_err());
        }
    }
    #[test]
    fn transport_retry_is_bounded_and_certificate_errors_are_terminal() {
        assert_eq!(retry_delay(0, 0), Duration::from_millis(500));
        assert!(retry_delay(1, u32::MAX) <= Duration::from_millis(1_250));
        assert!(retry_delay(20, u32::MAX) <= Duration::from_millis(37_500));
        assert!(retryable_connection_error("Соединение с relay потеряно"));
        assert!(retryable_connection_error(
            "Не удалось подключиться к relay"
        ));
        assert!(retryable_connection_error("Ошибка WebSocket relay"));
        assert!(!retryable_connection_error("Ошибка TLS-сертификата relay"));
        assert!(!retryable_connection_error("Некорректное сообщение relay"));
    }
    fn frame(sid: &str, rid: &str, kind: Kind, payload: Payload) -> String {
        outbound(sid, rid, kind, payload, NOW)
    }
    fn pair_payload() -> Payload {
        Payload::PairRequest(PairRequestPayload {
            code: "ABCDEFGH".into(),
        })
    }
    fn request_payload() -> Payload {
        Payload::WebAuthnRequest(WebAuthnRequestPayload {
            origin: "http://localhost:8766".into(),
            body_b64u: encode_json_body(&serde_json::json!({
                "challenge": yubirelay_protocol::encode_base64url(&[7; 32]),
                "rp": {"id":"localhost","name":"Test RP"},
                "user": {"id":yubirelay_protocol::encode_base64url(&[1;16]),
                    "name":"test","displayName":"Test"},
                "pubKeyCredParams":[{"type":"public-key","alg":-7}],
                "authenticatorSelection":{"authenticatorAttachment":"cross-platform",
                    "residentKey":"discouraged"},"attestation":"none"}))
            .unwrap(),
        })
    }

    #[test]
    fn pairing_requires_owner_approval() {
        let mut host = HostState::new();
        let sid = uuid();
        let offer_id = uuid();
        let request_id = uuid();
        assert!(matches!(
            host.on_wire(
                &frame(&sid, &offer_id, Kind::PairRequest, pair_payload()),
                NOW
            )
            .unwrap()
            .event,
            Some(UiEvent::Offer { .. })
        ));
        assert!(matches!(
            host.on_wire(
                &frame(&sid, &request_id, Kind::PairRequest, pair_payload()),
                NOW
            )
            .unwrap()
            .event,
            Some(UiEvent::Pairing { .. })
        ));
        assert!(host.has_pending_pair());
        assert!(host
            .on_wire(
                &frame(
                    &sid,
                    &request_id,
                    Kind::SessionReady,
                    Payload::Empty(Empty {})
                ),
                NOW
            )
            .is_err());
    }
    #[test]
    fn authenticated_session_needs_no_pair_approval_but_operation_still_does() {
        let mut host = HostState::new_authenticated();
        let sid = uuid();
        let rid = uuid();
        assert!(matches!(
            host.on_wire(
                &frame(&sid, &rid, Kind::SessionReady, Payload::Empty(Empty {})),
                NOW
            )
            .unwrap()
            .event,
            Some(UiEvent::Connected)
        ));
        assert!(host.is_connected());
        let request_id = uuid();
        let update = host
            .on_wire(
                &frame(&sid, &request_id, Kind::WebAuthnCreate, request_payload()),
                NOW,
            )
            .unwrap();
        assert!(matches!(
            update.event,
            Some(UiEvent::Operation {
                kind: OperationKind::Create,
                ..
            })
        ));
        assert!(host.pending_operation().is_some());
        assert!(host
            .on_command(
                UiCommand::RejectOperation(host.operation.as_ref().unwrap().prompt),
                NOW
            )
            .execute
            .is_none());
        assert!(!host.is_connected() || host.pending_operation().is_none());
        let late = host
            .on_wire(
                &frame(
                    &sid,
                    &request_id,
                    Kind::WebAuthnCancel,
                    Payload::Empty(Empty {}),
                ),
                NOW,
            )
            .unwrap();
        assert!(late.event.is_none() && late.wire.is_none());
        assert!(host
            .on_wire(
                &frame(
                    &sid,
                    &uuid(),
                    Kind::WebAuthnCancel,
                    Payload::Empty(Empty {})
                ),
                NOW,
            )
            .is_err());
    }
    #[test]
    fn authenticated_disconnect_keeps_host_waiting_for_a_new_client() {
        let mut host = HostState::new_authenticated();
        let first = uuid();
        host.on_wire(
            &frame(
                &first,
                &uuid(),
                Kind::SessionReady,
                Payload::Empty(Empty {}),
            ),
            NOW,
        )
        .unwrap();
        let update = host
            .on_wire(
                &frame(
                    &first,
                    &uuid(),
                    Kind::Disconnect,
                    Payload::Error(yubirelay_protocol::ErrorPayload {
                        code: ErrorCode::NetworkLost,
                    }),
                ),
                NOW,
            )
            .unwrap();
        assert!(matches!(update.event, Some(UiEvent::RelayReady)));
        assert!(update.cancel);
        assert!(!update.reconnect && !update.disconnect);
        assert!(!host.is_connected());
        let second = uuid();
        assert!(matches!(
            host.on_wire(
                &frame(
                    &second,
                    &uuid(),
                    Kind::SessionReady,
                    Payload::Empty(Empty {})
                ),
                NOW
            )
            .unwrap()
            .event,
            Some(UiEvent::Connected)
        ));
    }

    #[test]
    fn optional_extension_does_not_block_approved_operation() {
        let mut host = HostState::new_authenticated();
        let sid = uuid();
        host.on_wire(
            &frame(&sid, &uuid(), Kind::SessionReady, Payload::Empty(Empty {})),
            NOW,
        )
        .unwrap();
        let Payload::WebAuthnRequest(mut request) = request_payload() else {
            unreachable!()
        };
        let mut body = yubirelay_protocol::decode_json_body(&request.body_b64u).unwrap();
        body["extensions"] = serde_json::json!({"prf":{}});
        request.body_b64u = encode_json_body(&body).unwrap();
        host.on_wire(
            &frame(
                &sid,
                &uuid(),
                Kind::WebAuthnCreate,
                Payload::WebAuthnRequest(request),
            ),
            NOW,
        )
        .unwrap();
        let approved = host.on_command(
            UiCommand::ApproveOperation(host.operation.as_ref().unwrap().prompt),
            NOW,
        );
        assert!(approved.execute.is_some());
        assert!(approved.wire.is_none());
        assert!(matches!(approved.event, Some(UiEvent::OperationExecuting)));
    }

    #[test]
    fn approved_pair_and_operation_have_distinct_consent() {
        let mut host = HostState::new();
        let sid = uuid();
        let offer_id = uuid();
        let pair_id = uuid();
        let op_id = uuid();
        host.on_wire(
            &frame(&sid, &offer_id, Kind::PairRequest, pair_payload()),
            NOW,
        )
        .unwrap();
        host.on_wire(
            &frame(&sid, &pair_id, Kind::PairRequest, pair_payload()),
            NOW,
        )
        .unwrap();
        let approved = host
            .on_command(
                UiCommand::ApprovePair(host.pair.as_ref().unwrap().prompt),
                NOW,
            )
            .wire
            .unwrap();
        assert_eq!(
            parse_envelope(&approved, NOW).unwrap().kind,
            Kind::PairApprove
        );
        host.on_wire(
            &frame(&sid, &pair_id, Kind::SessionReady, Payload::Empty(Empty {})),
            NOW,
        )
        .unwrap();
        assert!(host.is_connected());
        let update = host
            .on_wire(
                &frame(&sid, &op_id, Kind::WebAuthnCreate, request_payload()),
                NOW,
            )
            .unwrap();
        assert!(matches!(
            update.event,
            Some(UiEvent::Operation {
                kind: OperationKind::Create,
                ..
            })
        ));
        assert_eq!(host.pending_operation(), Some(OperationKind::Create));
        let approved = host.on_command(
            UiCommand::ApproveOperation(host.operation.as_ref().unwrap().prompt),
            NOW,
        );
        assert!(approved.wire.is_none());
        assert!(approved.execute.is_some());
        assert!(matches!(approved.event, Some(UiEvent::OperationExecuting)));
        assert!(host.pending_operation().is_none());
        let response = host
            .finish_operation(
                host.operation.as_ref().unwrap().prompt,
                Ok(serde_json::json!({"type":"public-key"})),
                NOW,
            )
            .unwrap()
            .wire
            .unwrap();
        let env = parse_envelope(&response, NOW).unwrap();
        assert_eq!(env.kind, Kind::WebAuthnResult);
        assert!(host.operation.is_none());
        assert_eq!(host.session_id.as_deref(), Some(sid.as_str()));
    }

    #[test]
    fn rejection_cancel_and_deadline_never_execute() {
        let mut host = HostState::new();
        let sid = uuid();
        let offer_id = uuid();
        let pair_id = uuid();
        host.on_wire(
            &frame(&sid, &offer_id, Kind::PairRequest, pair_payload()),
            NOW,
        )
        .unwrap();
        host.on_wire(
            &frame(&sid, &pair_id, Kind::PairRequest, pair_payload()),
            NOW,
        )
        .unwrap();
        let reject = host.on_command(
            UiCommand::RejectPair(host.pair.as_ref().unwrap().prompt),
            NOW,
        );
        assert!(reject.reconnect);
        assert_eq!(
            parse_envelope(&reject.wire.unwrap(), NOW).unwrap().kind,
            Kind::PairReject
        );
        let mut host = HostState::new();
        host.on_wire(
            &frame(&sid, &offer_id, Kind::PairRequest, pair_payload()),
            NOW,
        )
        .unwrap();
        host.on_wire(
            &frame(&sid, &pair_id, Kind::PairRequest, pair_payload()),
            NOW,
        )
        .unwrap();
        host.on_command(
            UiCommand::ApprovePair(host.pair.as_ref().unwrap().prompt),
            NOW,
        );
        host.on_wire(
            &frame(&sid, &pair_id, Kind::SessionReady, Payload::Empty(Empty {})),
            NOW,
        )
        .unwrap();
        let op_id = uuid();
        host.on_wire(
            &frame(&sid, &op_id, Kind::WebAuthnGet, request_payload()),
            NOW,
        )
        .unwrap();
        host.on_wire(
            &frame(&sid, &op_id, Kind::WebAuthnCancel, Payload::Empty(Empty {})),
            NOW,
        )
        .unwrap();
        assert!(host.pending_operation().is_none());
        assert!(host
            .on_wire(
                &frame(&sid, &op_id, Kind::WebAuthnGet, request_payload()),
                NOW
            )
            .is_err());
        let second_id = uuid();
        host.on_wire(
            &frame(&sid, &second_id, Kind::WebAuthnGet, request_payload()),
            NOW,
        )
        .unwrap();
        assert!(host
            .on_command(
                UiCommand::ApproveOperation(host.operation.as_ref().unwrap().prompt),
                NOW + 60_000
            )
            .wire
            .is_none());
        assert!(host.pending_operation().is_none());
    }

    #[test]
    fn cancel_running_operation_discards_late_native_result() {
        let mut host = HostState::new();
        let sid = uuid();
        let offer_id = uuid();
        let pair_id = uuid();
        let op_id = uuid();
        host.on_wire(
            &frame(&sid, &offer_id, Kind::PairRequest, pair_payload()),
            NOW,
        )
        .unwrap();
        host.on_wire(
            &frame(&sid, &pair_id, Kind::PairRequest, pair_payload()),
            NOW,
        )
        .unwrap();
        host.on_command(
            UiCommand::ApprovePair(host.pair.as_ref().unwrap().prompt),
            NOW,
        );
        host.on_wire(
            &frame(&sid, &pair_id, Kind::SessionReady, Payload::Empty(Empty {})),
            NOW,
        )
        .unwrap();
        host.on_wire(
            &frame(&sid, &op_id, Kind::WebAuthnCreate, request_payload()),
            NOW,
        )
        .unwrap();
        assert!(host
            .on_command(
                UiCommand::ApproveOperation(host.operation.as_ref().unwrap().prompt),
                NOW
            )
            .execute
            .is_some());
        let cancelled = host
            .on_wire(
                &frame(&sid, &op_id, Kind::WebAuthnCancel, Payload::Empty(Empty {})),
                NOW,
            )
            .unwrap();
        assert!(cancelled.cancel);
        let second_id = uuid();
        let busy = host
            .on_wire(
                &frame(&sid, &second_id, Kind::WebAuthnCreate, request_payload()),
                NOW,
            )
            .unwrap()
            .wire
            .unwrap();
        assert_eq!(
            parse_envelope(&busy, NOW).unwrap().kind,
            Kind::WebAuthnError
        );
        assert!(host
            .finish_operation(
                host.operation.as_ref().unwrap().prompt,
                Ok(serde_json::json!({"type":"public-key"})),
                NOW
            )
            .is_none());
        assert!(host.operation.is_none());
    }

    #[test]
    fn stale_decisions_and_cancel_leave_the_next_prompt_pending() {
        let mut host = HostState::new_authenticated();
        let sid = uuid();
        host.on_wire(
            &frame(&sid, &uuid(), Kind::SessionReady, Payload::Empty(Empty {})),
            NOW,
        )
        .unwrap();
        let first_id = uuid();
        let first = host
            .on_wire(
                &frame(&sid, &first_id, Kind::WebAuthnCreate, request_payload()),
                NOW,
            )
            .unwrap();
        let Some(UiEvent::Operation { prompt: old, .. }) = first.event else {
            panic!("first prompt")
        };
        let cancel = frame(
            &sid,
            &first_id,
            Kind::WebAuthnCancel,
            Payload::Empty(Empty {}),
        );
        host.on_wire(&cancel, NOW).unwrap();
        let second = host
            .on_wire(
                &frame(&sid, &uuid(), Kind::WebAuthnCreate, request_payload()),
                NOW,
            )
            .unwrap();
        let Some(UiEvent::Operation {
            prompt: current, ..
        }) = second.event
        else {
            panic!("second prompt")
        };
        for stale in [
            host.on_wire(&cancel, NOW).unwrap(),
            host.on_command(UiCommand::ApproveOperation(old), NOW),
            host.on_command(UiCommand::RejectOperation(old), NOW),
        ] {
            assert!(
                stale.event.is_none()
                    && stale.execute.is_none()
                    && stale.wire.is_none()
                    && !stale.cancel
            );
        }
        assert!(host
            .on_command(UiCommand::ApproveOperation(current), NOW)
            .execute
            .is_some());
    }

    #[test]
    fn stale_native_completion_cannot_consume_pending_or_running_replacement() {
        let mut host = HostState::new_authenticated();
        let sid = uuid();
        let rid = uuid();
        let start = frame(&sid, &uuid(), Kind::SessionReady, Payload::Empty(Empty {}));
        let request = frame(&sid, &rid, Kind::WebAuthnCreate, request_payload());
        host.on_wire(&start, NOW).unwrap();
        let first = host.on_wire(&request, NOW).unwrap();
        let Some(UiEvent::Operation { prompt: old, .. }) = first.event else {
            panic!("first prompt")
        };
        assert!(host
            .on_command(UiCommand::ApproveOperation(old), NOW)
            .execute
            .is_some());
        host.on_wire(
            &frame(
                &sid,
                &uuid(),
                Kind::Disconnect,
                Payload::Error(ErrorPayload {
                    code: ErrorCode::NetworkLost,
                }),
            ),
            NOW,
        )
        .unwrap();
        // Even wire identifiers reused after a disconnect refer to a fresh local prompt.
        host.on_wire(&start, NOW).unwrap();
        let second = host.on_wire(&request, NOW).unwrap();
        let Some(UiEvent::Operation {
            prompt: current, ..
        }) = second.event
        else {
            panic!("second prompt")
        };
        assert!(host
            .finish_operation(old, Err(ErrorCode::UserCancelled), NOW)
            .is_none());
        assert!(host
            .on_command(UiCommand::ApproveOperation(current), NOW)
            .execute
            .is_some());
        assert!(host
            .finish_operation(old, Ok(serde_json::json!({})), NOW)
            .is_none());
        let response = host
            .finish_operation(current, Err(ErrorCode::UserCancelled), NOW)
            .unwrap();
        assert_eq!(
            parse_envelope(&response.wire.unwrap(), NOW).unwrap().kind,
            Kind::WebAuthnError
        );
    }

    #[test]
    fn stale_completion_preserves_current_native_cancellation_handle() {
        let old = PromptId::fresh();
        let current = PromptId::fresh();
        let mut active = ActiveCancellation {
            id: Some((current, windows_sys::core::GUID::default())),
            requested: true,
        };
        assert!(!active.finish(old));
        assert!(active.matches(current) && active.requested);
        assert!(active.finish(current));
        assert!(active.id.is_none() && !active.requested);
    }

    #[test]
    fn foreign_session_and_expired_code_are_rejected() {
        let mut host = HostState::new();
        let sid = uuid();
        let offer_id = uuid();
        host.on_wire(
            &frame(&sid, &offer_id, Kind::PairRequest, pair_payload()),
            NOW,
        )
        .unwrap();
        assert!(host.offer_expired(NOW + 60_000));
        let foreign = frame(&uuid(), &uuid(), Kind::PairRequest, pair_payload());
        assert!(host.on_wire(&foreign, NOW).is_err());
    }

    #[tokio::test]
    async fn connection_error_remains_visible_after_disconnected() {
        let (commands_tx, commands_rx) = mpsc::unbounded_channel();
        let (events_tx, mut events_rx) = mpsc::unbounded_channel();
        let connector = native_tls::TlsConnector::builder().build().unwrap();
        let task = tokio::spawn(run_host(
            "ws://localhost/host".into(),
            connector,
            commands_rx,
            events_tx,
        ));
        commands_tx.send(UiCommand::Connect).unwrap();
        assert!(matches!(
            events_rx.recv().await,
            Some(UiEvent::NeedActivation)
        ));
        commands_tx
            .send(UiCommand::Activate("A".repeat(27)))
            .unwrap();
        assert!(matches!(
            events_rx.recv().await,
            Some(UiEvent::Disconnected)
        ));
        assert!(matches!(
            events_rx.recv().await,
            Some(UiEvent::Error("Требуется адрес wss://…/host"))
        ));
        drop(commands_tx);
        task.await.unwrap();
    }
}

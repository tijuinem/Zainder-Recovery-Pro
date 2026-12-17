//! Servidor API HTTP (puerto 1:1 de server/routes.ts sobre axum 0.8).
//! Mismos paths, métodos, payloads, nombres JSON (camelCase), códigos de estado
//! y textos al usuario (español) que el router Express original.
//!
//! NOTA DE INTEGRACIÓN: crate::db y crate::engine_core se portan en paralelo
//! (fase 2). Este archivo códiga contra las firmas obligatorias del SPEC.md
//! (nombres snake_case de los exports TS, mismo orden de parámetros, tipos
//! adaptados a Rust). El callback de progreso se codifica como
//! `&dyn Fn(serde_json::Value)` porque `contract.rs` aún no define
//! `EngineProgressEvent`; el JSON es exactamente la forma del TS (camelCase).

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::multipart::MultipartError;
use axum::extract::{DefaultBodyLimit, Multipart, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use include_dir::{include_dir, Dir};
use parking_lot::{Mutex, RwLock};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio_stream::wrappers::{BroadcastStream, UnboundedReceiverStream};
use tokio_stream::StreamExt;

use crate::contract::{
    AuditLogEntry, AuditStatus, CarvedFileEntry, CarvedSignatureType, DiskDevice, DiskImageRecord,
    EngineErrorCode, ExportStatus, IntegrityVerification, LabReferralRecord, PartitionInfo,
    RecommendedRoute, RecoveredFileEntry, RecoveryExportRecord, SessionDetail, SessionStatus,
    SessionSummary, CONTRACT_VERSION,
};
use crate::progress::ProgressHub;

pub static DIST: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../dist");

/// Límite de subida de multer (fileSize: 64 * 1024 * 1024).
const MAX_UPLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// Tamaño máximo del JSON de preferencias de interfaz. El documento real ronda
/// los 200 bytes; el límite evita que un cliente comprometido llene el disco.
const MAX_PREFERENCES_BYTES: usize = 16 * 1024;

/// Directorios de datos (equivalente a las constantes UPLOADS_DIR/... de routes.ts).
fn uploads_dir() -> std::path::PathBuf {
    crate::util::uploads_dir()
}
fn recovered_dir() -> std::path::PathBuf {
    crate::util::recovered_dir()
}
fn images_dir() -> std::path::PathBuf {
    crate::util::images_dir()
}
fn carved_dir() -> std::path::PathBuf {
    crate::util::carved_dir()
}

/// Estado vivo del servidor: hub de progreso (SSE) + solicitudes activas por
/// sesión (equivalente a `activeSessionRequests` del engineClient TS, que
/// alimenta `CancelOperation`) + credenciales efímeras de la API local.
pub struct AppState {
    pub progress_hub: Arc<ProgressHub>,
    /// Estado de operaciones activas por sesión (CancelOperation), añadido en fase 2.
    pub active_sessions: RwLock<HashSet<String>>,
    /// activeSessionRequests del engineClient TS: sessionId → token de cancelación.
    pub active_session_requests: Mutex<HashMap<String, Arc<AtomicBool>>>,
    /// Token efímero generado al arrancar. Se inyecta en la WebView y se exige
    /// en toda petición `/api/*`; un proceso local ajeno no puede adivinarlo.
    pub auth_token: String,
    /// Host exacto esperado (`127.0.0.1:<puerto>`). Bloquea DNS rebinding.
    pub expected_host: String,
    /// Origin exacto esperado (`http://127.0.0.1:<puerto>`).
    pub expected_origin: String,
}

impl AppState {
    pub fn new(auth_token: String, port: u16) -> Self {
        let expected_host = format!("127.0.0.1:{port}");
        let expected_origin = format!("http://{expected_host}");
        Self {
            progress_hub: Arc::new(ProgressHub::new()),
            active_sessions: RwLock::new(HashSet::new()),
            active_session_requests: Mutex::new(HashMap::new()),
            auth_token,
            expected_host,
            expected_origin,
        }
    }

    pub fn shared(auth_token: String, port: u16) -> Arc<Self> {
        Arc::new(Self::new(auth_token, port))
    }
}

// ---------------------------------------------------------------------------
// Autenticación de la API local
// ---------------------------------------------------------------------------

/// Cabecera propia para el token. También se acepta `Authorization: Bearer` y
/// `?token=` (necesario para `EventSource`, descargas e imágenes, que no pueden
/// enviar cabeceras personalizadas).
const AUTH_HEADER: &str = "x-zainder-token";

/// Política de seguridad de contenido servida con cada respuesta. El frontend
/// empaquetado usa solo recursos propios; los estilos inline son necesarios
/// para las barras de progreso.
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; \
style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; \
connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; \
frame-ancestors 'none'";

enum AuthRejection {
    Unauthorized,
    Forbidden,
}

/// Comparación en tiempo constante para no filtrar el token por temporización.
fn constant_time_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_token(headers: &HeaderMap, uri: &Uri) -> Option<String> {
    if let Some(value) = headers.get(AUTH_HEADER).and_then(|v| v.to_str().ok()) {
        let value = value.trim();
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    if let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(rest) = value.strip_prefix("Bearer ") {
            let rest = rest.trim();
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    // El token es hexadecimal, por lo que no necesita percent-decoding.
    for pair in uri.query()?.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key == "token" && !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

fn authorize_request(
    state: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
) -> Result<(), AuthRejection> {
    // Host obligatorio y exacto: bloquea DNS rebinding hacia 127.0.0.1.
    let host_ok = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|host| constant_time_eq(host, &state.expected_host))
        .unwrap_or(false);
    if !host_ok {
        return Err(AuthRejection::Forbidden);
    }
    // Si el navegador envía Origin (POST, EventSource), debe ser el nuestro.
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !constant_time_eq(origin, &state.expected_origin) {
            return Err(AuthRejection::Forbidden);
        }
    }
    let token = extract_token(headers, uri).ok_or(AuthRejection::Unauthorized)?;
    if constant_time_eq(&token, &state.auth_token) {
        Ok(())
    } else {
        Err(AuthRejection::Unauthorized)
    }
}

/// Middleware: exige token en `/api/*`. Los estáticos (index, JS, CSS) quedan
/// fuera para que la página pueda cargar, pero no exponen datos.
async fn require_local_auth(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    if !req.uri().path().starts_with("/api/") {
        return next.run(req).await;
    }
    match authorize_request(&state, req.headers(), req.uri()) {
        Ok(()) => next.run(req).await,
        Err(AuthRejection::Unauthorized) => api_error(
            StatusCode::UNAUTHORIZED,
            "No autorizado: falta o es inválido el token de sesión.",
        ),
        Err(AuthRejection::Forbidden) => api_error(
            StatusCode::FORBIDDEN,
            "Origen o Host no permitido para la API local.",
        ),
    }
}

/// Añade CSP y cabeceras defensivas a todas las respuestas.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    response
}

/// Genera un token de 256 bits usando `uuid` (ya es dependencia; no se añade
/// ningún crate). Dos UUID v4 concatenados dan 64 caracteres hexadecimales.
fn generate_auth_token() -> String {
    format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// Script que se ejecuta antes que el frontend. Inyecta el token y envuelve
/// `fetch` para añadir la cabecera en las llamadas a `/api/*`; también expone
/// un helper para descargas, imágenes y `EventSource` (que no aceptan headers).
pub fn auth_bootstrap_script(token: &str, origin: &str) -> String {
    const BOOTSTRAP: &str = r#"
(function () {
  var token = __ZAINDER_TOKEN_LITERAL__;
  var origin = __ZAINDER_ORIGIN_LITERAL__;

  // No inyectar el token si la WebView navegó a un origen ajeno. Se permite el
  // documento en blanco inicial (`about:blank`), donde `location` aún no tiene
  // la URL definitiva; cualquier origen real distinto se aborta sin asignar nada.
  try {
    var href = (window.location && window.location.href) || '';
    var currentOrigin = (window.location && window.location.origin) || '';
    var blank = href === '' || href === 'about:blank' || href === 'about:srcdoc';
    if (!blank && currentOrigin !== origin) {
      return;
    }
  } catch (e) {}

  // Idempotente: si este documento ya está inicializado (por el script de
  // inicialización de Tauri), una segunda inyección no vuelve a envolver fetch.
  if (window.__ZAINDER_TOKEN__ === token && typeof window.__zainderWithToken === 'function') {
    return;
  }

  window.__ZAINDER_TOKEN__ = token;
  window.__ZAINDER_ORIGIN__ = origin;

  // El script se ejecuta antes de que el documento tenga una URL definitiva
  // (puede verse `about:blank`), así que NO se usa `window.location`: el origen
  // exacto se inyecta desde Rust. Las rutas relativas `/api/...` son de este
  // origen por definición.
  function isApiPath(value) {
    if (typeof value !== 'string' || value.length === 0) return false;
    if (value.indexOf('/api/') === 0) return true;
    try {
      var parsed = new URL(value, origin);
      return parsed.origin === origin && parsed.pathname.indexOf('/api/') === 0;
    } catch (e) {
      return false;
    }
  }

  function isApiUrl(input) {
    if (typeof input === 'string') return isApiPath(input);
    if (input && typeof input === 'object') {
      if (typeof input.url === 'string') return isApiPath(input.url);
      if (typeof input.href === 'string') return isApiPath(input.href);
    }
    return false;
  }

  if (typeof window.fetch === 'function') {
    var originalFetch = window.fetch.bind(window);
    window.fetch = function (input, init) {
      try {
        if (typeof Request !== 'undefined' && input instanceof Request) {
          if (isApiUrl(input.url)) {
            var reqHeaders = new Headers(input.headers);
            reqHeaders.set('X-Zainder-Token', token);
            return originalFetch(new Request(input, {headers: reqHeaders}));
          }
        } else if (isApiUrl(input)) {
          var options = Object.assign({}, init || {});
          var headers = new Headers(options.headers || {});
          headers.set('X-Zainder-Token', token);
          options.headers = headers;
          return originalFetch(input, options);
        }
      } catch (e) {}
      return originalFetch(input, init);
    };
  }

  window.__zainderWithToken = function (url) {
    if (typeof url !== 'string' || url.indexOf('/api/') === -1 || url.indexOf('token=') !== -1) {
      return url;
    }
    return url + (url.indexOf('?') === -1 ? '?' : '&') + 'token=' + encodeURIComponent(token);
  };
})();
"#;
    let token_literal = serde_json::to_string(token).unwrap_or_else(|_| "\"\"".to_string());
    let origin_literal = serde_json::to_string(origin).unwrap_or_else(|_| "\"\"".to_string());
    // Los marcadores deben ser distintos de los nombres reales de las
    // propiedades (`window.__ZAINDER_TOKEN__`, `window.__ZAINDER_ORIGIN__`):
    // sustituirlos en bloque corrompería el script y provocaría un SyntaxError.
    BOOTSTRAP
        .replace("__ZAINDER_TOKEN_LITERAL__", &token_literal)
        .replace("__ZAINDER_ORIGIN_LITERAL__", &origin_literal)
}

/// Consulta si una sesión en curso fue cancelada vía `POST /sessions/:id/cancel`
/// (equivale a `isCancelled` de las opciones del worker TS). `engine_core`
/// (fase 2) puede llamar a esta función entre pasadas.
///
/// Se conserva como superficie del contrato de cancelación aunque hoy los
/// handlers construyen el closure `is_cancelled` directamente desde el token.
#[allow(dead_code)]
pub fn session_cancelled(state: &AppState, session_id: &str) -> bool {
    state
        .active_session_requests
        .lock()
        .get(session_id)
        .map(|t| t.load(Ordering::SeqCst))
        .unwrap_or(false)
}

/// Registro de una solicitud activa (equivalente a
/// `activeSessionRequests.set(sessionId, requestId)` del engineClient TS).
/// Al hacer drop se retira del mapa (equivalente al delete al llegar la response).
pub(crate) struct ActiveRequestGuard {
    state: Arc<AppState>,
    session_id: String,
}

impl ActiveRequestGuard {
    pub fn register(state: &Arc<AppState>, session_id: &str) -> Self {
        state
            .active_session_requests
            .lock()
            .insert(session_id.to_string(), Arc::new(AtomicBool::new(false)));
        state.active_sessions.write().insert(session_id.to_string());
        Self {
            state: state.clone(),
            session_id: session_id.to_string(),
        }
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        self.state
            .active_session_requests
            .lock()
            .remove(&self.session_id);
        self.state.active_sessions.write().remove(&self.session_id);
    }
}

// ---------------------------------------------------------------------------
// Helpers de respuesta / coerción JS→Rust
// ---------------------------------------------------------------------------

fn api_error(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn json_response(status: StatusCode, value: Value) -> Response {
    (status, Json(value)).into_response()
}

// ---------------------------------------------------------------------------
// Preferencias de interfaz (idioma y accesibilidad)
// ---------------------------------------------------------------------------
//
// `localStorage` no sirve como almacén duradero: la WebView se carga desde
// `http://127.0.0.1:<puerto aleatorio>`, así que cada arranque estrena origen y
// pierde los datos. Estas preferencias se guardan en `data/preferences.json`
// dentro del directorio de datos de la aplicación.

/// Preferencias de accesibilidad enviadas por la UI. Todos los campos son
/// opcionales para poder evolucionar el contrato sin invalidar archivos
/// antiguos; `Preferences::normalized` rechaza los valores desconocidos.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccessibilityPreferences {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    theme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    font_scale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dyslexia: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    high_contrast: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Preferences {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accessibility: Option<AccessibilityPreferences>,
}

impl Preferences {
    /// Valida y normaliza los valores admitidos. Devuelve `None` cuando algún
    /// campo presente no pertenece al conjunto permitido.
    fn normalized(self) -> Option<Self> {
        if let Some(locale) = self.locale.as_deref() {
            if locale != "es" && locale != "en" {
                return None;
            }
        }
        if let Some(a11y) = self.accessibility.as_ref() {
            if let Some(theme) = a11y.theme.as_deref() {
                if theme != "light" && theme != "dark" {
                    return None;
                }
            }
            if let Some(scale) = a11y.font_scale.as_deref() {
                if scale != "normal" && scale != "large" && scale != "xlarge" {
                    return None;
                }
            }
        }
        Some(self)
    }
}

fn preferences_path() -> std::path::PathBuf {
    crate::util::data_dir().join("preferences.json")
}

/// Carga las preferencias de un archivo, ignorando documentos corruptos,
/// sobredimensionados o con valores fuera del contrato. El llamador aplica los
/// valores por defecto cuando devuelve `None`.
fn load_preferences_from(path: &std::path::Path) -> Option<Preferences> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.len() > MAX_PREFERENCES_BYTES as u64 {
        return None;
    }
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice::<Preferences>(&raw)
        .ok()?
        .normalized()
}

async fn get_preferences() -> Response {
    let prefs = load_preferences_from(&preferences_path()).unwrap_or_default();
    (StatusCode::OK, Json(prefs)).into_response()
}

async fn put_preferences(body: Bytes) -> Response {
    if body.len() > MAX_PREFERENCES_BYTES {
        return api_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "El archivo de preferencias supera el límite permitido.",
        );
    }
    let parsed: Preferences = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "Preferencias con formato no válido.",
            );
        }
    };
    let Some(prefs) = parsed.normalized() else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "Preferencias con valores no admitidos.",
        );
    };
    if let Err(err) = crate::util::write_json_atomic(&preferences_path(), &prefs) {
        return api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("No se pudieron guardar las preferencias: {err}"),
        );
    }
    (StatusCode::OK, Json(prefs)).into_response()
}

/// Ejecuta una operación síncrona del motor (bloqueante) en el pool de hilos.
async fn run_engine_blocking<T, F>(f: F) -> crate::error::EngineResult<T>
where
    F: FnOnce() -> crate::error::EngineResult<T> + Send + 'static,
    T: Send + 'static,
{
    match tauri::async_runtime::spawn_blocking(f).await {
        Ok(inner) => inner,
        Err(join_err) => Err(crate::error::EngineError::internal(format!(
            "El proceso del motor finalizó inesperadamente ({join_err})."
        ))),
    }
}

/// Equivalente a `Number(x)` de JS para un valor JSON:
/// null→0, string→parseo (NaN si falla o vacío), bool→1/0, ausente→NaN.
fn js_number(v: Option<&Value>) -> f64 {
    match v {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                0.0 // Number("") === 0
            } else {
                s.trim().parse::<f64>().unwrap_or(f64::NAN)
            }
        }
        Some(Value::Bool(b)) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Some(Value::Null) => 0.0, // Number(null) === 0
        None => f64::NAN,         // Number(undefined) === NaN
        _ => f64::NAN,
    }
}

/// Equivalente a `String(x ?? default).trim()` de JS.
fn js_string_trimmed(v: Option<&Value>, default: &str) -> String {
    let raw = match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Null) | None => default.to_string(),
        Some(other) => other.to_string(), // aprox. de String(objeto)
    };
    raw.trim().to_string()
}

/// Equivalente a `Boolean(x)` de JS (usado para acknowledgeRisk).
fn js_truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0) != 0.0,
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

/// `req.body?.x !== false` (splitPass / reversePass / preferCloneImage).
fn js_not_false(v: Option<&Value>) -> bool {
    !matches!(v, Some(Value::Bool(false)))
}

fn is_integer(n: f64) -> bool {
    n.is_finite() && n.fract() == 0.0
}

/// Número de un query param de axum (ya decodificado), con default si ausente.
fn num_from_query(params: &HashMap<String, String>, key: &str, default_if_absent: f64) -> f64 {
    match params.get(key) {
        None => default_if_absent,
        Some(s) => {
            if s.trim().is_empty() {
                0.0
            } else {
                s.trim().parse::<f64>().unwrap_or(f64::NAN)
            }
        }
    }
}

/// Equivalente a `path.basename` de Node en Windows (acepta `/` y `\`).
fn base_name(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

/// Sanitizado de nombre de subida idéntico al diskStorage de multer:
/// basename + replace(/[^a-zA-Z0-9._-]/g, '_') + fallback `disk_image_<ms>.img`.
fn sanitize_upload_filename(original: &str) -> String {
    let base = base_name(original);
    let clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        format!("disk_image_{}.img", chrono::Utc::now().timestamp_millis())
    } else {
        clean
    }
}

/// Serializa un enum del contrato a su representación JSON (string SCREAMING).
fn enum_str<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// Extrae y deserializa un campo del resultado del motor; fallo → None.
fn parse_field<T: DeserializeOwned>(result: &Value, key: &str) -> Option<T> {
    result
        .get(key)
        .and_then(|x| serde_json::from_value(x.clone()).ok())
}

fn parse_field_or_default<T: DeserializeOwned + Default>(result: &Value, key: &str) -> T {
    parse_field(result, key).unwrap_or_default()
}

/// Abre la base de datos (getDb() del TS; conexión por llamada en Rust).
fn open_db() -> crate::error::EngineResult<rusqlite::Connection> {
    crate::db::get_db(None)
}

/// getSessionDetail(db, id) del TS.
fn load_detail(session_id: &str) -> crate::error::EngineResult<Option<SessionDetail>> {
    let db = open_db()?;
    crate::db::get_session_detail(&db, session_id)
}

fn audit_entry(
    session_id: &str,
    level: i64,
    operation: &str,
    target_device: &str,
    length_bytes: u64,
    status: AuditStatus,
    detail: String,
) -> AuditLogEntry {
    AuditLogEntry {
        id: None,
        session_id: session_id.to_string(),
        timestamp: crate::util::utc_now_iso(),
        level,
        operation: operation.to_string(),
        target_device: target_device.to_string(),
        offset_lba: 0,
        length_bytes,
        status,
        detail,
    }
}

fn append_audits(entries: Vec<AuditLogEntry>) -> crate::error::EngineResult<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let db = open_db()?;
    crate::db::append_audit_logs(&db, entries)
}

fn json_str(result: &Value, key: &str) -> String {
    result
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn json_u64(result: &Value, key: &str) -> u64 {
    result.get(key).and_then(Value::as_u64).unwrap_or(0)
}

fn json_bool(result: &Value, key: &str) -> bool {
    result.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// Persiste la verificación completa en la DB para el informe. Solo se guarda
/// si el clon estaba presente y ambos hashes son válidos; un clon ausente no
/// debe borrar el último resultado bueno.
fn persist_integrity_verification(
    session_id: &str,
    result: &Value,
) -> crate::error::EngineResult<()> {
    if !json_bool(result, "clonePresent") {
        return Ok(());
    }
    let source_sha256 = json_str(result, "sourceSha256");
    let image_sha256 = json_str(result, "imageSha256");
    if source_sha256.is_empty() || image_sha256.is_empty() {
        return Ok(());
    }
    let hash_kind = {
        let kind = json_str(result, "hashKind");
        if kind.is_empty() {
            "sha256".to_string()
        } else {
            kind
        }
    };
    let verified_at = {
        let at = json_str(result, "verifiedAt");
        if at.is_empty() {
            crate::util::utc_now_iso()
        } else {
            at
        }
    };
    let record = IntegrityVerification {
        session_id: session_id.to_string(),
        hash_kind,
        source_sha256,
        image_sha256,
        source_bytes: json_u64(result, "sourceBytes"),
        image_bytes: json_u64(result, "imageBytes"),
        intact: json_bool(result, "intact"),
        sizes_match: json_bool(result, "sizesMatch"),
        image_complete: json_bool(result, "imageComplete"),
        source_complete: json_bool(result, "sourceComplete"),
        resumed: json_bool(result, "resumed"),
        verified_at,
    };
    let db = open_db()?;
    crate::db::save_integrity_verification(&db, &record)
}

/// encodeURIComponent mínimo para los componentes de las download_url.
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let c = b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            out.push(c);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Servido de archivos (res.download / res.sendFile)
// ---------------------------------------------------------------------------

/// `HeaderValue` codificado en ISO-8859-1, igual que Node al enviar una cadena
/// de cabecera (los caracteres fuera de Latin-1 se sustituyen por `?`).
fn header_value_latin1(value: &str) -> Option<HeaderValue> {
    let bytes: Vec<u8> = value
        .chars()
        .map(|c| if (c as u32) <= 0xff { c as u8 } else { b'?' })
        .collect();
    HeaderValue::from_bytes(&bytes).ok()
}

/// Valor de `Content-Disposition` idéntico al paquete `content-disposition`
/// que usa Express en `res.download`/`res.attachment`:
/// `filename` para nombres ISO-8859-1 y `filename*=UTF-8''...` cuando el
/// nombre no es representable en Latin-1 (o contiene escapes `%XX`).
fn content_disposition_attachment(file_name: &str) -> String {
    // path.basename() de Windows: `\` y `/` son separadores.
    let trimmed = file_name.trim_end_matches(['/', '\\']);
    let name = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);

    // TEXT_REGEXP: sólo unidades UTF-16 imprimibles u obs-text.
    let is_quoted_string = !name.is_empty()
        && name
            .encode_utf16()
            .all(|u| (0x20..=0x7e).contains(&u) || (0x80..=0xff).contains(&u));

    // getlatin1(): reemplaza por '?' cada unidad no representable en Latin-1.
    let fallback_name: String = name
        .encode_utf16()
        .map(|u| {
            if (0x20..=0x7e).contains(&u) || (0xa0..=0xff).contains(&u) {
                char::from_u32(u32::from(u)).unwrap_or('?')
            } else {
                '?'
            }
        })
        .collect();
    let has_fallback = fallback_name != name;

    // HEX_ESCAPE_REGEXP: /%[0-9A-Fa-f]{2}/
    let bytes = name.as_bytes();
    let has_hex_escape = bytes
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit());

    let mut params: Vec<(&str, String)> = Vec::new();
    if is_quoted_string || has_fallback {
        let value = if has_fallback { &fallback_name } else { name };
        // qstring(): quoted-pair de RFC 2616.
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
        params.push(("filename", format!("\"{escaped}\"")));
    }
    if has_fallback || !is_quoted_string || has_hex_escape {
        params.push(("filename*", format!("UTF-8''{}", rfc5987_encode(name))));
    }

    // format(): "filename" ordena antes que "filename*".
    let mut out = String::from("attachment");
    for (key, value) in params {
        out.push_str("; ");
        out.push_str(key);
        out.push('=');
        out.push_str(&value);
    }
    out
}

/// Percent-encoding RFC 5987 equivalente a `ustring()`: `encodeURIComponent`
/// y después re-codifica `'()*` (attr-char excluidos por el paquete).
fn rfc5987_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        let c = byte as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '!' | '~') {
            out.push(c);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

/// Sirve un archivo del disco con streaming (equivale a res.download /
/// res.sendFile de Express). `disposition` = Some("attachment; ...") para
/// descarga, None para inline.
fn serve_file_from_disk(file_path: &std::path::Path, disposition: Option<String>) -> Response {
    let file_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("archivo")
        .to_string();
    let _ = &file_name;
    let ext = file_path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let mime = crate::util::mime_for_ext(ext);

    match std::fs::metadata(file_path) {
        Ok(meta) if meta.is_file() => {
            let content_length = meta.len();
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<Bytes, std::io::Error>>();
            let path_owned = file_path.to_path_buf();
            // El JoinHandle se descarta a propósito: la tarea queda desacoplada
            // y alimenta el stream aunque la respuesta ya se haya construido.
            let _handle = tauri::async_runtime::spawn_blocking(move || {
                use std::io::Read;
                match std::fs::File::open(&path_owned) {
                    Ok(mut f) => {
                        let mut buf = vec![0u8; 1 << 20];
                        loop {
                            match f.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if tx.send(Ok(Bytes::from(buf[..n].to_vec()))).is_err() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    let _ = tx.send(Err(e));
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                    }
                }
            });

            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_str(mime)
                    .unwrap_or(HeaderValue::from_static("application/octet-stream")),
            );
            if let Some(cd) = disposition {
                if let Some(v) = header_value_latin1(&cd) {
                    headers.insert(header::CONTENT_DISPOSITION, v);
                }
            }
            headers.insert(header::CONTENT_LENGTH, HeaderValue::from(content_length));
            (
                StatusCode::OK,
                headers,
                Body::from_stream(UnboundedReceiverStream::new(rx)),
            )
                .into_response()
        }
        _ => api_error(StatusCode::NOT_FOUND, "Archivo no encontrado."),
    }
}

/// Descarga genérica usada por /api/recovered, /api/images y /api/carved.
fn download_from_dir(
    base_dir: &std::path::Path,
    session_id: &str,
    filename: &str,
    inline: bool,
    err_not_found: &str,
    err_invalid_path: &str,
) -> Response {
    let session_path = base_dir.join(session_id);
    let session_dir = match crate::read_only::ensure_path_inside_base(
        &base_dir.to_string_lossy(),
        &session_path.to_string_lossy(),
    ) {
        Ok(p) => p,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, err_invalid_path),
    };
    // path.basename(filename) del TS.
    let only_name = base_name(filename);
    let file_path = std::path::PathBuf::from(&session_dir).join(only_name);
    let file_path =
        match crate::read_only::ensure_path_inside_base(&session_dir, &file_path.to_string_lossy())
        {
            Ok(p) => p,
            Err(_) => return api_error(StatusCode::BAD_REQUEST, err_invalid_path),
        };
    if !std::path::Path::new(&file_path).exists() {
        return api_error(StatusCode::NOT_FOUND, err_not_found);
    }
    let path = std::path::PathBuf::from(&file_path);
    if inline {
        // res.sendFile: sin Content-Disposition.
        serve_file_from_disk(&path, None)
    } else {
        // res.download: attachment (mismo Content-Disposition que Express).
        let disposition = content_disposition_attachment(only_name);
        serve_file_from_disk(&path, Some(disposition))
    }
}

// ---------------------------------------------------------------------------
// Endpoints básicos
// ---------------------------------------------------------------------------

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true, "contractVersion": CONTRACT_VERSION }))
}

async fn contract_info() -> Response {
    let decisions_markdown = crate::util::DECISIONS_MD;
    json_response(
        StatusCode::OK,
        json!({
            "contractVersion": CONTRACT_VERSION,
            "brand": "Zainder Recovery Pro",
            "transport": "Node IPC / JSON-RPC v1.0.0 (Mapeable 1:1 a Named Pipes \\\\.\\pipe\\ZainderRecoveryEngine_v1 en Windows)",
            "operations": [
                "EnumerateDevices",
                "RunTriage",
                "AnalyzePartitions",
                "AnalyzeFilesystem",
                "ReadSectorHex",
                "PreviewFile",
                "ExtractFileToDestination",
                "ExtractBundleToZip",
                "VerifySourceIntegrity",
                "CancelOperation",
                "AcquireSectorImage",
                "DeepRetryImagePass",
                "CarveUnallocatedSpace",
                "ScanLostPartitionsAndDeepMft",
                "SearchRawDisk",
                "ComputeDiskEntropy",
            ],
            "errorCodes": [
                "READ_ONLY_VIOLATION",
                "DEVICE_NOT_FOUND",
                "DEVICE_UNSTABLE",
                "BITLOCKER_LOCKED",
                "CORRUPT_STRUCTURE",
                "BOUNDS_EXCEEDED",
                "CANCELLED",
                "DESTINATION_SAME_AS_SOURCE",
                "IO_TIMEOUT",
                "PROTOCOL_VERSION_MISMATCH",
                "INTERNAL_ERROR",
            ],
            "decisionsMarkdown": decisions_markdown,
        }),
    )
}

// ---------------------------------------------------------------------------
// Dispositivos
// ---------------------------------------------------------------------------

async fn list_devices(Query(params): Query<HashMap<String, String>>) -> Response {
    let scope_param = params
        .get("scope")
        .cloned()
        .unwrap_or_else(|| "all".to_string());
    let scope = if scope_param == "system" || scope_param == "samples" {
        scope_param
    } else {
        "all".to_string()
    };

    match run_engine_blocking(move || crate::engine_core::enumerate_devices_with_scope(&scope))
        .await
    {
        Ok(result) => {
            let devices = result
                .get("devices")
                .cloned()
                .unwrap_or(Value::Array(vec![]));
            let system_volumes = result
                .get("systemVolumes")
                .cloned()
                .unwrap_or(Value::Array(vec![]));
            let partitions = result
                .get("partitions")
                .cloned()
                .unwrap_or(Value::Array(vec![]));
            json_response(
                StatusCode::OK,
                json!({
                    "devices": devices,
                    "systemVolumes": system_volumes,
                    "partitions": partitions
                }),
            )
        }
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    }
}

fn multipart_error_message(e: &MultipartError) -> String {
    // Aproximación del uploadErr.message de multer para errores de parseo.
    e.body_text().to_string()
}

async fn upload_device_image(
    State(_state): State<Arc<AppState>>,
    mut multipart: Multipart,
) -> Response {
    // Equivalente a multer .single('image') con diskStorage en UPLOADS_DIR.
    let mut received: Option<(String, Vec<u8>)> = None;

    loop {
        let mut field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => {
                // multer → uploadErr con .message
                return api_error(StatusCode::BAD_REQUEST, &multipart_error_message(&e));
            }
        };

        let field_name = field.name().unwrap_or("").to_string();
        let original_name = field.file_name().map(|s| s.to_string());
        if original_name.is_none() {
            // Campo de texto (req.body en multer): consumir y continuar.
            while (field.chunk().await).transpose().is_some() {}
            continue;
        }
        if field_name != "image" {
            return api_error(StatusCode::BAD_REQUEST, "Unexpected field");
        }
        let original = original_name.unwrap_or_default();
        // fileFilter: /\.(img|dd|raw|vhd)$/i
        let lower = original.to_ascii_lowercase();
        if !(lower.ends_with(".img")
            || lower.ends_with(".dd")
            || lower.ends_with(".raw")
            || lower.ends_with(".vhd"))
        {
            return api_error(
                StatusCode::BAD_REQUEST,
                "Formato no soportado. Sube una imagen binaria .img, .dd, .raw o .vhd fija.",
            );
        }

        let safe_name = sanitize_upload_filename(&original);
        let mut bytes: Vec<u8> = Vec::new();
        let mut too_large = false;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    if bytes.len() as u64 + chunk.len() as u64 > MAX_UPLOAD_BYTES {
                        too_large = true;
                        break;
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => {
                    return api_error(StatusCode::BAD_REQUEST, &multipart_error_message(&e));
                }
            }
        }
        if too_large {
            // Mensaje de multer para LIMIT_FILE_SIZE.
            return api_error(StatusCode::BAD_REQUEST, "File too large");
        }
        received = Some((safe_name, bytes));
        break; // .single(): solo un archivo
    }

    let (file_name, file_bytes) = match received {
        Some(v) => v,
        None => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "No se recibió ningún archivo de imagen.",
            );
        }
    };

    // Escritura en UPLOADS_DIR (diskStorage destination).
    let dest_path = uploads_dir().join(&file_name);
    if let Err(e) = std::fs::write(&dest_path, &file_bytes) {
        return api_error(
            StatusCode::BAD_REQUEST,
            &format!("Error cargando imagen. ({e})"),
        );
    }

    // EnumerateDevices {scope: 'system', includeSystemVolumes: true}
    let result = match run_engine_blocking(move || {
        crate::engine_core::enumerate_devices_with_scope("system")
    })
    .await
    {
        Ok(r) => r,
        Err(err) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                if err.message.is_empty() {
                    "Error cargando imagen."
                } else {
                    &err.message
                },
            )
        }
    };

    let devices = result
        .get("devices")
        .cloned()
        .unwrap_or(Value::Array(vec![]));
    let system_volumes = result
        .get("systemVolumes")
        .cloned()
        .unwrap_or(Value::Array(vec![]));
    let partitions = result
        .get("partitions")
        .cloned()
        .unwrap_or(Value::Array(vec![]));

    // uploaded = result.devices.find((d) => path.basename(d.sourcePath) === req.file.filename)
    let uploaded = devices.as_array().and_then(|arr| {
        arr.iter()
            .find(|d| {
                d.get("sourcePath")
                    .and_then(|s| s.as_str())
                    .map(|sp| base_name(sp) == file_name)
                    .unwrap_or(false)
            })
            .cloned()
    });

    // res.status(201).json({device: uploaded, ...}) — device omitido si undefined.
    let mut body = serde_json::Map::new();
    if let Some(d) = uploaded {
        body.insert("device".to_string(), d);
    }
    body.insert("devices".to_string(), devices);
    body.insert("systemVolumes".to_string(), system_volumes);
    body.insert("partitions".to_string(), partitions);
    json_response(StatusCode::CREATED, Value::Object(body))
}

async fn delete_uploaded_device(Path(device_id): Path<String>) -> Response {
    let target_id = device_id.trim().to_string();

    // EnumerateDevices {scope: 'system', includeSystemVolumes: true}
    let result = match run_engine_blocking(move || {
        crate::engine_core::enumerate_devices_with_scope("system")
    })
    .await
    {
        Ok(r) => r,
        Err(err) => {
            return api_error(StatusCode::BAD_REQUEST, &err.message);
        }
    };

    let target = result
        .get("devices")
        .and_then(|d| d.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|d| {
                    d.get("deviceId")
                        .and_then(|v| v.as_str())
                        .map(|s| s == target_id)
                        .unwrap_or(false)
                })
                .cloned()
        });

    let is_protected = target.as_ref().map(|t| {
        t.get("isSampleLabImage")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || t.get("isSystemBlockDevice")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
    });

    if target.is_none() || is_protected == Some(true) {
        return api_error(
            StatusCode::NOT_FOUND,
            "Imagen subida no encontrada o protegida.",
        );
    }

    let target = target.unwrap();
    let source_path = target
        .get("sourcePath")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    match crate::read_only::ensure_path_inside_base(&uploads_dir().to_string_lossy(), &source_path)
    {
        Ok(safe_path) => {
            let p = std::path::PathBuf::from(&safe_path);
            if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
        Err(_) => {
            return api_error(StatusCode::BAD_REQUEST, "Error eliminando imagen subida.");
        }
    }

    // EnumerateDevices de nuevo con lo que queda.
    match run_engine_blocking(move || crate::engine_core::enumerate_devices_with_scope("system"))
        .await
    {
        Ok(remaining) => {
            let devices = remaining
                .get("devices")
                .cloned()
                .unwrap_or(Value::Array(vec![]));
            let system_volumes = remaining
                .get("systemVolumes")
                .cloned()
                .unwrap_or(Value::Array(vec![]));
            let partitions = remaining
                .get("partitions")
                .cloned()
                .unwrap_or(Value::Array(vec![]));
            json_response(
                StatusCode::OK,
                json!({
                    "deleted": true,
                    "devices": devices,
                    "systemVolumes": system_volumes,
                    "partitions": partitions
                }),
            )
        }
        Err(err) => api_error(StatusCode::BAD_REQUEST, &err.message),
    }
}

// ---------------------------------------------------------------------------
// Sesiones: listado / detalle / borrado / informe
// ---------------------------------------------------------------------------

async fn list_sessions_handler() -> Response {
    match open_db() {
        Ok(db) => match crate::db::list_sessions(&db) {
            Ok(sessions) => json_response(
                StatusCode::OK,
                json!({ "sessions": serde_json::to_value(sessions).unwrap_or_default() }),
            ),
            Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
        },
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    }
}

async fn get_session_handler(Path(id): Path<String>) -> Response {
    match load_detail(&id) {
        Ok(Some(detail)) => json_response(
            StatusCode::OK,
            serde_json::to_value(&detail).unwrap_or_default(),
        ),
        Ok(None) => api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    }
}

async fn delete_session_handler(Path(id): Path<String>) -> Response {
    let session_id = id.clone();
    let deleted = match open_db() {
        Ok(db) => match crate::db::delete_session_record(&db, &session_id) {
            Ok(d) => d,
            Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
        },
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    if !deleted {
        return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada.");
    }
    crate::integrity::remove_checkpoint(&id);
    for base_dir in [recovered_dir(), images_dir(), carved_dir()] {
        let target = base_dir.join(&id);
        // ensurePathInsideBase + fs.rmSync(recursive, force) con errores ignorados.
        if let Ok(safe) = crate::read_only::ensure_path_inside_base(
            &base_dir.to_string_lossy(),
            &target.to_string_lossy(),
        ) {
            let p = std::path::PathBuf::from(&safe);
            if p.exists() {
                let _ = std::fs::remove_dir_all(&p);
            }
        }
    }
    json_response(StatusCode::OK, json!({ "deleted": true }))
}

/// GET /api/sessions/:id/report — informe de texto plano idéntico al TS.
async fn session_report(Path(id): Path<String>) -> Response {
    let detail = match load_detail(&id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };

    let session = &detail.session;
    let device = detail.device.as_ref();
    let triage = detail.triage.as_ref();

    let mut lines: Vec<String> = Vec::new();
    lines.push(
        "========================================================================".to_string(),
    );
    lines.push("ZAINDER RECOVERY PRO — INFORME DE TRIAJE Y ANÁLISIS DE SOLO LECTURA".to_string());
    lines.push(
        "========================================================================".to_string(),
    );
    lines.push(format!("Sesión ID:          {}", session.id));
    lines.push(format!("Fecha creación:     {}", session.created_at));
    lines.push(format!("Dispositivo:        {}", session.device_name));
    lines.push(format!(
        "Interfaz / Serie:   {} / {}",
        enum_str(&session.interface_type),
        device
            .map(|d| d.serial_number.clone())
            .unwrap_or_else(|| "—".to_string())
    ));
    lines.push(format!(
        "Capacidad:          {} bytes",
        session.capacity_bytes
    ));
    lines.push(format!(
        "SHA-256 origen:     {}",
        device
            .and_then(|d| d.source_sha256.clone())
            .unwrap_or_else(|| "No calculado".to_string())
    ));
    lines.push(format!(
        "Ruta recomendada:   {}",
        enum_str(&session.recommended_route)
    ));
    lines.push(format!("Estado sesión:      {}", enum_str(&session.status)));
    lines.push(String::new());

    lines.push("--- NIVEL 0: TRIAJE DE ESTABILIDAD ---".to_string());
    lines.push(format!(
        "Riesgo general:     {}",
        triage
            .map(|t| enum_str(&t.overall_risk))
            .unwrap_or_else(|| "—".to_string())
    ));
    lines.push(format!(
        "Resumen SMART:      {}",
        triage
            .map(|t| t.stability_summary.clone())
            .unwrap_or_else(|| "—".to_string())
    ));
    lines.push(format!(
        "BitLocker (-FVE-):  {}",
        triage
            .map(|t| if t.bitlocker_detected {
                "DETECTADO"
            } else {
                "No detectado"
            })
            .unwrap_or("No detectado")
    ));
    lines.push(format!(
        "SSD TRIM probable:  {}",
        triage
            .map(|t| if t.trim_likely { "SÍ" } else { "No" })
            .unwrap_or("No")
    ));
    lines.push(format!(
        "Síntomas mecánicos: {}",
        triage
            .map(|t| if t.mechanical_symptoms {
                "SÍ (PARADA OBLIGATORIA)"
            } else {
                "No"
            })
            .unwrap_or("No")
    ));
    lines.push(format!(
        "Recomendación:      {}",
        triage
            .map(|t| t.recommendation_headline.clone())
            .unwrap_or_else(|| "—".to_string())
    ));
    lines.push(String::new());

    lines.push("--- NIVEL 1: PARTICIONES DETECTADAS ---".to_string());
    for p in &detail.partitions {
        let geom = match &p.volume_geometry {
            Some(g) => {
                let mut s = format!(" | Cluster={}B", g.bytes_per_cluster);
                if let Some(meta_lba) = g.metadata_start_lba {
                    let label = g
                        .metadata_label
                        .clone()
                        .unwrap_or_else(|| "Meta".to_string());
                    s.push_str(&format!(" | {label}LBA={meta_lba}"));
                }
                s
            }
            None => String::new(),
        };
        lines.push(format!(
            "[{}] {} | FS={} | StartLBA={} | Sectors={} | Label={}{}",
            p.partition_index,
            enum_str(&p.scheme),
            enum_str(&p.filesystem_type),
            p.start_lba,
            p.sector_count,
            p.volume_label,
            geom
        ));
    }
    lines.push(String::new());

    lines.push(format!(
        "--- NIVEL 1: ARCHIVOS INDEXADOS ({}) ---",
        detail.files.len()
    ));
    for f in &detail.files {
        let warn = if !f.warnings.is_empty() {
            format!(" | Aviso={}", f.warnings.join("; "))
        } else {
            String::new()
        };
        lines.push(format!(
            "{} {} | {} B | {} | Confianza={}{}",
            if f.is_deleted {
                "[BORRADO]"
            } else {
                "[ACTIVO] "
            },
            f.full_path,
            f.size_bytes,
            f.record_id,
            enum_str(&f.recovery_confidence),
            warn
        ));
    }
    lines.push(String::new());

    lines.push(format!(
        "--- EXPORTACIONES VERIFICADAS ({}) ---",
        detail.exports.len()
    ));
    for ex in &detail.exports {
        lines.push(format!(
            "{} | {} B | SHA-256={}",
            ex.file_name, ex.bytes_written, ex.sha256
        ));
    }
    lines.push(String::new());

    lines.push("--- NIVEL 2 / 3: IMAGEN SECTORIAL Y MAPA ---".to_string());
    match &detail.disk_image {
        Some(img) => {
            lines.push(format!(
                "Modo alcanzado:     {} ({})",
                enum_str(&img.mode),
                img.passes_completed.join(", ")
            ));
            lines.push(format!("Sectores totales:   {}", img.total_sectors));
            lines.push(format!(
                "Recuperados / TRIM: {} / {}",
                img.recovered_sectors, img.trim_zero_sectors
            ));
            lines.push(format!(
                "Pendientes / Malos: {} / {}",
                img.pending_sectors, img.bad_sectors
            ));
            lines.push(format!(
                "SHA-256 imagen:     {} (Coincide={})",
                img.image_sha256,
                if img.sha256_match { "SÍ" } else { "PARCIAL" }
            ));
        }
        None => {
            lines.push("Sin imagen sectorial generada en esta sesión.".to_string());
        }
    }
    lines.push(String::new());

    lines.push("--- VERIFICACIÓN DE INTEGRIDAD COMPLETA (ORIGEN VS CLON) ---".to_string());
    match &detail.integrity_verification {
        Some(v) => {
            lines.push(format!(
                "Tipo de hash:       {} (estándar, compatible con sha256sum)",
                v.hash_kind
            ));
            lines.push(format!("SHA-256 origen:     {}", v.source_sha256));
            lines.push(format!("SHA-256 clon:       {}", v.image_sha256));
            lines.push(format!(
                "Bytes origen/clon:  {} / {}",
                v.source_bytes, v.image_bytes
            ));
            lines.push(format!(
                "Resultado:          {}",
                if v.intact {
                    "IDÉNTICOS (0 bytes diferentes)"
                } else {
                    "NO COINCIDEN"
                }
            ));
            lines.push(format!(
                "Tamaños coinciden:  {}",
                if v.sizes_match { "SÍ" } else { "NO" }
            ));
            lines.push(format!(
                "Origen completo:    {}",
                if v.source_complete { "SÍ" } else { "NO" }
            ));
            lines.push(format!(
                "Clon completo:      {}",
                if v.image_complete { "SÍ" } else { "NO" }
            ));
            lines.push(format!(
                "Reanudado:          {}",
                if v.resumed {
                    "SÍ (desde checkpoint; se asume origen sin cambios)"
                } else {
                    "No"
                }
            ));
            lines.push(format!("Verificado el:      {}", v.verified_at));
        }
        None => {
            lines.push("No se ha ejecutado la verificación completa (origen vs clon).".to_string());
        }
    }
    lines.push(String::new());

    lines.push(format!(
        "--- NIVEL 4: CARVING DE FIRMAS ({}) ---",
        detail.carved_files.len()
    ));
    for c in &detail.carved_files {
        lines.push(format!(
            "{} | {} | LBA={} | {}B | Pie={} | SHA-256={}",
            c.file_name,
            enum_str(&c.signature_id),
            c.start_lba,
            c.size_bytes,
            if c.has_valid_footer {
                "Válido"
            } else {
                "Parcial"
            },
            c.sha256
        ));
    }
    lines.push(String::new());

    lines.push("--- NIVEL 5: DERIVACIÓN A LABORATORIO Y CADENA DE CUSTODIA ---".to_string());
    match &detail.lab_referral {
        Some(r) => {
            lines.push(format!(
                "Ticket={} | Lab={} | Fecha={} | Motivo={} | Notas={}",
                r.ticket_code, r.target_lab, r.escalated_at, r.reason, r.operator_note
            ));
        }
        None => {
            lines.push("No se registró derivación manual/escaneo Nivel 5.".to_string());
        }
    }
    lines.push(String::new());

    lines.push(format!(
        "--- REGISTRO DE AUDITORÍA DE DISPOSITIVO ({} eventos) ---",
        detail.audit_logs.len()
    ));
    for a in &detail.audit_logs {
        lines.push(format!(
            "{} | N{} | {} | LBA={} | {}B | {} | {}",
            a.timestamp,
            a.level,
            a.operation,
            a.offset_lba,
            a.length_bytes,
            enum_str(&a.status),
            a.detail
        ));
    }
    lines.push(String::new());

    // sessionId.replace(/[^a-zA-Z0-9_-]/g, '_')
    let sanitized: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let content_disposition = format!("attachment; filename=\"informe_forense_{sanitized}.txt\"");

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CONTENT_DISPOSITION, content_disposition.as_str()),
        ],
        lines.join("\n"),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// SSE de eventos de progreso
// ---------------------------------------------------------------------------

async fn session_events(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.progress_hub.subscribe(&id);
    let stream = BroadcastStream::new(rx).filter_map(|item| match item {
        Ok(ev) => Some(Ok::<_, Infallible>(Event::default().data(ev.to_string()))),
        Err(_) => None, // Lagged: el TS (EventEmitter) simplemente pierde eventos sin err.
    });
    Sse::new(stream)
}

// ---------------------------------------------------------------------------
// Creación de sesión (triaje Nivel 0)
// ---------------------------------------------------------------------------

async fn create_session(State(state): State<Arc<AppState>>, body: Bytes) -> Response {
    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let device_id = js_string_trimmed(body_value.get("deviceId"), "");
    if device_id.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "Debes seleccionar un dispositivo o imagen.",
        );
    }

    let session_id = format!("ses-{}", &crate::util::new_uuid()[..8]);
    let _guard = ActiveRequestGuard::register(&state, &session_id);

    let hub = state.progress_hub.clone();
    let device_id_blocking = device_id.clone();
    let sid = session_id.clone();
    let triage_result = run_engine_blocking(move || {
        let hub2 = hub.clone();
        let sid2 = sid.clone();
        let on_progress = move |ev: Value| {
            hub2.emit(&sid2, ev);
        };
        crate::engine_core::run_triage_operation(&sid, &device_id_blocking, &on_progress)
    })
    .await;

    let triage_result = match triage_result {
        Ok(r) => r,
        Err(err) => {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
        }
    };

    // {device, report, auditLogs}
    let device: DiskDevice = match parse_field(&triage_result, "device") {
        Some(d) => d,
        None => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Error ejecutando triaje Nivel 0.",
            );
        }
    };
    let report: crate::contract::TriageReport = match parse_field(&triage_result, "report") {
        Some(r) => r,
        None => {
            return api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Error ejecutando triaje Nivel 0.",
            );
        }
    };
    let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&triage_result, "auditLogs");

    let initial_status = match report.recommended_route {
        RecommendedRoute::Level5LabReferral => SessionStatus::DERIVADO_LAB,
        RecommendedRoute::Level2FastImage | RecommendedRoute::Level3DeepImage => {
            SessionStatus::DERIVADO_IMAGEN
        }
        _ => SessionStatus::TRIAJE_COMPLETADO,
    };

    let session = SessionSummary {
        id: session_id.clone(),
        device_id: device.device_id.clone(),
        device_name: device.display_name.clone(),
        interface_type: device.interface_type,
        capacity_bytes: device.capacity_bytes,
        created_at: report.evaluated_at.clone(),
        status: initial_status,
        recommended_route: report.recommended_route,
        current_level: 0,
        partitions_found: 0,
        files_found: 0,
        deleted_files_found: 0,
        image_recovered_pct: None,
        carved_files_found: None,
    };

    let db = match open_db() {
        Ok(d) => d,
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    if let Err(err) = crate::db::create_session_record(&db, &session, &device) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
    }
    if let Err(err) = crate::db::save_triage_report(&db, &report) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
    }
    if let Err(err) = crate::db::append_audit_logs(&db, audit_logs) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
    }

    match crate::db::get_session_detail(&db, &session_id) {
        Ok(Some(detail)) => json_response(
            StatusCode::CREATED,
            serde_json::to_value(&detail).unwrap_or_default(),
        ),
        Ok(None) => api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    }
}

// ---------------------------------------------------------------------------
// Análisis lógico Nivel 1
// ---------------------------------------------------------------------------

async fn analyze_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let session_id = id.clone();

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o informe de triaje no encontrado.",
            );
        }
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let triage = match &detail.triage {
        Some(t) => t.clone(),
        None => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o informe de triaje no encontrado.",
            );
        }
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o informe de triaje no encontrado.",
            );
        }
    };

    let acknowledge_risk = js_truthy(body_value.get("acknowledgeRisk"));

    if !triage.allow_direct_logical_analysis {
        let _ = append_audits(vec![audit_entry(
            &session_id,
            1,
            "LOGICAL_SCAN_BLOCKED",
            &device.display_name,
            0,
            AuditStatus::Blocked,
            "Análisis lógico bloqueado por Nivel 0: síntomas mecánicos críticos (derivación Nivel 5).".to_string(),
        )]);
        return api_error(
            StatusCode::CONFLICT,
            "Análisis directo bloqueado por seguridad: el Nivel 0 detectó síntomas mecánicos críticos. Recomendación obligatoria: detener lectura y derivar a laboratorio (Nivel 5).",
        );
    }

    if triage.requires_explicit_risk_ack && !acknowledge_risk {
        return api_error(
            StatusCode::CONFLICT,
            "Este disco presenta advertencias de deterioro en Nivel 0. Confirma explícitamente el riesgo antes de ejecutar un análisis lógico directo.",
        );
    }

    let _guard = ActiveRequestGuard::register(&state, &session_id);

    let cancel_token = state
        .active_session_requests
        .lock()
        .get(&session_id)
        .cloned();
    let hub = state.progress_hub.clone();
    let trim_likely = triage.trim_likely;
    let device_id = device.device_id.clone();
    let device_name_for_audit = device.display_name.clone();
    let sid = session_id.clone();
    let analysis = run_engine_blocking(move || {
        let hub2 = hub.clone();
        let sid2 = sid.clone();
        let on_progress = move |ev: Value| {
            hub2.emit(&sid2, ev);
        };
        let is_cancelled = move || {
            cancel_token
                .as_ref()
                .map(|t| t.load(Ordering::SeqCst))
                .unwrap_or(false)
        };
        crate::engine_core::run_logical_analysis_operation(
            &sid,
            &device_id,
            trim_likely,
            Some(&is_cancelled),
            &on_progress,
        )
    })
    .await;

    match analysis {
        Ok(result) => {
            let partitions: Vec<PartitionInfo> = parse_field_or_default(&result, "partitions");
            let files: Vec<RecoveredFileEntry> = parse_field_or_default(&result, "files");
            let warnings: Vec<String> = parse_field_or_default(&result, "warnings");
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");

            let db = match open_db() {
                Ok(d) => d,
                Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
            };
            if let Err(err) =
                crate::db::replace_session_analysis(&db, &session_id, &partitions, &files)
            {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = crate::db::update_session_status(
                &db,
                &session_id,
                &SessionStatus::ANALISIS_COMPLETADO,
                std::cmp::max(detail.session.current_level, 1),
                None,
            ) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = crate::db::append_audit_logs(&db, audit_logs) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }

            match crate::db::get_session_detail(&db, &session_id) {
                Ok(Some(updated)) => {
                    let mut out = serde_json::to_value(&updated).unwrap_or_default();
                    if let Value::Object(map) = &mut out {
                        map.insert(
                            "analysisWarnings".to_string(),
                            serde_json::to_value(warnings).unwrap_or_default(),
                        );
                    }
                    json_response(StatusCode::OK, out)
                }
                Ok(None) => api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
                Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
            }
        }
        Err(err) => {
            let message = if err.message.is_empty() {
                "Error en análisis lógico Nivel 1.".to_string()
            } else {
                err.message.clone()
            };
            let _ = append_audits(vec![audit_entry(
                &session_id,
                1,
                "ANALYZE_ERROR",
                &device_name_for_audit,
                0,
                AuditStatus::Error,
                message.clone(),
            )]);
            api_error(StatusCode::INTERNAL_SERVER_ERROR, &message)
        }
    }
}

// ---------------------------------------------------------------------------
// Deep scan (particiones perdidas / $MFT huérfanos)
// ---------------------------------------------------------------------------

async fn deep_scan(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let session_id = id.clone();
    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o informe de triaje no encontrado.",
            );
        }
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let triage = match &detail.triage {
        Some(t) => t.clone(),
        None => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o informe de triaje no encontrado.",
            );
        }
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o informe de triaje no encontrado.",
            );
        }
    };

    if !triage.allow_direct_logical_analysis {
        return api_error(
            StatusCode::CONFLICT,
            "Escaneo profundo bloqueado: síntomas mecánicos críticos requieren derivación a laboratorio (Nivel 5).",
        );
    }

    // La ruta TS pasa `sessionId` a `engineClient.invoke`, por lo que la
    // operación queda registrada como activa (cancelable) hasta terminar.
    let _guard = ActiveRequestGuard::register(&state, &session_id);

    let device_id = device.device_id.clone();
    let existing_partitions = detail.partitions.clone();
    let existing_files = detail.files.clone();
    let session_id_for_scan = session_id.clone();
    let scan_res = run_engine_blocking(move || {
        crate::engine_core::run_deep_partition_and_mft_scan_operation(
            &session_id_for_scan,
            &device_id,
            &existing_partitions,
            &existing_files,
        )
    })
    .await;

    match scan_res {
        Ok(result) => {
            let merged_partitions: Vec<PartitionInfo> =
                parse_field_or_default(&result, "mergedPartitions");
            let merged_files: Vec<RecoveredFileEntry> =
                parse_field_or_default(&result, "mergedFiles");
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");
            let deep_scan = result.get("deepScan").cloned().unwrap_or(Value::Null);

            let db = match open_db() {
                Ok(d) => d,
                Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
            };
            if let Err(err) = crate::db::replace_session_analysis(
                &db,
                &session_id,
                &merged_partitions,
                &merged_files,
            ) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = crate::db::update_session_status(
                &db,
                &session_id,
                &SessionStatus::ANALISIS_COMPLETADO,
                std::cmp::max(detail.session.current_level, 1),
                None,
            ) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = crate::db::append_audit_logs(&db, audit_logs) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }

            let updated = crate::db::get_session_detail(&db, &session_id)
                .ok()
                .flatten()
                .map(|d| serde_json::to_value(&d).unwrap_or_default())
                .unwrap_or(Value::Null);
            json_response(
                StatusCode::OK,
                json!({ "deepScan": deep_scan, "detail": updated }),
            )
        }
        Err(err) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &if err.message.is_empty() {
                "Error ejecutando escaneo profundo de particiones/$MFT.".to_string()
            } else {
                err.message
            },
        ),
    }
}

// ---------------------------------------------------------------------------
// Búsqueda binaria cruda / entropía / cancelación / sector
// ---------------------------------------------------------------------------

async fn search_session(Path(id): Path<String>, body: Bytes) -> Response {
    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let session_id = id.clone();

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let triage = match &detail.triage {
        Some(t) => t.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };

    if !triage.allow_direct_logical_analysis {
        return api_error(
            StatusCode::CONFLICT,
            "Búsqueda cruda bloqueada por síntomas mecánicos críticos (Nivel 5 obligatorio).",
        );
    }

    let query = js_string_trimmed(body_value.get("query"), "");
    if query.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "Debes indicar un patrón ASCII, UTF-16LE o HEX para buscar.",
        );
    }
    let encoding_raw = js_string_trimmed(body_value.get("encoding"), "ASCII").to_uppercase();
    let encoding = if encoding_raw == "UTF16LE" || encoding_raw == "HEX" {
        encoding_raw
    } else {
        "ASCII".to_string()
    };
    // Math.min(200, Math.max(1, Number(req.body?.maxMatches ?? 50)))
    //
    // `??` sólo sustituye `undefined`/`null` (no cadenas vacías ni 0). Un valor
    // no numérico produce NaN en el TS; al serializar el IPC JSON ese NaN se
    // convierte en `null`, y el worker vuelve a caer en el 50 por defecto. Por
    // eso aquí también se usa 50 cuando el número no es finito.
    let max_matches_raw = match body_value.get("maxMatches") {
        None | Some(Value::Null) => 50.0,
        Some(v) => js_number(Some(v)),
    };
    let max_matches = if max_matches_raw.is_finite() {
        max_matches_raw.clamp(1.0, 200.0) as u32
    } else {
        50
    };

    let device_id = device.device_id.clone();
    let search_res = run_engine_blocking(move || {
        crate::engine_core::run_search_raw_disk_operation(
            &session_id,
            &device_id,
            &query,
            &encoding,
            Some(max_matches),
        )
    })
    .await;

    match search_res {
        Ok(result) => {
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");
            if let Err(err) = append_audits(audit_logs) {
                return api_error(StatusCode::BAD_REQUEST, &err.message);
            }
            json_response(
                StatusCode::OK,
                json!({
                    "matches": result.get("matches").cloned().unwrap_or(Value::Array(vec![])),
                    "scannedBytes": result.get("scannedBytes").cloned().unwrap_or(Value::Null),
                }),
            )
        }
        Err(err) => api_error(
            StatusCode::BAD_REQUEST,
            &if err.message.is_empty() {
                "Error ejecutando búsqueda binaria en disco.".to_string()
            } else {
                err.message
            },
        ),
    }
}

async fn entropy_map(
    Query(params): Query<HashMap<String, String>>,
    Path(id): Path<String>,
) -> Response {
    let session_id = id.clone();
    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let triage = match &detail.triage {
        Some(t) => t.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };

    if !triage.allow_direct_logical_analysis {
        return api_error(
            StatusCode::CONFLICT,
            "Mapa de entropía bloqueado por síntomas mecánicos críticos (Nivel 5 obligatorio).",
        );
    }

    // Math.min(128, Math.max(16, Number(req.query.segments ?? 64) || 64))
    let parsed = num_from_query(&params, "segments", 64.0);
    let parsed = if parsed.is_finite() && parsed != 0.0 {
        parsed
    } else {
        64.0
    };
    let segment_count = parsed.clamp(16.0, 128.0) as u32;

    let device_id = device.device_id.clone();
    let ent_res = run_engine_blocking(move || {
        crate::engine_core::run_compute_disk_entropy_operation(
            &session_id,
            &device_id,
            segment_count,
        )
    })
    .await;

    match ent_res {
        Ok(result) => {
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");
            if let Err(err) = append_audits(audit_logs) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            json_response(
                StatusCode::OK,
                json!({
                    "segments": result.get("segments").cloned().unwrap_or(Value::Array(vec![])),
                    "averageEntropy": result.get("averageEntropy").cloned().unwrap_or(Value::Null),
                }),
            )
        }
        Err(err) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &if err.message.is_empty() {
                "Error calculando mapa de entropía Shannon.".to_string()
            } else {
                err.message
            },
        ),
    }
}

async fn cancel_session(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let session_id = id.clone();

    // engineClient.cancelSession(sessionId): false si no hay solicitud activa.
    let cancelled = match state.active_session_requests.lock().get(&session_id) {
        Some(token) => {
            token.store(true, Ordering::SeqCst);
            true
        }
        None => false,
    };

    if cancelled {
        let db = match open_db() {
            Ok(d) => d,
            Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
        };
        if let Err(err) =
            crate::db::update_session_status(&db, &session_id, &SessionStatus::CANCELADO, 1, None)
        {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
        }
        if let Err(err) = crate::db::append_audit_logs(
            &db,
            vec![audit_entry(
                &session_id,
                1,
                "CANCEL_OPERATION",
                &session_id,
                0,
                AuditStatus::Warn,
                "Cancelación solicitada por el usuario vía contrato IPC.".to_string(),
            )],
        ) {
            return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
        }
    }
    json_response(StatusCode::OK, json!({ "cancelled": cancelled }))
}

async fn read_sector(
    Query(params): Query<HashMap<String, String>>,
    Path(id): Path<String>,
) -> Response {
    let session_id = id.clone();
    // Number(req.query.lba ?? 0) / Number(req.query.count ?? 1)
    let lba_num = num_from_query(&params, "lba", 0.0);
    let count_num = num_from_query(&params, "count", 1.0);

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };

    if !is_integer(lba_num) || lba_num < 0.0 || lba_num >= device.total_sectors as f64 {
        return api_error(
            StatusCode::BAD_REQUEST,
            &format!(
                "LBA fuera de límites (0..{}).",
                device.total_sectors.saturating_sub(1)
            ),
        );
    }

    let lba = lba_num as u64;
    let sector_count = if is_integer(count_num) && count_num >= 0.0 {
        (count_num as u64).min(u32::MAX as u64) as u32
    } else {
        1
    };

    let device_id = device.device_id.clone();
    let result = run_engine_blocking(move || {
        crate::engine_core::read_sector_hex_operation(&session_id, &device_id, lba, sector_count)
    })
    .await;

    match result {
        Ok(result) => {
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");
            if let Err(err) = append_audits(audit_logs) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            json_response(
                StatusCode::OK,
                result.get("dump").cloned().unwrap_or(Value::Null),
            )
        }
        Err(err) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &if err.message.is_empty() {
                "Error leyendo sector.".to_string()
            } else {
                err.message
            },
        ),
    }
}

// ---------------------------------------------------------------------------
// Recuperación de archivos
// ---------------------------------------------------------------------------

async fn recover_file(Path(id): Path<String>, body: Bytes) -> Response {
    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let session_id = id.clone();

    let file_entry_id_raw = js_number(body_value.get("fileEntryId"));
    let file_entry_id: Option<i64> = if is_integer(file_entry_id_raw) {
        Some(file_entry_id_raw as i64)
    } else {
        None
    };

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };

    let entry = match file_entry_id {
        Some(fid) => open_db().ok().and_then(|db| {
            crate::db::get_file_entry_by_id(&db, &session_id, fid)
                .ok()
                .flatten()
        }),
        None => None,
    };
    let entry = match entry {
        Some(e) if !e.is_directory => e,
        _ => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Archivo recuperable no encontrado en la sesión.",
            )
        }
    };

    let device_id = device.device_id.clone();
    let sid = session_id.clone();
    let extracted = run_engine_blocking(move || {
        crate::engine_core::extract_file_operation(&sid, &device_id, &entry, None)
    })
    .await;

    match extracted {
        Ok(result) => {
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");
            if let Err(err) = append_audits(audit_logs) {
                return api_error(StatusCode::BAD_REQUEST, &err.message);
            }

            let safe_file_name = result
                .get("safeFileName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let destination_path = result
                .get("destinationPath")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let bytes_written = result
                .get("bytesWritten")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let sha256 = result
                .get("sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();

            let record = RecoveryExportRecord {
                id: None,
                session_id: session_id.clone(),
                file_entry_id: file_entry_id.unwrap_or(0),
                file_name: safe_file_name.clone(),
                destination_path,
                bytes_written,
                sha256,
                status: ExportStatus::Completado,
                created_at: crate::util::utc_now_iso(),
                download_url: format!(
                    "/api/recovered/{}/{}",
                    urlencode(&session_id),
                    urlencode(&safe_file_name)
                ),
            };

            let db = match open_db() {
                Ok(d) => d,
                Err(err) => return api_error(StatusCode::BAD_REQUEST, &err.message),
            };
            match crate::db::insert_recovery_export(&db, &record) {
                Ok(export_record) => {
                    let incomplete = result
                        .get("incomplete")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let expected_bytes = result
                        .get("expectedBytes")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(bytes_written);
                    json_response(
                        StatusCode::CREATED,
                        json!({
                            "exportRecord": serde_json::to_value(&export_record).unwrap_or_default(),
                            "incomplete": incomplete,
                            "bytesWritten": bytes_written,
                            "expectedBytes": expected_bytes,
                        }),
                    )
                }
                Err(err) => api_error(StatusCode::BAD_REQUEST, &err.message),
            }
        }
        Err(err) => api_error(
            StatusCode::BAD_REQUEST,
            &if err.message.is_empty() {
                "Error exportando archivo.".to_string()
            } else {
                err.message
            },
        ),
    }
}

async fn preview_file(Path((id, file_id)): Path<(String, String)>) -> Response {
    let session_id = id.clone();
    let file_entry_id_raw = file_id.trim().parse::<f64>().unwrap_or(f64::NAN);
    let file_entry_id: Option<i64> = if is_integer(file_entry_id_raw) {
        Some(file_entry_id_raw as i64)
    } else {
        None
    };

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };

    let entry = match file_entry_id {
        Some(fid) => open_db().ok().and_then(|db| {
            crate::db::get_file_entry_by_id(&db, &session_id, fid)
                .ok()
                .flatten()
        }),
        None => None,
    };
    let entry = match entry {
        Some(e) if !e.is_directory => e,
        _ => return api_error(StatusCode::NOT_FOUND, "Archivo no encontrado."),
    };

    let device_id = device.device_id.clone();
    let preview = run_engine_blocking(move || {
        crate::engine_core::preview_file_operation(&session_id, &device_id, &entry, 4096)
    })
    .await;

    match preview {
        Ok(result) => {
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");
            if let Err(err) = append_audits(audit_logs) {
                return api_error(StatusCode::BAD_REQUEST, &err.message);
            }
            // Respuesta = objeto preview completo (bytesRead, isLikelyText, textPreview, hexLines, sha256, auditLogs).
            json_response(StatusCode::OK, result)
        }
        Err(err) => api_error(
            StatusCode::BAD_REQUEST,
            &if err.message.is_empty() {
                "Error generando vista previa.".to_string()
            } else {
                err.message
            },
        ),
    }
}

async fn recover_bundle(Path(id): Path<String>, body: Bytes) -> Response {
    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let session_id = id.clone();

    let ids: Vec<i64> = body_value
        .get("fileEntryIds")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|v| js_number(Some(v)))
                .filter(|n| is_integer(*n))
                .map(|n| n as i64)
                .collect()
        })
        .unwrap_or_default();

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };
    if ids.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "Selecciona al menos un archivo para exportar en lote.",
        );
    }

    let db = match open_db() {
        Ok(d) => d,
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let mut entries: Vec<RecoveredFileEntry> = Vec::new();
    for fid in &ids {
        if let Ok(Some(e)) = crate::db::get_file_entry_by_id(&db, &session_id, *fid) {
            if !e.is_directory {
                entries.push(e);
            }
        }
    }

    if entries.is_empty() {
        return api_error(
            StatusCode::NOT_FOUND,
            "Ninguno de los archivos seleccionados es válido.",
        );
    }

    // Calculado antes del move al closure del motor.
    let first_entry_id = entries.first().and_then(|e| e.id).unwrap_or(0);

    let device_id = device.device_id.clone();
    let sid = session_id.clone();
    let bundle = run_engine_blocking(move || {
        crate::engine_core::extract_multiple_files_to_zip_operation(
            &sid, &device_id, &entries, None,
        )
    })
    .await;

    match bundle {
        Ok(result) => {
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");
            if let Err(err) = append_audits(audit_logs) {
                return api_error(StatusCode::BAD_REQUEST, &err.message);
            }

            let safe_file_name = result
                .get("safeFileName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let destination_path = result
                .get("destinationPath")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let bytes_written = result
                .get("bytesWritten")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let sha256 = result
                .get("sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let file_count = result
                .get("fileCount")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);

            let record = RecoveryExportRecord {
                id: None,
                session_id: session_id.clone(),
                file_entry_id: first_entry_id,
                file_name: format!("{safe_file_name} ({file_count} archivos + manifiesto SHA-256)"),
                destination_path,
                bytes_written,
                sha256,
                status: ExportStatus::Completado,
                created_at: crate::util::utc_now_iso(),
                download_url: format!(
                    "/api/recovered/{}/{}",
                    urlencode(&session_id),
                    urlencode(&safe_file_name)
                ),
            };

            match crate::db::insert_recovery_export(&db, &record) {
                Ok(export_record) => json_response(
                    StatusCode::CREATED,
                    json!({ "exportRecord": serde_json::to_value(&export_record).unwrap_or_default() }),
                ),
                Err(err) => api_error(StatusCode::BAD_REQUEST, &err.message),
            }
        }
        Err(err) => api_error(
            StatusCode::BAD_REQUEST,
            &if err.message.is_empty() {
                "Error generando paquete ZIP.".to_string()
            } else {
                err.message
            },
        ),
    }
}

// ---------------------------------------------------------------------------
// Imágenes sectoriales (Nivel 2 / 3) + descargas
// ---------------------------------------------------------------------------

async fn image_fast(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let session_id = id.clone();

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o triaje Nivel 0 no encontrado.",
            );
        }
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let triage = match &detail.triage {
        Some(t) => t.clone(),
        None => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o triaje Nivel 0 no encontrado.",
            );
        }
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o triaje Nivel 0 no encontrado.",
            );
        }
    };

    if triage.mechanical_symptoms || !triage.allow_direct_logical_analysis {
        if let Ok(db) = open_db() {
            let _ = crate::db::append_audit_logs(
                &db,
                vec![audit_entry(
                    &session_id,
                    2,
                    "FAST_IMAGE_BLOCKED",
                    &device.display_name,
                    0,
                    AuditStatus::Blocked,
                    "Imagen Nivel 2 bloqueada: síntomas mecánicos críticos detectados en Nivel 0 (Nivel 5 obligatorio).".to_string(),
                )],
            );
        }
        return api_error(
            StatusCode::CONFLICT,
            "Adquisición de imagen bloqueada por seguridad física: el disco presenta síntomas mecánicos críticos. Deriva a laboratorio (Nivel 5).",
        );
    }

    // Number(req.body?.blockSizeSectors ?? 64), luego el motor aplica
    // Math.max(8, Math.min(256, ...)): un valor negativo cae a 8, no a 64.
    let raw = js_number(body_value.get("blockSizeSectors"));
    let block_size_sectors: u64 = if body_value.get("blockSizeSectors").is_some() && raw.is_finite()
    {
        raw.max(0.0) as u64
    } else {
        64
    };

    // Marca la sesión como imaging en curso: si el proceso muere, el arranque
    // la reconciliará a CANCELADO y la UI no mostrará un estado obsoleto.
    if let Ok(db) = open_db() {
        let _ = crate::db::update_session_status(
            &db,
            &session_id,
            &SessionStatus::IMAGEN_EN_PROGRESO,
            std::cmp::max(detail.session.current_level, 2),
            None,
        );
    }

    let _guard = ActiveRequestGuard::register(&state, &session_id);

    let cancel_token = state
        .active_session_requests
        .lock()
        .get(&session_id)
        .cloned();
    let hub = state.progress_hub.clone();
    let device_id = device.device_id.clone();
    let sid = session_id.clone();
    let result = run_engine_blocking(move || {
        let hub2 = hub.clone();
        let sid2 = sid.clone();
        let on_progress = move |ev: Value| {
            hub2.emit(&sid2, ev);
        };
        let is_cancelled = move || {
            cancel_token
                .as_ref()
                .map(|t| t.load(Ordering::SeqCst))
                .unwrap_or(false)
        };
        crate::engine_core::run_acquire_fast_image_operation(
            &sid,
            &device_id,
            block_size_sectors as u32,
            Some(&is_cancelled),
            &on_progress,
        )
    })
    .await;

    match result {
        Ok(result) => {
            let image_record: DiskImageRecord = match parse_field(&result, "imageRecord") {
                Some(r) => r,
                None => {
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Error generando imagen rápida Nivel 2.",
                    )
                }
            };
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");

            let db = match open_db() {
                Ok(d) => d,
                Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
            };
            if let Err(err) = crate::db::save_disk_image_record(&db, &image_record) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = crate::db::update_session_status(
                &db,
                &session_id,
                &SessionStatus::IMAGEN_COMPLETADA,
                std::cmp::max(detail.session.current_level, 2),
                None,
            ) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = crate::db::append_audit_logs(&db, audit_logs) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            match crate::db::get_session_detail(&db, &session_id) {
                Ok(Some(updated)) => json_response(
                    StatusCode::OK,
                    serde_json::to_value(&updated).unwrap_or_default(),
                ),
                Ok(None) => api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
                Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
            }
        }
        Err(err) => {
            // La operación no terminó (cancelación o fallo): el mapa puede
            // seguir en disco para reanudar, pero la sesión no debe quedarse
            // "en progreso".
            if let Ok(db) = open_db() {
                let _ = crate::db::update_session_status(
                    &db,
                    &session_id,
                    &SessionStatus::CANCELADO,
                    std::cmp::max(detail.session.current_level, 2),
                    None,
                );
            }
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &if err.message.is_empty() {
                    "Error generando imagen rápida Nivel 2.".to_string()
                } else {
                    err.message
                },
            )
        }
    }
}

async fn image_deep(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let session_id = id.clone();

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o triaje Nivel 0 no encontrado.",
            );
        }
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let triage = match &detail.triage {
        Some(t) => t.clone(),
        None => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o triaje Nivel 0 no encontrado.",
            );
        }
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => {
            return api_error(
                StatusCode::NOT_FOUND,
                "Sesión o triaje Nivel 0 no encontrado.",
            );
        }
    };

    if triage.mechanical_symptoms || !triage.allow_direct_logical_analysis {
        if let Ok(db) = open_db() {
            let _ = crate::db::append_audit_logs(
                &db,
                vec![audit_entry(
                    &session_id,
                    3,
                    "DEEP_IMAGE_BLOCKED",
                    &device.display_name,
                    0,
                    AuditStatus::Blocked,
                    "Imagen profunda Nivel 3 bloqueada por síntomas mecánicos críticos (Nivel 5 obligatorio).".to_string(),
                )],
            );
        }
        return api_error(
            StatusCode::CONFLICT,
            "Pasada profunda bloqueada por riesgo de daño físico irreversible en platos. Utiliza Nivel 5 (Laboratorio).",
        );
    }

    // Number(req.body?.maxRetries ?? 3); splitPass/reversePass = x !== false
    // Un valor negativo cae a 1 por Math.max(1, ...), no al valor por defecto.
    let raw_retries = js_number(body_value.get("maxRetries"));
    let max_retries: u32 = if body_value.get("maxRetries").is_some() && raw_retries.is_finite() {
        raw_retries.max(0.0) as u32
    } else {
        3
    };
    let split_pass = js_not_false(body_value.get("splitPass"));
    let reverse_pass = js_not_false(body_value.get("reversePass"));

    // Marca la sesión como imaging profundo en curso (ver imagen rápida).
    if let Ok(db) = open_db() {
        let _ = crate::db::update_session_status(
            &db,
            &session_id,
            &SessionStatus::IMAGEN_EN_PROGRESO,
            std::cmp::max(detail.session.current_level, 3),
            None,
        );
    }

    let _guard = ActiveRequestGuard::register(&state, &session_id);

    let cancel_token = state
        .active_session_requests
        .lock()
        .get(&session_id)
        .cloned();
    let hub = state.progress_hub.clone();
    let device_id = device.device_id.clone();
    let sid = session_id.clone();
    let result = run_engine_blocking(move || {
        let hub2 = hub.clone();
        let sid2 = sid.clone();
        let on_progress = move |ev: Value| {
            hub2.emit(&sid2, ev);
        };
        let is_cancelled = move || {
            cancel_token
                .as_ref()
                .map(|t| t.load(Ordering::SeqCst))
                .unwrap_or(false)
        };
        crate::engine_core::run_deep_retry_image_operation(
            &sid,
            &device_id,
            max_retries,
            split_pass,
            reverse_pass,
            Some(&is_cancelled),
            &on_progress,
        )
    })
    .await;

    match result {
        Ok(result) => {
            let image_record: DiskImageRecord = match parse_field(&result, "imageRecord") {
                Some(r) => r,
                None => {
                    return api_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Error en imagen profunda Nivel 3.",
                    )
                }
            };
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");

            let db = match open_db() {
                Ok(d) => d,
                Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
            };
            if let Err(err) = crate::db::save_disk_image_record(&db, &image_record) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = crate::db::update_session_status(
                &db,
                &session_id,
                &SessionStatus::IMAGEN_COMPLETADA,
                std::cmp::max(detail.session.current_level, 3),
                None,
            ) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = crate::db::append_audit_logs(&db, audit_logs) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            match crate::db::get_session_detail(&db, &session_id) {
                Ok(Some(updated)) => json_response(
                    StatusCode::OK,
                    serde_json::to_value(&updated).unwrap_or_default(),
                ),
                Ok(None) => api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
                Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
            }
        }
        Err(err) => {
            if let Ok(db) = open_db() {
                let _ = crate::db::update_session_status(
                    &db,
                    &session_id,
                    &SessionStatus::CANCELADO,
                    std::cmp::max(detail.session.current_level, 3),
                    None,
                );
            }
            api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &if err.message.is_empty() {
                    "Error en imagen profunda Nivel 3.".to_string()
                } else {
                    err.message
                },
            )
        }
    }
}

async fn download_disk_image(Path((session_id, filename)): Path<(String, String)>) -> Response {
    download_from_dir(
        &images_dir(),
        &session_id,
        &filename,
        false,
        "Archivo de imagen/mapa no encontrado.",
        "Ruta de descarga de imagen inválida.",
    )
}

async fn download_recovered(Path((session_id, filename)): Path<(String, String)>) -> Response {
    download_from_dir(
        &recovered_dir(),
        &session_id,
        &filename,
        false,
        "Archivo recuperado no encontrado.",
        "Ruta de descarga inválida.",
    )
}

// ---------------------------------------------------------------------------
// Carving (Nivel 4)
// ---------------------------------------------------------------------------

async fn carve(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let session_id = id.clone();

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let triage = match &detail.triage {
        Some(t) => t.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };

    // hasClone = Boolean(detail.diskImage && fs.existsSync(detail.diskImage.imagePath))
    let has_clone = detail
        .disk_image
        .as_ref()
        .map(|img| std::path::Path::new(&img.image_path).exists())
        .unwrap_or(false);
    if !has_clone && (triage.mechanical_symptoms || !triage.allow_direct_logical_analysis) {
        return api_error(
            StatusCode::CONFLICT,
            "Carving directo bloqueado sobre unidad con síntomas mecánicos críticos sin imagen clonada previa.",
        );
    }

    // TS: `Array.isArray(signatures) ? signatures : undefined`. Se filtran los
    // valores desconocidos uno a uno para no perder las firmas válidas
    // mezcladas con basura (un `from_value` estricto descartaría todo).
    let signatures: Option<Vec<CarvedSignatureType>> = body_value
        .get("signatures")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| serde_json::from_value::<CarvedSignatureType>(v.clone()).ok())
                .collect()
        });
    let prefer_clone_image = js_not_false(body_value.get("preferCloneImage"));

    let _guard = ActiveRequestGuard::register(&state, &session_id);

    let cancel_token = state
        .active_session_requests
        .lock()
        .get(&session_id)
        .cloned();
    let hub = state.progress_hub.clone();
    let device_id = device.device_id.clone();
    let sid = session_id.clone();
    let result = run_engine_blocking(move || {
        let hub2 = hub.clone();
        let sid2 = sid.clone();
        let on_progress = move |ev: Value| {
            hub2.emit(&sid2, ev);
        };
        let is_cancelled = move || {
            cancel_token
                .as_ref()
                .map(|t| t.load(Ordering::SeqCst))
                .unwrap_or(false)
        };
        crate::engine_core::run_carve_unallocated_operation(
            &sid,
            &device_id,
            signatures.as_deref().unwrap_or(&[]),
            prefer_clone_image,
            Some(&is_cancelled),
            &on_progress,
        )
    })
    .await;

    match result {
        Ok(result) => {
            let carved_files: Vec<CarvedFileEntry> = parse_field_or_default(&result, "carvedFiles");
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");

            let db = match open_db() {
                Ok(d) => d,
                Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
            };
            if let Err(err) = crate::db::replace_carved_files(&db, &session_id, &carved_files) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = crate::db::update_session_status(
                &db,
                &session_id,
                &SessionStatus::CARVING_COMPLETADO,
                std::cmp::max(detail.session.current_level, 4),
                None,
            ) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = crate::db::append_audit_logs(&db, audit_logs) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            match crate::db::get_session_detail(&db, &session_id) {
                Ok(Some(updated)) => json_response(
                    StatusCode::OK,
                    serde_json::to_value(&updated).unwrap_or_default(),
                ),
                Ok(None) => api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
                Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
            }
        }
        Err(err) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &if err.message.is_empty() {
                "Error ejecutando carving Nivel 4.".to_string()
            } else {
                err.message
            },
        ),
    }
}

async fn carve_zip(Path(id): Path<String>, body: Bytes) -> Response {
    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let session_id = id.clone();

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };

    // targetIds = body.carvedIds ? Set(...) : null
    let target_ids: Option<HashSet<i64>> = body_value
        .get("carvedIds")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|v| js_number(Some(v)))
                .filter(|n| is_integer(*n))
                .map(|n| n as i64)
                .collect()
        });
    let selected: Vec<CarvedFileEntry> = match &target_ids {
        Some(ids) => detail
            .carved_files
            .iter()
            .filter(|c| c.id.map(|i| ids.contains(&i)).unwrap_or(false))
            .cloned()
            .collect(),
        None => detail.carved_files.clone(),
    };

    if selected.is_empty() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "No hay artefactos de carving para empaquetar en ZIP.",
        );
    }

    let selected_count = selected.len();
    let sid = session_id.clone();
    let zip_res =
        run_engine_blocking(move || crate::imaging::extract_carved_bundle_to_zip(&sid, &selected))
            .await;

    match zip_res {
        Ok(zip_res) => {
            let safe_file_name = zip_res.safe_file_name;
            let bytes_written = zip_res.bytes_written;
            let sha256 = zip_res.sha256;

            let short_sha: String = sha256.chars().take(12).collect();
            let _ = append_audits(vec![audit_entry(
                &session_id,
                4,
                "EXPORT_CARVED_ZIP",
                &detail.session.device_name,
                bytes_written,
                AuditStatus::Ok,
                format!(
                    "Paquete ZIP Carving Nivel 4 ({selected_count} archivos) generado, SHA-256 {short_sha}...",
                ),
            )]);

            json_response(
                StatusCode::CREATED,
                json!({
                            "fileName": safe_file_name,
                            "bytesWritten": bytes_written,
                            "sha256": sha256,
                            "downloadUrl": format!(
                    "/api/carved/{}/{}",
                    urlencode(&session_id),
                    urlencode(&safe_file_name)
                ),
                        }),
            )
        }
        Err(err) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &if err.message.is_empty() {
                "Error generando ZIP de carving.".to_string()
            } else {
                err.message
            },
        ),
    }
}

async fn download_carved(
    Query(params): Query<HashMap<String, String>>,
    Path((session_id, filename)): Path<(String, String)>,
) -> Response {
    let inline = params.get("inline").map(|s| s == "1").unwrap_or(false);
    download_from_dir(
        &carved_dir(),
        &session_id,
        &filename,
        inline,
        "Artefacto de carving no encontrado.",
        "Ruta de descarga de carving inválida.",
    )
}

// ---------------------------------------------------------------------------
// Verificación de integridad + Nivel 5 (laboratorio)
// ---------------------------------------------------------------------------

async fn verify_integrity(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let session_id = id.clone();
    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };

    let full = params
        .get("full")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if !full {
        // Huella base (primeros 64 MiB en discos grandes), comportamiento previo.
        let expected_sha256 = device.source_sha256.clone();
        let device_id = device.device_id.clone();
        let result = run_engine_blocking(move || {
            crate::engine_core::verify_source_integrity_operation(
                &session_id,
                &device_id,
                expected_sha256.as_deref(),
            )
        })
        .await;

        return match result {
            Ok(result) => {
                let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");
                if let Err(err) = append_audits(audit_logs) {
                    return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
                }
                json_response(StatusCode::OK, result)
            }
            Err(err) => api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                &if err.message.is_empty() {
                    "Error verificando SHA-256.".to_string()
                } else {
                    err.message
                },
            ),
        };
    }

    // Verificación completa: exige que exista un clon del imaging.
    let image_path = match &detail.disk_image {
        Some(img) => img.image_path.clone(),
        None => {
            return api_error(
                StatusCode::CONFLICT,
                "Genera primero una imagen (Nivel 2 o 3) para verificarla contra el origen.",
            )
        }
    };

    // Evita dos verificaciones concurrentes sobre el mismo checkpoint.
    if state.active_sessions.read().contains(&session_id) {
        return api_error(
            StatusCode::CONFLICT,
            "Ya hay una operación en curso para esta sesión; espera a que termine.",
        );
    }

    let _guard = ActiveRequestGuard::register(&state, &session_id);
    let cancel_token = state
        .active_session_requests
        .lock()
        .get(&session_id)
        .cloned();
    let hub = state.progress_hub.clone();
    let device_id = device.device_id.clone();
    let sid = session_id.clone();
    let result = run_engine_blocking(move || {
        let hub2 = hub.clone();
        let sid2 = sid.clone();
        let on_progress = move |ev: crate::contract::EngineProgressEvent| {
            if let Ok(v) = serde_json::to_value(&ev) {
                hub2.emit(&sid2, v);
            }
        };
        let is_cancelled = move || {
            cancel_token
                .as_ref()
                .map(|t| t.load(Ordering::SeqCst))
                .unwrap_or(false)
        };
        crate::engine_core::verify_full_integrity_operation(
            &sid,
            &device_id,
            &image_path,
            Some(&is_cancelled),
            &on_progress,
        )
    })
    .await;

    match result {
        Ok(result) => {
            let audit_logs: Vec<AuditLogEntry> = parse_field_or_default(&result, "auditLogs");
            if let Err(err) = append_audits(audit_logs) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            if let Err(err) = persist_integrity_verification(&session_id, &result) {
                return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
            }
            json_response(StatusCode::OK, result)
        }
        Err(err) if err.code == EngineErrorCode::CANCELLED => {
            json_response(StatusCode::OK, json!({ "cancelled": true }))
        }
        Err(err) => api_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            &if err.message.is_empty() {
                "Error verificando la integridad completa.".to_string()
            } else {
                err.message
            },
        ),
    }
}

/// Detiene una verificación completa en curso sin degradar el estado de la
/// sesión: a diferencia de `/cancel`, no marca `CANCELADO` ni toca el nivel.
async fn cancel_verification(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let cancelled = match state.active_session_requests.lock().get(&id) {
        Some(token) => {
            token.store(true, Ordering::SeqCst);
            true
        }
        None => false,
    };
    json_response(StatusCode::OK, json!({ "cancelled": cancelled }))
}

async fn lab_referral(Path(id): Path<String>, body: Bytes) -> Response {
    let body_value: Value = if body.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&body).unwrap_or(Value::Null)
    };
    let session_id = id.clone();

    let detail = match load_detail(&session_id) {
        Ok(Some(d)) => d,
        Ok(None) => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    let device = match &detail.device {
        Some(d) => d.clone(),
        None => return api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
    };

    // LAB-${sessionId.slice(-6).toUpperCase()}
    let tail: String = session_id
        .chars()
        .skip(session_id.chars().count().saturating_sub(6))
        .collect::<String>()
        .to_uppercase();
    let fallback_ticket = format!("LAB-{tail}");
    let ticket_code_raw = js_string_trimmed(body_value.get("ticketCode"), &fallback_ticket);
    let ticket_code = if ticket_code_raw.is_empty() {
        fallback_ticket
    } else {
        ticket_code_raw
    };
    let target_lab_raw =
        js_string_trimmed(body_value.get("targetLab"), "Laboratorio Clean-Room ISO-5");
    let target_lab = if target_lab_raw.is_empty() {
        "Laboratorio Clean-Room ISO-5".to_string()
    } else {
        target_lab_raw
    };
    let operator_note = js_string_trimmed(body_value.get("operatorNote"), "");
    let default_reason = if detail
        .triage
        .as_ref()
        .map(|t| t.mechanical_symptoms)
        .unwrap_or(false)
    {
        "Síntomas mecánicos críticos detectados en triaje Nivel 0"
    } else {
        "Derivación preventiva solicitada por el operador"
    };
    let reason = js_string_trimmed(body_value.get("reason"), default_reason);

    let referral = LabReferralRecord {
        session_id: session_id.clone(),
        ticket_code: ticket_code.clone(),
        target_lab: target_lab.clone(),
        operator_note,
        escalated_at: crate::util::utc_now_iso(),
        reason: reason.clone(),
    };

    let db = match open_db() {
        Ok(d) => d,
        Err(err) => return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    };
    if let Err(err) = crate::db::save_lab_referral(&db, &referral) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
    }
    if let Err(err) = crate::db::update_session_status(
        &db,
        &session_id,
        &SessionStatus::DERIVADO_LAB,
        5,
        Some(RecommendedRoute::Level5LabReferral),
    ) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
    }
    if let Err(err) = crate::db::append_audit_logs(
        &db,
        vec![AuditLogEntry {
            id: None,
            session_id: session_id.clone(),
            timestamp: referral.escalated_at.clone(),
            level: 5,
            operation: "LAB_REFERRAL_CUSTODY".to_string(),
            target_device: device.display_name.clone(),
            offset_lba: 0,
            length_bytes: 0,
            status: AuditStatus::Warn,
            detail: format!(
                "Derivación Nivel 5 registrada (Ticket {} -> {}). Motivo: {}",
                referral.ticket_code, referral.target_lab, referral.reason
            ),
        }],
    ) {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message);
    }

    match crate::db::get_session_detail(&db, &session_id) {
        Ok(Some(updated)) => json_response(
            StatusCode::CREATED,
            serde_json::to_value(&updated).unwrap_or_default(),
        ),
        Ok(None) => api_error(StatusCode::NOT_FOUND, "Sesión no encontrada."),
        Err(err) => api_error(StatusCode::INTERNAL_SERVER_ERROR, &err.message),
    }
}

// ---------------------------------------------------------------------------
// Servidor estático + arranque (firma conservada — la llama main.rs)
// ---------------------------------------------------------------------------

async fn fallback_static(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    if let Some(file) = DIST.get_file(path) {
        let mime = crate::util::mime_for_ext(
            std::path::Path::new(file.path())
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or(""),
        );
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, mime)],
            file.contents().to_vec(),
        )
            .into_response();
    }
    // SPA fallback: cualquier ruta no encontrada devuelve index.html.
    if let Some(index) = DIST.get_file("index.html") {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html")],
            index.contents().to_vec(),
        )
            .into_response();
    }
    (StatusCode::NOT_FOUND, "dist no embebido").into_response()
}

/// Datos de arranque del servidor: puerto efímero y token de autenticación.
pub struct ServerInfo {
    pub port: u16,
    pub token: String,
}

/// Arranca el servidor HTTP en 127.0.0.1:<puerto aleatorio> y devuelve el
/// puerto y el token efímero que la WebView debe usar.
pub fn start_background_server() -> ServerInfo {
    // Reconciliación de arranque: antes de aceptar peticiones no puede haber
    // ningún imaging realmente activo, así que un estado `IMAGEN_EN_PROGRESO`
    // es necesariamente obsoleto (la app se cerró a mitad) y se marca CANCELADO.
    if let Ok(db) = crate::db::get_db(None) {
        let _ = crate::db::reconcile_stale_imaging(&db);
    }
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
    // Tokio exige el socket en modo no bloqueante antes de `from_std`; de lo
    // contrario el bucle de `accept` puede bloquear un worker y la webview se
    // queda en blanco sin recibir respuesta.
    std_listener
        .set_nonblocking(true)
        .expect("listener no bloqueante");
    let port = std_listener.local_addr().expect("local addr").port();
    let token = generate_auth_token();
    let state = AppState::shared(token.clone(), port);

    tauri::async_runtime::spawn(async move {
        let listener = match tokio::net::TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Error al iniciar el servidor API: {e}");
                return;
            }
        };
        let app: Router = build_router(state);
        if let Err(e) = axum::serve(listener, app).await {
            eprintln!("Error del servidor API: {e}");
        }
    });

    ServerInfo { port, token }
}

/// Construye el router HTTP completo. Se separa del arranque para poder
/// ejercitarlo en pruebas (autenticación, CSP y rutas) sin abrir un socket
/// real fuera de ellas.
fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route(
            "/api/preferences",
            get(get_preferences).put(put_preferences),
        )
        .route("/api/contract", get(contract_info))
        .route("/api/devices", get(list_devices))
        .route(
            "/api/devices/upload",
            post(upload_device_image).layer(DefaultBodyLimit::max(66 * 1024 * 1024)),
        )
        .route(
            "/api/devices/uploaded/{device_id}",
            delete(delete_uploaded_device),
        )
        .route(
            "/api/sessions",
            get(list_sessions_handler).post(create_session),
        )
        .route(
            "/api/sessions/{id}",
            get(get_session_handler).delete(delete_session_handler),
        )
        .route("/api/sessions/{id}/report", get(session_report))
        .route(
            "/api/sessions/{id}/verify-integrity",
            post(verify_integrity),
        )
        .route(
            "/api/sessions/{id}/cancel-verification",
            post(cancel_verification),
        )
        .route("/api/sessions/{id}/events", get(session_events))
        .route("/api/sessions/{id}/analyze", post(analyze_session))
        .route("/api/sessions/{id}/deep-scan", post(deep_scan))
        .route("/api/sessions/{id}/search", post(search_session))
        .route("/api/sessions/{id}/entropy", get(entropy_map))
        .route("/api/sessions/{id}/cancel", post(cancel_session))
        .route("/api/sessions/{id}/sector", get(read_sector))
        .route("/api/sessions/{id}/recover", post(recover_file))
        .route(
            "/api/sessions/{id}/files/{file_id}/preview",
            get(preview_file),
        )
        .route("/api/sessions/{id}/recover-bundle", post(recover_bundle))
        .route(
            "/api/recovered/{session_id}/{filename}",
            get(download_recovered),
        )
        .route("/api/sessions/{id}/image-fast", post(image_fast))
        .route("/api/sessions/{id}/image-deep", post(image_deep))
        .route(
            "/api/images/{session_id}/{filename}",
            get(download_disk_image),
        )
        .route("/api/sessions/{id}/carve", post(carve))
        .route("/api/sessions/{id}/carve-zip", post(carve_zip))
        .route("/api/carved/{session_id}/{filename}", get(download_carved))
        .route("/api/sessions/{id}/lab-referral", post(lab_referral))
        .fallback(fallback_static)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_local_auth,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Casos verificados contra el paquete `content-disposition` de Node.
    #[test]
    fn content_disposition_matches_express() {
        assert_eq!(
            content_disposition_attachment("plain.txt"),
            "attachment; filename=\"plain.txt\""
        );
        // Latin-1: va directo en `filename`, sin `filename*`.
        assert_eq!(
            content_disposition_attachment("Informe año.txt"),
            "attachment; filename=\"Informe año.txt\""
        );
        assert_eq!(
            content_disposition_attachment("ñandú.txt"),
            "attachment; filename=\"ñandú.txt\""
        );
        // Las comillas se escapan como quoted-pair.
        assert_eq!(
            content_disposition_attachment("Informe año \"x\".txt"),
            "attachment; filename=\"Informe año \\\"x\\\".txt\""
        );
        // No Latin-1: fallback ASCII con '?' + `filename*` UTF-8.
        assert_eq!(
            content_disposition_attachment("emoji 😀.bin"),
            "attachment; filename=\"emoji ??.bin\"; filename*=UTF-8''emoji%20%F0%9F%98%80.bin"
        );
        // Escapes `%XX` literales: se añade `filename*` (con `%` re-codificado).
        assert_eq!(
            content_disposition_attachment("file%20x.txt"),
            "attachment; filename=\"file%20x.txt\"; filename*=UTF-8''file%2520x.txt"
        );
        // Caracteres de control: fallback '?' + percent-encoding.
        assert_eq!(
            content_disposition_attachment("tab\tname.txt"),
            "attachment; filename=\"tab?name.txt\"; filename*=UTF-8''tab%09name.txt"
        );
        // path.basename() de Windows para `\` y `/`.
        assert_eq!(
            content_disposition_attachment("back\\slash.txt"),
            "attachment; filename=\"slash.txt\""
        );
        assert_eq!(
            content_disposition_attachment("a/b.txt"),
            "attachment; filename=\"b.txt\""
        );
    }

    #[test]
    fn header_value_latin1_uses_iso_8859_1_bytes() {
        let value = header_value_latin1("attachment; filename=\"año.txt\"").expect("válido");
        assert!(value.as_bytes().contains(&0xf1));
    }

    #[test]
    fn base_name_strips_directories_for_download_paths() {
        // Las descargas toman solo el nombre base antes de validar con
        // ensure_path_inside_base; documenta que no se acepta un separador.
        assert_eq!(base_name("archivo.bin"), "archivo.bin");
        assert_eq!(base_name("../../etc/passwd"), "passwd");
        assert_eq!(base_name(r"..\..\windows\system32\config"), "config");
        assert_eq!(base_name("dir/sub/archivo.zip"), "archivo.zip");
    }

    #[test]
    fn constant_time_eq_matches_only_identical_strings() {
        assert!(constant_time_eq("abc123", "abc123"));
        assert!(!constant_time_eq("abc123", "abc124"));
        assert!(!constant_time_eq("abc", "abcd"));
        assert!(constant_time_eq("", ""));
    }

    #[test]
    fn extract_auth_token_accepts_header_bearer_and_query() {
        let empty_headers = HeaderMap::new();
        let query_uri = Uri::from_static("/api/sessions?token=from-query");
        assert_eq!(
            extract_token(&empty_headers, &query_uri).as_deref(),
            Some("from-query")
        );

        let mut header_map = HeaderMap::new();
        header_map.insert(AUTH_HEADER, HeaderValue::from_static("from-header"));
        assert_eq!(
            extract_token(&header_map, &Uri::from_static("/api/sessions")).as_deref(),
            Some("from-header")
        );

        let mut bearer_map = HeaderMap::new();
        bearer_map.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer from-bearer"),
        );
        assert_eq!(
            extract_token(&bearer_map, &Uri::from_static("/api/sessions")).as_deref(),
            Some("from-bearer")
        );

        assert!(extract_token(&empty_headers, &Uri::from_static("/api/sessions")).is_none());
    }

    #[test]
    fn authorize_requires_exact_host_origin_and_token() {
        let state = AppState::new("token-123".to_string(), 43210);
        let uri = Uri::from_static("/api/sessions?token=token-123");

        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:43210"));
        assert!(authorize_request(&state, &headers, &uri).is_ok());

        // Origin propio (POST/EventSource) permitido.
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:43210"),
        );
        assert!(authorize_request(&state, &headers, &uri).is_ok());

        // Origin ajeno (DNS rebinding / web remota) rechazado.
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example"),
        );
        assert!(matches!(
            authorize_request(&state, &headers, &uri),
            Err(AuthRejection::Forbidden)
        ));

        // Host incorrecto rechazado.
        headers.insert(header::HOST, HeaderValue::from_static("localhost:43210"));
        headers.remove(header::ORIGIN);
        assert!(matches!(
            authorize_request(&state, &headers, &uri),
            Err(AuthRejection::Forbidden)
        ));

        // Token incorrecto rechazado.
        headers.insert(header::HOST, HeaderValue::from_static("127.0.0.1:43210"));
        let bad_uri = Uri::from_static("/api/sessions?token=otro");
        assert!(matches!(
            authorize_request(&state, &headers, &bad_uri),
            Err(AuthRejection::Unauthorized)
        ));
    }

    #[test]
    fn auth_token_is_256_bits_of_hex() {
        let token = generate_auth_token();
        assert_eq!(token.len(), 64);
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(token, generate_auth_token());
    }

    #[test]
    fn bootstrap_script_embeds_token_origin_and_fetch_wrapper() {
        let script = auth_bootstrap_script("abc123", "http://127.0.0.1:45678");
        assert!(script.contains("var token = \"abc123\";"));
        assert!(script.contains("var origin = \"http://127.0.0.1:45678\";"));
        assert!(script.contains("X-Zainder-Token"));
        assert!(script.contains("__zainderWithToken"));
        // Los nombres reales de las propiedades del objeto window deben
        // sobrevivir a la sustitución; antes se corrompían a `window."..."`,
        // lo que convertía todo el script en un SyntaxError silencioso.
        assert!(script.contains("window.__ZAINDER_TOKEN__ = token;"));
        assert!(script.contains("window.__ZAINDER_ORIGIN__ = origin;"));
        assert!(script.contains("window.__ZAINDER_TOKEN__ === token"));
        assert!(!script.contains("window.\"abc123\""));
        assert!(!script.contains("window.\"http://127.0.0.1:45678\""));
        // La resolución de rutas de API usa el origen inyectado, nunca la URL
        // del documento (que en la inyección inicial puede ser `about:blank`).
        assert!(!script.contains("new URL(value, window.location"));
        assert!(script.contains("new URL(value, origin)"));
        assert!(script.contains("parsed.origin === origin"));
    }

    async fn raw_http(port: u16, request: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("conectar al servidor de prueba");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("enviar petición");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("leer respuesta");
        String::from_utf8_lossy(&buf).to_string()
    }

    /// Prueba de extremo a extremo del middleware real: la API exige token,
    /// valida Host/Origin, sirve estáticos sin token y añade CSP.
    #[tokio::test]
    async fn api_requires_token_and_serves_static_without_it() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener
            .set_nonblocking(true)
            .expect("listener no bloqueante");
        let port = listener.local_addr().expect("addr").port();
        let state = AppState::shared("secret-token".to_string(), port);
        let app = build_router(state);
        let server = tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).expect("from_std");
            axum::serve(listener, app).await.expect("servir");
        });
        let host = format!("127.0.0.1:{port}");

        let unauthorized = raw_http(
            port,
            &format!("GET /api/health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(unauthorized.starts_with("HTTP/1.1 401"), "{unauthorized}");

        let with_header = raw_http(
            port,
            &format!(
                "GET /api/health HTTP/1.1\r\nHost: {host}\r\nX-Zainder-Token: secret-token\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(with_header.starts_with("HTTP/1.1 200"), "{with_header}");
        assert!(
            with_header
                .to_lowercase()
                .contains("content-security-policy"),
            "{with_header}"
        );

        let with_query = raw_http(
            port,
            &format!(
                "GET /api/health?token=secret-token HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(with_query.starts_with("HTTP/1.1 200"), "{with_query}");

        let bad_host = raw_http(
            port,
            "GET /api/health HTTP/1.1\r\nHost: evil.example\r\nX-Zainder-Token: secret-token\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(bad_host.starts_with("HTTP/1.1 403"), "{bad_host}");

        let bad_origin = raw_http(
            port,
            &format!(
                "GET /api/health HTTP/1.1\r\nHost: {host}\r\nOrigin: https://evil.example\r\nX-Zainder-Token: secret-token\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(bad_origin.starts_with("HTTP/1.1 403"), "{bad_origin}");

        // Los estáticos no requieren token: la página debe cargar.
        let index = raw_http(
            port,
            &format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(index.starts_with("HTTP/1.1 200"), "{index}");
        assert!(
            index.to_lowercase().contains("content-security-policy"),
            "{index}"
        );

        server.abort();
    }

    fn preferences_temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("zainder-prefs-{}", crate::util::new_uuid()));
        std::fs::create_dir_all(&dir).expect("crear directorio temporal");
        dir
    }

    #[test]
    fn preferences_round_trip_and_validation() {
        let dir = preferences_temp_dir();
        let path = dir.join("preferences.json");
        let prefs = Preferences {
            locale: Some("en".to_string()),
            accessibility: Some(AccessibilityPreferences {
                theme: Some("dark".to_string()),
                font_scale: Some("xlarge".to_string()),
                dyslexia: Some(true),
                high_contrast: Some(false),
            }),
        };
        crate::util::write_json_atomic(&path, &prefs).expect("escribir preferencias");
        assert_eq!(load_preferences_from(&path), Some(prefs.clone()));

        // Valores fuera del contrato se rechazan aunque el JSON sea válido.
        let bad_locale = Preferences {
            locale: Some("fr".to_string()),
            ..Default::default()
        };
        assert!(bad_locale.normalized().is_none());
        let bad_theme = Preferences {
            accessibility: Some(AccessibilityPreferences {
                theme: Some("sepia".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(bad_theme.normalized().is_none());
        let bad_scale = Preferences {
            accessibility: Some(AccessibilityPreferences {
                font_scale: Some("huge".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(bad_scale.normalized().is_none());

        // Un documento corrupto se ignora (la UI aplica sus valores por defecto).
        std::fs::write(&path, b"no es json").expect("escribir basura");
        assert_eq!(load_preferences_from(&path), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preferences_ignore_oversized_files() {
        let dir = preferences_temp_dir();
        let path = dir.join("preferences.json");
        std::fs::write(&path, vec![b'x'; MAX_PREFERENCES_BYTES + 1]).expect("escribir archivo");
        assert_eq!(load_preferences_from(&path), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

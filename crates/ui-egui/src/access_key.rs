//! Access key verification gate for PDF Master.
//!
//! Security properties:
//! - No Supabase `service_role` key is ever embedded in or read by the desktop app.
//! - Plain-text access keys are never persisted locally; only the server-verified
//!   `key_id` + `key_hash` + device binding + HMAC-SHA256 integrity tag are saved
//!   in the macOS Keychain (with an owner-only file fallback on non-macOS systems).
//! - Verification is performed strictly through the configured Supabase Edge Function.
//! - While locked, the main PDF application UI, menus, shortcuts and document views
//!   are completely inaccessible.

use std::sync::mpsc::{self, Receiver};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[cfg(not(target_arch = "wasm32"))]
use hmac::{Hmac, KeyInit, Mac};
#[cfg(not(target_arch = "wasm32"))]
use sha2::{Digest, Sha256};

#[cfg(target_os = "macos")]
const KEYCHAIN_SERVICE: &str = "com.pdfmaster.activation";
#[cfg(target_os = "macos")]
const KEYCHAIN_ACCOUNT: &str = "access_key_session";

const ACTIVATION_FILE_NAME: &str = "pdf_master_activation.json";
/// Public Supabase Edge Function endpoint for PDF Master access key verification.
/// Contains no privileged credentials; all database access stays inside the Edge Function.
const DEFAULT_VERIFY_URL: &str = "https://itippwrvsxdxqxhgdtlx.supabase.co/functions/v1/hyper-function";
/// Public Supabase `anon` key (role = "anon", zero direct table access under RLS).
const DEFAULT_SUPABASE_ANON_KEY: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Iml0aXBwd3J2c3hkeHF4aGdkdGx4Iiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTY3MDEwMDAsImV4cCI6MjExMjI3NzAwMH0.zGvBseivp-d02oTO6WBjq8Z_ZsIN-SaAotR9SQGY09E";

/// Public endpoint configuration for the Supabase Edge Function.
/// Never holds `service_role` credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessConfig {
    /// Full URL of the `verify-access-key` Supabase Edge Function.
    pub verify_url: Option<String>,
    /// Optional public Supabase `anon` key (only needed if JWT verification is enabled on the function).
    pub anon_key: Option<String>,
}

impl AccessConfig {
    /// Reads runtime environment variables first, falling back to compile-time `option_env!`,
    /// and finally the public default Edge Function endpoint and `anon` key.
    pub fn from_env() -> Self {
        let verify_url = std::env::var("PDF_MASTER_VERIFY_URL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| option_env!("PDF_MASTER_VERIFY_URL").filter(|v| !v.trim().is_empty()).map(str::to_owned))
            .or_else(|| Some(DEFAULT_VERIFY_URL.to_owned()));
        let anon_key = std::env::var("PDF_MASTER_SUPABASE_ANON_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| option_env!("PDF_MASTER_SUPABASE_ANON_KEY").filter(|v| !v.trim().is_empty()).map(str::to_owned))
            .or_else(|| Some(DEFAULT_SUPABASE_ANON_KEY.to_owned()));
        Self { verify_url, anon_key }
    }
}

/// Device metadata sent to the verification Edge Function for activation tracking.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub device_id: String,
    pub device_name: String,
    pub os: String,
    pub arch: String,
    pub app_version: String,
}

impl DeviceInfo {
    pub fn current() -> Self {
        let device_name = current_hostname();
        let os = std::env::consts::OS.to_owned();
        let arch = std::env::consts::ARCH.to_owned();
        let app_version = pdfcraft_engine::build_info::version().to_owned();
        let raw_hw = hardware_fingerprint(&device_name, &os, &arch);
        let device_id = sha256_hex(format!("pdf-master-device:{raw_hw}").as_bytes());
        Self { device_id, device_name, os, arch, app_version }
    }
}

/// Locally persisted activation record. Never contains the plain-text access key.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActivationRecord {
    pub key_id: String,
    pub key_hash: String,
    pub device_id: String,
    pub expires_at: Option<String>,
    pub verified_at: String,
    pub mac: String,
}

impl ActivationRecord {
    pub fn create(key_id: String, key_hash: String, device_id: String, expires_at: Option<String>, verified_at: String) -> Self {
        let mut record = Self { key_id, key_hash, device_id, expires_at, verified_at, mac: String::new() };
        record.mac = record.compute_mac();
        record
    }

    fn mac_payload(&self) -> String {
        format!("v1|{}|{}|{}|{}|{}", self.key_id, self.key_hash, self.device_id, self.expires_at.as_deref().unwrap_or(""), self.verified_at)
    }

    fn compute_mac(&self) -> String {
        let key_material = sha256_hex(format!("pdf-master-local-mac-v1:{}", self.device_id).as_bytes());
        hmac_sha256_hex(key_material.as_bytes(), self.mac_payload().as_bytes())
    }

    /// Validates integrity, device binding, and local expiration timestamp.
    pub fn is_locally_valid(&self, current_device_id: &str, now: DateTime<Utc>) -> Result<(), VerifyRejection> {
        if self.device_id != current_device_id {
            return Err(VerifyRejection::Invalid("Saved activation does not match this device. Please re-enter your access key.".to_owned()));
        }
        let expected_mac = self.compute_mac();
        if !constant_time_eq(self.mac.as_bytes(), expected_mac.as_bytes()) {
            return Err(VerifyRejection::Invalid("Saved activation could not be verified. Please re-enter your access key.".to_owned()));
        }
        if let Some(exp) = &self.expires_at {
            match DateTime::parse_from_rfc3339(exp) {
                Ok(parsed) if parsed.with_timezone(&Utc) <= now => {
                    return Err(VerifyRejection::Expired("This access key has expired.".to_owned()));
                }
                Err(_) => {
                    return Err(VerifyRejection::Invalid("Saved activation has an invalid expiration date.".to_owned()));
                }
                Ok(_) => {}
            }
        }
        Ok(())
    }
}

/// Rejection categories returned by the verification backend or local checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyRejection {
    Invalid(String),
    Expired(String),
    Revoked(String),
    Inactive(String),
    DeviceLimit(String),
    Network(String),
    Misconfigured(String),
}

impl VerifyRejection {
    pub fn message(&self) -> &str {
        match self {
            Self::Invalid(m)
            | Self::Expired(m)
            | Self::Revoked(m)
            | Self::Inactive(m)
            | Self::DeviceLimit(m)
            | Self::Network(m)
            | Self::Misconfigured(m) => m,
        }
    }

    /// Whether this rejection is an authoritative server refusal that must revoke a cached session.
    pub fn revokes_cached_session(&self) -> bool {
        matches!(self, Self::Invalid(_) | Self::Expired(_) | Self::Revoked(_) | Self::Inactive(_) | Self::DeviceLimit(_))
    }
}

/// Outcome of a remote verification call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyOutcome {
    Valid(ActivationRecord),
    Rejected(VerifyRejection),
}

/// Persistence abstraction so tests can inject an in-memory store.
pub trait ActivationStore: Send + Sync {
    fn load(&self) -> Option<ActivationRecord>;
    fn save(&self, record: &ActivationRecord) -> Result<(), String>;
    fn clear(&self);
}

/// Production store: macOS Keychain with owner-only file fallback.
pub struct SystemActivationStore;

impl ActivationStore for SystemActivationStore {
    fn load(&self) -> Option<ActivationRecord> {
        #[cfg(target_os = "macos")]
        if let Ok(bytes) = security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
            && let Ok(record) = serde_json::from_slice::<ActivationRecord>(&bytes)
        {
            return Some(record);
        }
        load_activation_file()
    }

    fn save(&self, record: &ActivationRecord) -> Result<(), String> {
        let bytes = serde_json::to_vec(record).map_err(|e| format!("failed to serialize activation record: {e}"))?;
        #[cfg(target_os = "macos")]
        {
            if security_framework::passwords::set_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT, &bytes).is_ok() {
                // Remove any legacy fallback file once stored safely in Keychain.
                clear_activation_file();
                return Ok(());
            }
        }
        save_activation_file(&bytes)
    }

    fn clear(&self) {
        #[cfg(target_os = "macos")]
        {
            let _ = security_framework::passwords::delete_generic_password(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT);
        }
        clear_activation_file();
    }
}

#[derive(Serialize)]
struct VerifyKeyPayload<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    access_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_hash: Option<&'a str>,
    device: &'a DeviceInfo,
}

#[derive(Deserialize)]
struct VerifyResponseBody {
    valid: bool,
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
    key_id: Option<String>,
    key_hash: Option<String>,
    expires_at: Option<String>,
    verified_at: Option<String>,
}

/// Sends a verification request to the Supabase Edge Function.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_remote_key(config: &AccessConfig, access_key: &str, device: &DeviceInfo) -> VerifyOutcome {
    let trimmed = access_key.trim();
    if trimmed.is_empty() {
        return VerifyOutcome::Rejected(VerifyRejection::Invalid("Please enter an access key.".to_owned()));
    }
    let payload = VerifyKeyPayload { access_key: Some(trimmed), key_id: None, key_hash: None, device };
    send_verify_request(config, &payload, device)
}

/// Silently re-verifies a locally cached activation using `key_id` + `key_hash` + `device_id`.
#[cfg(not(target_arch = "wasm32"))]
pub fn reverify_remote_record(config: &AccessConfig, record: &ActivationRecord, device: &DeviceInfo) -> VerifyOutcome {
    let payload = VerifyKeyPayload { access_key: None, key_id: Some(record.key_id.as_str()), key_hash: Some(record.key_hash.as_str()), device };
    send_verify_request(config, &payload, device)
}

#[cfg(not(target_arch = "wasm32"))]
fn send_verify_request(config: &AccessConfig, payload: &VerifyKeyPayload<'_>, device: &DeviceInfo) -> VerifyOutcome {
    let Some(url) = config.verify_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) else {
        return VerifyOutcome::Rejected(VerifyRejection::Misconfigured(
            "Access key verification server is not configured (set PDF_MASTER_VERIFY_URL).".to_owned(),
        ));
    };

    let body_json = match serde_json::to_string(payload) {
        Ok(s) => s,
        Err(e) => return VerifyOutcome::Rejected(VerifyRejection::Network(format!("Could not prepare request: {e}"))),
    };

    let agent =
        ureq::Agent::config_builder().timeout_global(Some(std::time::Duration::from_secs(15))).http_status_as_error(false).build().new_agent();

    let mut req = agent.post(url).header("Content-Type", "application/json");
    if let Some(anon) = config.anon_key.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
        req = req.header("apikey", anon).header("Authorization", &format!("Bearer {anon}"));
    }

    let mut response = match req.send(&body_json) {
        Ok(resp) => resp,
        Err(err) => {
            return VerifyOutcome::Rejected(VerifyRejection::Network(format!(
                "Could not reach the verification server. Check your internet connection and try again ({err})."
            )));
        }
    };

    let status_code = response.status().as_u16();
    let raw_body = match response.body_mut().read_to_string() {
        Ok(text) => text,
        Err(err) => {
            return VerifyOutcome::Rejected(VerifyRejection::Network(format!("Could not read verification response ({err}).")));
        }
    };

    let parsed: VerifyResponseBody = match serde_json::from_str(&raw_body) {
        Ok(v) => v,
        Err(_) => {
            return VerifyOutcome::Rejected(VerifyRejection::Network(format!("Unexpected response from verification server (HTTP {status_code}).")));
        }
    };

    if status_code == 200 && parsed.valid {
        let (Some(key_id), Some(key_hash)) = (parsed.key_id, parsed.key_hash) else {
            return VerifyOutcome::Rejected(VerifyRejection::Network("Verification server returned an incomplete response.".to_owned()));
        };
        let verified_at = parsed.verified_at.unwrap_or_else(|| Utc::now().to_rfc3339());
        let record = ActivationRecord::create(key_id, key_hash, device.device_id.clone(), parsed.expires_at, verified_at);
        return VerifyOutcome::Valid(record);
    }

    let message = if parsed.message.trim().is_empty() { default_message_for_code(&parsed.code).to_owned() } else { parsed.message };

    let rejection = match parsed.code.as_str() {
        "expired" => VerifyRejection::Expired(message),
        "revoked" => VerifyRejection::Revoked(message),
        "inactive" => VerifyRejection::Inactive(message),
        "device_limit" => VerifyRejection::DeviceLimit(message),
        "invalid" | "bad_request" => VerifyRejection::Invalid(message),
        "server_misconfigured" => VerifyRejection::Misconfigured(message),
        _ => VerifyRejection::Network(message),
    };
    VerifyOutcome::Rejected(rejection)
}

fn default_message_for_code(code: &str) -> &'static str {
    match code {
        "expired" => "This access key has expired.",
        "revoked" => "This access key has been revoked.",
        "inactive" => "This access key is currently deactivated.",
        "device_limit" => "This access key has reached its maximum number of activated devices.",
        "invalid" => "Invalid access key. Please check your key and try again.",
        _ => "Access key verification failed. Please try again.",
    }
}

enum GateState {
    Locked {
        key_input: String,
        error: Option<String>,
        verifying: bool,
        rx: Option<Receiver<VerifyOutcome>>,
    },
    Unlocked {
        #[allow(dead_code)]
        record: ActivationRecord,
        recheck_rx: Option<Receiver<VerifyOutcome>>,
    },
}

/// Application-wide access gate held by `PdfCraftApp`.
pub struct AccessGate {
    config: AccessConfig,
    device: DeviceInfo,
    store: Box<dyn ActivationStore>,
    state: GateState,
    focus_requested: bool,
}

impl Drop for AccessGate {
    fn drop(&mut self) {
        if let GateState::Locked { key_input, .. } = &mut self.state {
            key_input.zeroize();
        }
    }
}

impl AccessGate {
    /// Production initializer: checks Keychain / secure storage; stays locked unless a valid
    /// activation record is present, and triggers a silent background re-check when online.
    pub fn initialize() -> Self {
        Self::with_dependencies(AccessConfig::from_env(), DeviceInfo::current(), Box::new(SystemActivationStore))
    }

    /// Initializes the gate with custom config, device info, and storage (used in tests).
    pub fn with_dependencies(config: AccessConfig, device: DeviceInfo, store: Box<dyn ActivationStore>) -> Self {
        if let Some(record) = store.load() {
            match record.is_locally_valid(&device.device_id, Utc::now()) {
                Ok(()) => {
                    let recheck_rx = spawn_recheck(&config, &record, &device);
                    return Self { config, device, store, state: GateState::Unlocked { record, recheck_rx }, focus_requested: false };
                }
                Err(rejection) => {
                    store.clear();
                    return Self {
                        config,
                        device,
                        store,
                        state: GateState::Locked {
                            key_input: String::new(),
                            error: Some(rejection.message().to_owned()),
                            verifying: false,
                            rx: None,
                        },
                        focus_requested: true,
                    };
                }
            }
        }
        Self {
            config,
            device,
            store,
            state: GateState::Locked { key_input: String::new(), error: None, verifying: false, rx: None },
            focus_requested: true,
        }
    }

    /// Unlocked gate strictly for existing unit tests of unrelated PDF features.
    #[cfg(test)]
    pub(crate) fn unlocked_for_tests() -> Self {
        let device = DeviceInfo {
            device_id: "test-device-id-0000000000000000".to_owned(),
            device_name: "test-host".to_owned(),
            os: "macos".to_owned(),
            arch: "aarch64".to_owned(),
            app_version: "0.0.0".to_owned(),
        };
        let record = ActivationRecord::create(
            "00000000-0000-0000-0000-000000000000".to_owned(),
            "0".repeat(64),
            device.device_id.clone(),
            None,
            Utc::now().to_rfc3339(),
        );
        Self {
            config: AccessConfig { verify_url: None, anon_key: None },
            device,
            store: Box::new(MemoryActivationStore::default()),
            state: GateState::Unlocked { record, recheck_rx: None },
            focus_requested: false,
        }
    }

    /// Returns `true` when the user has not yet activated PDF Master with a valid access key.
    pub fn is_locked(&self) -> bool {
        matches!(self.state, GateState::Locked { .. })
    }

    /// Polls any in-flight verification or background re-verification thread.
    pub fn poll(&mut self) {
        match &mut self.state {
            GateState::Locked { key_input, error, verifying, rx } => {
                let outcome = rx.as_ref().and_then(|r| r.try_recv().ok());
                if let Some(outcome) = outcome {
                    *verifying = false;
                    *rx = None;
                    match outcome {
                        VerifyOutcome::Valid(record) => {
                            if let Err(save_err) = self.store.save(&record) {
                                log::warn!("could not persist activation record: {save_err}");
                            }
                            key_input.zeroize();
                            self.state = GateState::Unlocked { record, recheck_rx: None };
                        }
                        VerifyOutcome::Rejected(rejection) => {
                            *error = Some(rejection.message().to_owned());
                        }
                    }
                }
            }
            GateState::Unlocked { record, recheck_rx } => {
                let outcome = recheck_rx.as_ref().and_then(|r| r.try_recv().ok());
                if let Some(outcome) = outcome {
                    *recheck_rx = None;
                    match outcome {
                        VerifyOutcome::Valid(updated) => {
                            let _ = self.store.save(&updated);
                            *record = updated;
                        }
                        VerifyOutcome::Rejected(rejection) if rejection.revokes_cached_session() => {
                            self.store.clear();
                            self.focus_requested = true;
                            self.state = GateState::Locked {
                                key_input: String::new(),
                                error: Some(rejection.message().to_owned()),
                                verifying: false,
                                rx: None,
                            };
                        }
                        VerifyOutcome::Rejected(_) => {
                            // Offline or transient error: keep existing locally-valid activation.
                        }
                    }
                }
            }
        }
    }

    /// Starts an asynchronous verification request for the currently entered key.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn submit_current_key(&mut self, ctx: &egui::Context) {
        let GateState::Locked { key_input, error, verifying, rx } = &mut self.state else {
            return;
        };
        if *verifying {
            return;
        }
        let candidate = key_input.trim().to_owned();
        if candidate.is_empty() {
            *error = Some("Please enter an access key.".to_owned());
            return;
        }
        *error = None;
        *verifying = true;

        let (tx, receiver) = mpsc::channel();
        *rx = Some(receiver);

        let config = self.config.clone();
        let device = self.device.clone();
        let wake_ctx = ctx.clone();
        std::thread::spawn(move || {
            let outcome = verify_remote_key(&config, &candidate, &device);
            let _ = tx.send(outcome);
            wake_ctx.request_repaint();
        });
    }

    /// Draws the full-window Access Key verification screen when locked.
    /// Returns `true` if the user clicked Quit.
    pub fn show_screen(&mut self, ui: &mut egui::Ui) -> bool {
        let mut quit_requested = false;
        let mut submit_requested = false;
        let ctx = ui.ctx().clone();

        let GateState::Locked { key_input, error, verifying, .. } = &mut self.state else {
            return false;
        };

        let visuals = ui.visuals().clone();
        let panel_fill = visuals.panel_fill;
        let card_fill = visuals.window_fill;
        let stroke = visuals.widgets.noninteractive.bg_stroke;

        egui::CentralPanel::default().frame(egui::Frame::new().fill(panel_fill).inner_margin(egui::Margin::same(24))).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                let available_h = ui.available_height();
                let top_space = ((available_h - 320.0) * 0.4).max(24.0);
                ui.add_space(top_space);

                egui::Frame::new()
                    .fill(card_fill)
                    .stroke(stroke)
                    .corner_radius(egui::CornerRadius::same(10))
                    .inner_margin(egui::Margin::same(28))
                    .show(ui, |ui| {
                        ui.set_width(420.0_f32.min(ui.available_width()));
                        ui.with_layout(egui::Layout::top_down(egui::Align::LEFT), |ui| {
                            ui.heading("PDF Master");
                            ui.add_space(4.0);
                            ui.label("Enter your access key to activate and open PDF Master.");
                            ui.add_space(16.0);

                            ui.label("Access Key");
                            ui.add_space(4.0);
                            let edit = egui::TextEdit::singleline(key_input)
                                .hint_text("BOSS-XXXX-XXXX-XXXX-XXXX")
                                .desired_width(f32::INFINITY)
                                .interactive(!*verifying);
                            let response = ui.add(edit);
                            if self.focus_requested {
                                response.request_focus();
                                self.focus_requested = false;
                            }
                            if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                submit_requested = true;
                            }

                            if let Some(err_msg) = error.as_deref() {
                                ui.add_space(10.0);
                                egui::Frame::new()
                                    .fill(visuals.error_fg_color.gamma_multiply(0.12))
                                    .stroke(egui::Stroke::new(1.0, visuals.error_fg_color))
                                    .corner_radius(egui::CornerRadius::same(6))
                                    .inner_margin(egui::Margin::same(10))
                                    .show(ui, |ui| {
                                        ui.colored_label(visuals.error_fg_color, err_msg);
                                    });
                            }

                            ui.add_space(18.0);
                            ui.horizontal(|ui| {
                                let can_submit = !*verifying && !key_input.trim().is_empty();
                                let btn_label = if *verifying { "Verifying…" } else { "Verify" };
                                if ui.add_enabled(can_submit, egui::Button::new(btn_label)).clicked() {
                                    submit_requested = true;
                                }
                                if *verifying {
                                    ui.add_space(6.0);
                                    ui.spinner();
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.button("Quit").clicked() {
                                        quit_requested = true;
                                    }
                                });
                            });
                        });
                    });
            });
        });

        #[cfg(not(target_arch = "wasm32"))]
        if submit_requested {
            self.submit_current_key(&ctx);
        }
        quit_requested
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn spawn_recheck(config: &AccessConfig, record: &ActivationRecord, device: &DeviceInfo) -> Option<Receiver<VerifyOutcome>> {
    config.verify_url.as_deref().map(str::trim).filter(|u| !u.is_empty())?;
    let (tx, rx) = mpsc::channel();
    let config = config.clone();
    let record = record.clone();
    let device = device.clone();
    std::thread::spawn(move || {
        let outcome = reverify_remote_record(&config, &record, &device);
        let _ = tx.send(outcome);
    });
    Some(rx)
}

#[cfg(target_arch = "wasm32")]
fn spawn_recheck(_config: &AccessConfig, _record: &ActivationRecord, _device: &DeviceInfo) -> Option<Receiver<VerifyOutcome>> {
    None
}

fn activation_file_path() -> Option<std::path::PathBuf> {
    crate::settings::resolution().dir.as_ref().map(|d| d.join(ACTIVATION_FILE_NAME))
}

fn load_activation_file() -> Option<ActivationRecord> {
    let path = activation_file_path()?;
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn save_activation_file(bytes: &[u8]) -> Result<(), String> {
    let Some(path) = activation_file_path() else {
        return Err("no settings directory available".to_owned());
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create settings dir: {e}"))?;
    }
    std::fs::write(&path, bytes).map_err(|e| format!("write activation file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn clear_activation_file() {
    if let Some(path) = activation_file_path() {
        let _ = std::fs::remove_file(path);
    }
}

fn current_hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME"))
        && !h.trim().is_empty()
    {
        return h.trim().to_owned();
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Ok(out) = std::process::Command::new("hostname").output()
        && out.status.success()
        && let Ok(text) = String::from_utf8(out.stdout)
    {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    "unknown-device".to_owned()
}

fn hardware_fingerprint(hostname: &str, os: &str, arch: &str) -> String {
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("ioreg").args(["-rd1", "-c", "IOPlatformExpertDevice"]).output()
        && out.status.success()
        && let Ok(text) = String::from_utf8(out.stdout)
    {
        for line in text.lines() {
            if line.contains("IOPlatformUUID")
                && let Some(uuid) = line.split('"').nth(3)
                && !uuid.trim().is_empty()
            {
                return uuid.trim().to_owned();
            }
        }
    }
    let user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or_default();
    format!("{hostname}:{user}:{os}:{arch}")
}

#[cfg(not(target_arch = "wasm32"))]
fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_encode(&hasher.finalize())
}

#[cfg(target_arch = "wasm32")]
fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(bytes)
}

#[cfg(not(target_arch = "wasm32"))]
fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    match <Hmac<Sha256> as KeyInit>::new_from_slice(key) {
        Ok(mut mac) => {
            mac.update(data);
            hex_encode(&mac.finalize().into_bytes())
        }
        Err(_) => String::new(),
    }
}

#[cfg(target_arch = "wasm32")]
fn hmac_sha256_hex(_key: &[u8], data: &[u8]) -> String {
    hex_encode(data)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct MemoryActivationStore {
    slot: std::sync::Mutex<Option<ActivationRecord>>,
}

#[cfg(test)]
impl MemoryActivationStore {
    fn with_record(record: ActivationRecord) -> Self {
        Self { slot: std::sync::Mutex::new(Some(record)) }
    }
}

#[cfg(test)]
impl ActivationStore for MemoryActivationStore {
    fn load(&self) -> Option<ActivationRecord> {
        self.slot.lock().ok().and_then(|g| g.clone())
    }

    fn save(&self, record: &ActivationRecord) -> Result<(), String> {
        if let Ok(mut guard) = self.slot.lock() {
            *guard = Some(record.clone());
        }
        Ok(())
    }

    fn clear(&self) {
        if let Ok(mut guard) = self.slot.lock() {
            *guard = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn test_device() -> DeviceInfo {
        DeviceInfo {
            device_id: "device-test-1234567890abcdef".to_owned(),
            device_name: "MacBook-Air-M4".to_owned(),
            os: "macos".to_owned(),
            arch: "aarch64".to_owned(),
            app_version: "0.23.1".to_owned(),
        }
    }

    /// Spawns a single-request local HTTP server simulating the Supabase Edge Function.
    fn spawn_mock_edge_function(status: u16, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").ok();
        let Some(listener) = listener else {
            return String::new();
        };
        let addr = listener.local_addr().map(|a| a.to_string()).unwrap_or_default();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        format!("http://{addr}/functions/v1/verify-access-key")
    }

    #[test]
    fn valid_key_unlocks_and_produces_signed_record() {
        let url = spawn_mock_edge_function(
            200,
            r#"{"valid":true,"code":"active","key_id":"11111111-1111-1111-1111-111111111111","key_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","status":"active","expires_at":"2099-01-01T00:00:00Z","verified_at":"2026-12-07T00:00:00Z"}"#,
        );
        let config = AccessConfig { verify_url: Some(url), anon_key: None };
        let device = test_device();
        let outcome = verify_remote_key(&config, "PDFM-TEST-1234-5678-ABCD", &device);
        match outcome {
            VerifyOutcome::Valid(record) => {
                assert_eq!(record.key_id, "11111111-1111-1111-1111-111111111111");
                assert!(record.is_locally_valid(&device.device_id, Utc::now()).is_ok());
            }
            VerifyOutcome::Rejected(err) => assert!(false, "expected valid key, got {err:?}"),
        }
    }

    #[test]
    fn invalid_key_returns_clear_invalid_error() {
        let url =
            spawn_mock_edge_function(401, r#"{"valid":false,"code":"invalid","message":"Invalid access key. Please check your key and try again."}"#);
        let config = AccessConfig { verify_url: Some(url), anon_key: None };
        let outcome = verify_remote_key(&config, "PDFM-WRONG-KEY", &test_device());
        assert!(matches!(outcome, VerifyOutcome::Rejected(VerifyRejection::Invalid(_))));
    }

    #[test]
    fn expired_key_returns_clear_expired_error() {
        let url = spawn_mock_edge_function(403, r#"{"valid":false,"code":"expired","message":"This access key has expired."}"#);
        let config = AccessConfig { verify_url: Some(url), anon_key: None };
        let outcome = verify_remote_key(&config, "PDFM-EXPIRED-KEY", &test_device());
        assert!(matches!(outcome, VerifyOutcome::Rejected(VerifyRejection::Expired(_))));
    }

    #[test]
    fn revoked_key_returns_clear_revoked_error() {
        let url = spawn_mock_edge_function(403, r#"{"valid":false,"code":"revoked","message":"This access key has been revoked."}"#);
        let config = AccessConfig { verify_url: Some(url), anon_key: None };
        let outcome = verify_remote_key(&config, "PDFM-REVOKED-KEY", &test_device());
        assert!(matches!(outcome, VerifyOutcome::Rejected(VerifyRejection::Revoked(_))));
    }

    #[test]
    fn inactive_key_returns_clear_inactive_error() {
        let url = spawn_mock_edge_function(403, r#"{"valid":false,"code":"inactive","message":"This access key is currently deactivated."}"#);
        let config = AccessConfig { verify_url: Some(url), anon_key: None };
        let outcome = verify_remote_key(&config, "PDFM-INACTIVE-KEY", &test_device());
        assert!(matches!(outcome, VerifyOutcome::Rejected(VerifyRejection::Inactive(_))));
    }

    #[test]
    fn tampered_or_expired_cached_activation_keeps_gate_locked() {
        let device = test_device();
        let mut tampered = ActivationRecord::create(
            "key-1".to_owned(),
            "b".repeat(64),
            device.device_id.clone(),
            Some("2099-01-01T00:00:00Z".to_owned()),
            Utc::now().to_rfc3339(),
        );
        tampered.key_id = "key-tampered".to_owned();
        let gate = AccessGate::with_dependencies(
            AccessConfig { verify_url: None, anon_key: None },
            device.clone(),
            Box::new(MemoryActivationStore::with_record(tampered)),
        );
        assert!(gate.is_locked(), "tampered record must not unlock app");

        let expired = ActivationRecord::create(
            "key-2".to_owned(),
            "c".repeat(64),
            device.device_id.clone(),
            Some("2020-01-01T00:00:00Z".to_owned()),
            Utc::now().to_rfc3339(),
        );
        let gate_expired = AccessGate::with_dependencies(
            AccessConfig { verify_url: None, anon_key: None },
            device,
            Box::new(MemoryActivationStore::with_record(expired)),
        );
        assert!(gate_expired.is_locked(), "expired cached record must keep app locked");
    }

    #[test]
    fn valid_cached_activation_unlocks_without_reentering_key() {
        let device = test_device();
        let valid = ActivationRecord::create(
            "key-valid".to_owned(),
            "d".repeat(64),
            device.device_id.clone(),
            Some("2099-01-01T00:00:00Z".to_owned()),
            Utc::now().to_rfc3339(),
        );
        let gate = AccessGate::with_dependencies(
            AccessConfig { verify_url: None, anon_key: None },
            device,
            Box::new(MemoryActivationStore::with_record(valid)),
        );
        assert!(!gate.is_locked(), "valid cached record should unlock without re-entering key");
    }

    #[test]
    fn background_recheck_relocks_app_when_key_is_revoked() {
        let device = test_device();
        let valid = ActivationRecord::create(
            "key-revoked-later".to_owned(),
            "e".repeat(64),
            device.device_id.clone(),
            Some("2099-01-01T00:00:00Z".to_owned()),
            Utc::now().to_rfc3339(),
        );
        let url = spawn_mock_edge_function(403, r#"{"valid":false,"code":"revoked","message":"This access key has been revoked."}"#);
        let mut gate = AccessGate::with_dependencies(
            AccessConfig { verify_url: Some(url), anon_key: None },
            device,
            Box::new(MemoryActivationStore::with_record(valid)),
        );
        // Initially unlocked from cached record while background re-check runs.
        assert!(!gate.is_locked());
        for _ in 0..50 {
            gate.poll();
            if gate.is_locked() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(gate.is_locked(), "revoked key must relock the application after background recheck");
        assert!(gate.store.load().is_none(), "cached activation must be cleared on revocation");
    }
}

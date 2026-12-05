use crate::config::Settings;
use crate::elevation::{self, QuarantineAdminAction};
use crate::history::{EventKind, SecurityEvent};
use crate::ipc::{
    DetectionVerdictView, IpcClient, QuarantineRecordView, RpcErrorCode, ScanFindingView,
    ScanPhaseView, ScanProgressView, ScanRequestKind, ServiceScanJob, BLOCK_ACCEPTED_TOKEN,
};
use crate::quarantine::IsolationState;
use chrono::{DateTime, Local, Utc};
use eframe::egui::{self, Align, Color32, FontFamily, FontId, Layout, RichText, Stroke};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;

const BG: Color32 = Color32::BLACK;
const BAR: Color32 = Color32::from_rgb(17, 17, 17);
const RULE: Color32 = Color32::from_rgb(46, 46, 46);
const QUIET_OUTLINE: Color32 = Color32::from_rgb(78, 78, 78);
const TEXT: Color32 = Color32::WHITE;
const MUTED: Color32 = Color32::from_rgb(140, 140, 140);
const SIGNAL: Color32 = Color32::from_rgb(255, 255, 0);
const ALARM: Color32 = Color32::from_rgb(255, 64, 64);
const OK: Color32 = TEXT;
const ATTENTION: Color32 = SIGNAL;
const PENDING: Color32 = MUTED;
const PROTECTED: Color32 = SIGNAL;
const PAUSED: Color32 = TEXT;

const REGULAR_FONT: &str = "jetbrains-mono";
const BOLD_FONT: &str = "jetbrains-mono-bold";
const TRACKING: f32 = -0.06;

const MEASURE: f32 = 860.0;
const TIME_COLUMN: f32 = 72.0;

const ACTIVITY_LIMIT: usize = 500;
const REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const SETTINGS_SAVE_DEBOUNCE: Duration = Duration::from_millis(650);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionStatus {
    Starting,
    Active,
    Paused,
    Degraded(String),
    Unavailable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverStatus {
    Checking,
    Connected,
    Disconnected(String),
    NotRequired,
    NotInstalled,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildTrustStatus {
    Checking,
    AuthenticodeVerified { publisher: String },
    UnsignedDevelopmentBuild,
    VerificationFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificationStatus {
    NotEvaluated,
    EvaluationInProgress,
    IndependentlyCertified { authority: String },
}

#[derive(Debug, Clone)]
pub enum DefinitionStatus {
    BuiltInOnly {
        version: String,
    },
    Updating {
        current_version: Option<String>,
    },
    Current {
        version: String,
        expires_at: DateTime<Utc>,
    },
    Stale {
        version: String,
        expired_at: DateTime<Utc>,
    },
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionTestStatus {
    Idle,
    Requested,
    Running,
    Passed(String),
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct UiRuntimeState {
    pub protection: ProtectionStatus,
    pub driver: DriverStatus,
    pub tier: crate::readiness::ProtectionTier,
    pub build_trust: BuildTrustStatus,
    pub certification: CertificationStatus,
    pub definitions: DefinitionStatus,
    pub protection_test: ProtectionTestStatus,
    pub realtime_scanned_files: u64,
    pub realtime_blocked_files: u64,
    pub last_realtime_path: Option<PathBuf>,
    pub desired_real_time_protection: bool,
    pub update_check_requested: bool,
    pub engine_version: String,
    pub freshclam_version: Option<String>,
    pub notification_agent_seen_at: Option<DateTime<Utc>>,
    pub attention: Option<String>,
    pub readiness: Option<crate::readiness::ReadinessState>,
}

impl Default for UiRuntimeState {
    fn default() -> Self {
        Self {
            protection: ProtectionStatus::Starting,
            driver: DriverStatus::Checking,
            tier: crate::readiness::ProtectionTier::default(),
            build_trust: BuildTrustStatus::Checking,
            certification: CertificationStatus::NotEvaluated,
            definitions: DefinitionStatus::BuiltInOnly {
                version: "embedded".to_owned(),
            },
            protection_test: ProtectionTestStatus::Idle,
            realtime_scanned_files: 0,
            realtime_blocked_files: 0,
            last_realtime_path: None,
            desired_real_time_protection: true,
            update_check_requested: false,
            engine_version: crate::product_version(),
            freshclam_version: None,
            notification_agent_seen_at: None,
            attention: None,
            readiness: None,
        }
    }
}

pub type SharedUiState = Arc<Mutex<UiRuntimeState>>;

pub fn new_shared_ui_state() -> SharedUiState {
    Arc::new(Mutex::new(UiRuntimeState::default()))
}

pub fn take_protection_test_request(state: &SharedUiState) -> bool {
    let Ok(mut state) = state.lock() else {
        return false;
    };
    if state.protection_test == ProtectionTestStatus::Requested {
        state.protection_test = ProtectionTestStatus::Running;
        true
    } else {
        false
    }
}

pub fn complete_protection_test(state: &SharedUiState, result: Result<String, String>) {
    if let Ok(mut state) = state.lock() {
        state.protection_test = match result {
            Ok(detail) => ProtectionTestStatus::Passed(detail),
            Err(error) => ProtectionTestStatus::Failed(error),
        };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Dashboard,
    Scan,
    Quarantine,
    Activity,
    Settings,
}

impl Page {
    fn title(self) -> &'static str {
        match self {
            Self::Dashboard => "status",
            Self::Scan => "scan",
            Self::Quarantine => "quarantine",
            Self::Activity => "activity",
            Self::Settings => "settings",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum NoticeLevel {
    Information,
    Success,
    Warning,
    Error,
}

struct Notice {
    level: NoticeLevel,
    message: String,
    created: Instant,
}

#[derive(Clone)]
enum Confirmation {
    Restore(QuarantineRecordView),
    Delete(QuarantineRecordView),
    ClearActivity,
    Emergency,
}

#[derive(Debug, Clone, Copy)]
enum QuarantineOperation {
    Restore,
    Delete,
}

struct QuarantineOutcome {
    id: Uuid,
    operation: QuarantineOperation,
    result: Result<String, String>,
}

pub struct BlackshardApp {
    runtime: SharedUiState,
    client: IpcClient,
    settings: Settings,
    settings_dirty: bool,
    settings_save_at: Option<Instant>,
    elevated_save_finished: Arc<AtomicBool>,
    last_frame: Option<(Instant, SystemTime)>,
    surface_restore_size: Option<egui::Vec2>,
    turbo_pending: bool,
    turbo_repaint_at: Option<Instant>,
    last_agent_start: Option<Instant>,
    pause_watch_until: Option<Instant>,
    pause_poll_at: Instant,
    page: Page,
    scan_job: Option<ServiceScanJob>,
    last_handled_scan: Option<Uuid>,
    custom_scan_path: String,
    exclusion_input: String,
    quarantine_records: Vec<QuarantineRecordView>,
    activity: Vec<SecurityEvent>,
    persistent_error: Option<String>,
    settings_loaded: bool,
    notice: Option<Notice>,
    confirmation: Option<Confirmation>,
    busy_quarantine: HashSet<Uuid>,
    operation_sender: mpsc::Sender<QuarantineOutcome>,
    operation_receiver: mpsc::Receiver<QuarantineOutcome>,
    refresh_at: Instant,
}

impl BlackshardApp {
    pub fn new(runtime: SharedUiState, client: IpcClient) -> Self {
        let service_down = runtime
            .lock()
            .is_ok_and(|state| matches!(state.protection, ProtectionStatus::Unavailable(_)));
        let loaded = if service_down {
            None
        } else {
            Some(client.get_settings())
        };
        let (settings, load_warning) = match loaded {
            Some(Ok(settings)) => (settings, None),
            None => (
                Settings::default(),
                Some(
                    "settings will load once the protection service is running. until then \
                     you're seeing defaults, and changes can't be saved."
                        .to_owned(),
                ),
            ),
            Some(Err(error)) if error.is_service_unavailable() => (
                Settings::default(),
                Some(
                    "settings will load once the protection service is running. until then \
                     you're seeing defaults, and changes can't be saved."
                        .to_owned(),
                ),
            ),
            Some(Err(error)) => (
                Settings::default(),
                Some(format!(
                    "the protection service could not provide settings, so you're seeing defaults and \
                     changes cannot be saved: {error}"
                )),
            ),
        };
        let settings_loaded = load_warning.is_none();
        if let Ok(mut shared) = runtime.lock() {
            shared.desired_real_time_protection = settings.real_time_protection;
        }

        let (operation_sender, operation_receiver) = mpsc::channel();
        let mut app = Self {
            runtime,
            client,
            settings,
            settings_dirty: false,
            settings_save_at: None,
            elevated_save_finished: Arc::new(AtomicBool::new(false)),
            last_frame: None,
            surface_restore_size: None,
            turbo_pending: false,
            turbo_repaint_at: None,
            last_agent_start: None,
            pause_watch_until: None,
            pause_poll_at: Instant::now(),
            page: Page::Dashboard,
            scan_job: None,
            last_handled_scan: None,
            custom_scan_path: String::new(),
            exclusion_input: String::new(),
            quarantine_records: Vec::new(),
            activity: Vec::new(),
            persistent_error: None,
            settings_loaded,
            notice: load_warning.map(|message| Notice {
                level: NoticeLevel::Warning,
                message,
                created: Instant::now(),
            }),
            confirmation: None,
            busy_quarantine: HashSet::new(),
            operation_sender,
            operation_receiver,
            refresh_at: Instant::now(),
        };
        app.refresh_persistent_views();
        app
    }

    pub fn with_machine_defaults(runtime: SharedUiState) -> Self {
        Self::new(runtime, IpcClient)
    }

    fn runtime_snapshot(&self) -> UiRuntimeState {
        match self.runtime.lock() {
            Ok(state) => state.clone(),
            Err(_) => UiRuntimeState {
                protection: ProtectionStatus::Unavailable(
                    "the runtime health channel is unavailable".to_owned(),
                ),
                driver: DriverStatus::Error("the runtime status lock was poisoned".to_owned()),
                attention: Some(
                    "blackshard cannot verify protection state; restart the application."
                        .to_owned(),
                ),
                ..UiRuntimeState::default()
            },
        }
    }

    fn refresh_persistent_views(&mut self) {
        if matches!(
            self.runtime_snapshot().protection,
            ProtectionStatus::Unavailable(_)
        ) {
            self.persistent_error = None;
            self.refresh_at = Instant::now() + Duration::from_secs(2);
            return;
        }
        if !self.settings_loaded {
            if let Ok(settings) = self.client.get_settings() {
                if let Ok(mut shared) = self.runtime.lock() {
                    shared.desired_real_time_protection = settings.real_time_protection;
                }
                self.settings = settings;
                self.settings_loaded = true;
                self.settings_dirty = false;
                self.settings_save_at = None;
                self.notice = Some(Notice {
                    level: NoticeLevel::Success,
                    message: "connected to the protection service. settings loaded.".to_owned(),
                    created: Instant::now(),
                });
            }
        }
        let mut errors = Vec::new();
        match self.client.list_quarantine() {
            Ok(records) => self.quarantine_records = records,
            Err(error) => errors.push(format!("Could not read quarantine: {error}")),
        }
        match self.client.recent_activity(ACTIVITY_LIMIT) {
            Ok(events) => self.activity = events,
            Err(error) => errors.push(format!("Could not read activity history: {error}")),
        }
        self.persistent_error = if errors.is_empty() {
            None
        } else {
            Some(errors.join(" "))
        };
        self.refresh_at = Instant::now() + REFRESH_INTERVAL;
    }

    fn poll_background_work(&mut self) {
        while let Ok(outcome) = self.operation_receiver.try_recv() {
            self.busy_quarantine.remove(&outcome.id);
            let action = match outcome.operation {
                QuarantineOperation::Restore => "Restore",
                QuarantineOperation::Delete => "Delete",
            };
            self.notice = Some(match outcome.result {
                Ok(detail) => Notice {
                    level: NoticeLevel::Success,
                    message: format!("{action} done. {detail}"),
                    created: Instant::now(),
                },
                Err(error) => Notice {
                    level: NoticeLevel::Error,
                    message: format!("{action} failed: {error}"),
                    created: Instant::now(),
                },
            });
            self.refresh_persistent_views();
        }

        let completed_scan = self.scan_job.as_ref().and_then(|job| {
            let snapshot = job.snapshot();
            (snapshot.is_finished() && self.last_handled_scan != Some(snapshot.id))
                .then_some(snapshot)
        });
        if let Some(snapshot) = completed_scan {
            if let Some(job) = self.scan_job.as_mut() {
                job.join_if_finished();
            }
            self.last_handled_scan = Some(snapshot.id);
            if snapshot.kind == ScanRequestKind::Turbo {
                let removed = snapshot.quarantined_files;
                self.notice = Some(Notice {
                    level: if removed > 0 {
                        NoticeLevel::Success
                    } else {
                        NoticeLevel::Information
                    },
                    message: match removed {
                        0 if snapshot.malicious_files > 0 => format!(
                            "hunt over in {}. found {} threats; see the scan page for what could not be removed.",
                            format_duration(Duration::from_millis(snapshot.elapsed_millis)),
                            snapshot.malicious_files
                        ),
                        0 => format!(
                            "hunt over in {}. nothing found.",
                            format_duration(Duration::from_millis(snapshot.elapsed_millis))
                        ),
                        removed => format!(
                            "hunt over in {}. {removed} {} stopped, removed and cleaned up.",
                            format_duration(Duration::from_millis(snapshot.elapsed_millis)),
                            if removed == 1 { "threat" } else { "threats" }
                        ),
                    } + &repairs_summary(&snapshot.repairs),
                    created: Instant::now(),
                });
                refresh_desktop(
                    snapshot
                        .repairs
                        .iter()
                        .any(|repair| repair.starts_with("Wallpaper")),
                );
            }
            self.refresh_persistent_views();
        }

        if Instant::now() >= self.refresh_at {
            self.refresh_persistent_views();
        }

        if self
            .settings_save_at
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.save_settings();
        }
        self.reload_settings_after_elevation();

        if self
            .notice
            .as_ref()
            .is_some_and(|notice| notice.created.elapsed() > Duration::from_secs(10))
        {
            self.notice = None;
        }
    }

    fn start_scan(&mut self, kind: ScanRequestKind) {
        let already_running = self
            .scan_job
            .as_ref()
            .is_some_and(|job| !job.snapshot().is_finished());
        if already_running {
            self.notice = Some(Notice {
                level: NoticeLevel::Warning,
                message: "already hunting. stop it before starting another scan.".to_owned(),
                created: Instant::now(),
            });
            return;
        }

        self.last_handled_scan = None;
        self.scan_job = match ServiceScanJob::start(self.client.clone(), kind) {
            Ok(job) => Some(job),
            Err(error) => {
                self.notice = Some(Notice {
                    level: NoticeLevel::Error,
                    message: format!("the scan could not start: {error}"),
                    created: Instant::now(),
                });
                return;
            }
        };
        self.page = Page::Scan;
        self.notice = Some(Notice {
            level: NoticeLevel::Information,
            message: "hunting. it keeps going while you look at other pages.".to_owned(),
            created: Instant::now(),
        });
    }

    fn pause_protection(&mut self, minutes: i64) {
        let mut requested = self.settings.clone();
        requested.pause_for(minutes);
        self.notice = Some(match self.client.save_settings(requested.clone()) {
            Ok(_) => {
                self.settings = requested;
                Notice {
                    level: NoticeLevel::Information,
                    message: format!(
                        "protection paused for {minutes} min. turbo ends it sooner and hunts."
                    ),
                    created: Instant::now(),
                }
            }
            Err(error) if error.code == RpcErrorCode::AccessDenied => {
                match elevation::request_save_settings(&requested) {
                    Ok(helper) => {
                        self.watch_elevated_save(helper);
                        self.pause_watch_until = Some(Instant::now() + Duration::from_secs(120));
                        Notice {
                            level: NoticeLevel::Information,
                            message:
                                "approve the windows administrator prompt to pause protection."
                                    .to_owned(),
                            created: Instant::now(),
                        }
                    }
                    Err(error) => Notice {
                        level: NoticeLevel::Error,
                        message: error,
                        created: Instant::now(),
                    },
                }
            }
            Err(error) => Notice {
                level: NoticeLevel::Error,
                message: format!("protection could not be paused: {error}"),
                created: Instant::now(),
            },
        });
    }

    fn follow_pause(&mut self) {
        let watching = self
            .pause_watch_until
            .is_some_and(|until| Instant::now() < until)
            || self.settings.paused_until.is_some();
        if !watching || Instant::now() < self.pause_poll_at {
            return;
        }
        self.pause_poll_at = Instant::now() + Duration::from_secs(1);
        if let Ok(current) = self.client.get_settings() {
            if current.is_paused() {
                self.pause_watch_until = None;
            }
            self.settings.paused_until = current.paused_until;
            self.settings.paused_at = current.paused_at;
            self.settings.real_time_protection = current.real_time_protection;
        }
    }

    fn turbo(&mut self) {
        if let Some(running) = self
            .scan_job
            .as_ref()
            .map(ServiceScanJob::snapshot)
            .filter(|progress| !progress.is_finished())
        {
            if running.kind != ScanRequestKind::Turbo {
                if let Some(job) = self.scan_job.as_ref() {
                    job.cancel();
                }
                self.turbo_pending = true;
                self.notice = Some(Notice {
                    level: NoticeLevel::Information,
                    message: "stopping the running scan to hunt.".to_owned(),
                    created: Instant::now(),
                });
            }
            return;
        }
        self.turbo_pending = false;
        self.start_scan(ScanRequestKind::Turbo);
        let started = self.scan_job.as_ref().is_some_and(|job| {
            let progress = job.snapshot();
            progress.kind == ScanRequestKind::Turbo && !progress.is_finished()
        });
        if !started {
            return;
        }
        self.settings.resume();
        self.settings.paused_at = None;
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.desired_real_time_protection = true;
        }
        self.turbo_repaint_at = Some(Instant::now() + Duration::from_millis(1500));
        self.page = Page::Dashboard;
        self.notice = Some(Notice {
            level: NoticeLevel::Information,
            message: "turbo: protection is on, and blackshard is hunting at full speed.".to_owned(),
            created: Instant::now(),
        });
    }

    fn start_custom_scan(&mut self) {
        let value = self.custom_scan_path.trim().trim_matches('"');
        if value.is_empty() {
            self.notice = Some(Notice {
                level: NoticeLevel::Warning,
                message: "type the path of a file or folder to scan.".to_owned(),
                created: Instant::now(),
            });
            return;
        }
        let path = PathBuf::from(value);
        if !path.exists() {
            self.notice = Some(Notice {
                level: NoticeLevel::Error,
                message: format!("nothing exists at {}", path.display()),
                created: Instant::now(),
            });
            return;
        }
        self.start_scan(ScanRequestKind::Custom {
            roots: vec![path.to_string_lossy().into_owned()],
        });
    }

    fn save_settings(&mut self) {
        self.settings_save_at = None;
        if !self.settings_loaded {
            self.notice = Some(Notice {
                level: NoticeLevel::Warning,
                message: "Settings cannot be saved until they have loaded from the protection \
                          service."
                    .to_owned(),
                created: Instant::now(),
            });
            return;
        }
        match self.client.save_settings(self.settings.clone()) {
            Ok(_) => {
                self.settings_dirty = false;
                if let Ok(mut runtime) = self.runtime.lock() {
                    runtime.desired_real_time_protection = self.settings.real_time_protection;
                }
                self.notice = Some(Notice {
                    level: NoticeLevel::Success,
                    message: "settings saved.".to_owned(),
                    created: Instant::now(),
                });
            }
            Err(error) if error.code == RpcErrorCode::AccessDenied => {
                self.settings_dirty = false;
                self.notice = Some(match elevation::request_save_settings(&self.settings) {
                    Ok(helper) => {
                        self.watch_elevated_save(helper);
                        Notice {
                            level: NoticeLevel::Information,
                            message:
                                "approve the windows administrator prompt to apply these settings."
                                    .to_owned(),
                            created: Instant::now(),
                        }
                    }
                    Err(error) => {
                        self.reload_settings_from_service();
                        Notice {
                            level: NoticeLevel::Error,
                            message: error,
                            created: Instant::now(),
                        }
                    }
                });
            }
            Err(error) => {
                self.notice = Some(Notice {
                    level: NoticeLevel::Error,
                    message: format!("settings could not be saved: {error}"),
                    created: Instant::now(),
                });
            }
        }
    }

    fn watch_elevated_save(&self, helper: elevation::ElevatedHelper) {
        let finished = Arc::clone(&self.elevated_save_finished);
        thread::spawn(move || {
            helper.wait();
            finished.store(true, Ordering::Release);
        });
    }

    fn reload_settings_after_elevation(&mut self) {
        if self.settings_dirty || !self.elevated_save_finished.swap(false, Ordering::AcqRel) {
            return;
        }
        self.reload_settings_from_service();
    }

    fn reload_settings_from_service(&mut self) {
        if let Ok(settings) = self.client.get_settings() {
            if let Ok(mut runtime) = self.runtime.lock() {
                runtime.desired_real_time_protection = settings.real_time_protection;
            }
            self.settings = settings;
            self.settings_loaded = true;
        }
    }

    fn repair_surface_after_a_freeze(&mut self, ctx: &egui::Context) {
        if let Some(size) = self.surface_restore_size.take() {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
        }
        let now = (Instant::now(), SystemTime::now());
        let Some((then, then_wall)) = self.last_frame.replace(now) else {
            return;
        };
        let wall_gap = match now.1.duration_since(then_wall) {
            Ok(gap) => gap.as_secs_f64(),
            Err(backwards) => -backwards.duration().as_secs_f64(),
        };
        if !machine_was_frozen((now.0 - then).as_secs_f64(), wall_gap) {
            return;
        }
        let viewport = ctx.input(|input| input.viewport().clone());
        if viewport.maximized == Some(true) || viewport.fullscreen == Some(true) {
            return;
        }
        if let Some(rect) = viewport.inner_rect {
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(
                rect.size() + egui::vec2(1.0, 0.0),
            ));
            self.surface_restore_size = Some(rect.size());
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    fn queue_settings_save(&mut self) {
        self.settings_dirty = true;
        self.settings_save_at = Some(Instant::now() + SETTINGS_SAVE_DEBOUNCE);
        if let Ok(mut runtime) = self.runtime.lock() {
            runtime.desired_real_time_protection = self.settings.real_time_protection;
        }
    }

    fn begin_quarantine_operation(&mut self, operation: QuarantineOperation, id: Uuid) {
        if !self.busy_quarantine.insert(id) {
            return;
        }
        let client = self.client.clone();
        let sender = self.operation_sender.clone();
        thread::spawn(move || {
            let result = match operation {
                QuarantineOperation::Restore => client.restore_quarantine(id),
                QuarantineOperation::Delete => client.delete_quarantine(id),
            }
            .or_else(|error| {
                if error.code != RpcErrorCode::AccessDenied {
                    return Err(error.to_string());
                }
                let action = match operation {
                    QuarantineOperation::Restore => QuarantineAdminAction::Restore,
                    QuarantineOperation::Delete => QuarantineAdminAction::Delete,
                };
                elevation::request_quarantine_action(action, id).map(|()| {
                    "Approve the Windows administrator prompt; the list will refresh automatically."
                        .to_owned()
                })
            })
            .map_err(|error| error.to_string());
            let _ = sender.send(QuarantineOutcome {
                id,
                operation,
                result,
            });
        });
    }

    pub fn apply_theme(ctx: &egui::Context) {
        install_fonts(ctx);
        let mut visuals = egui::Visuals::dark();
        visuals.override_text_color = Some(TEXT);
        visuals.panel_fill = BG;
        visuals.window_fill = BG;
        visuals.window_stroke = Stroke::new(1.0_f32, TEXT);
        visuals.window_corner_radius = egui::CornerRadius::ZERO;
        visuals.window_shadow = egui::Shadow::NONE;
        visuals.popup_shadow = egui::Shadow::NONE;
        visuals.menu_corner_radius = egui::CornerRadius::ZERO;
        visuals.extreme_bg_color = BAR;
        visuals.faint_bg_color = BAR;
        visuals.code_bg_color = BAR;
        visuals.selection.bg_fill = SIGNAL.gamma_multiply(0.35);
        visuals.selection.stroke = Stroke::new(1.0_f32, SIGNAL);
        visuals.hyperlink_color = SIGNAL;
        visuals.warn_fg_color = SIGNAL;
        visuals.error_fg_color = ALARM;
        visuals.text_cursor.stroke = Stroke::new(2.0_f32, SIGNAL);
        let widgets = &mut visuals.widgets;
        for (state, fill, stroke, foreground) in [
            (&mut widgets.noninteractive, BG, RULE, TEXT),
            (&mut widgets.inactive, BG, MUTED, TEXT),
            (&mut widgets.hovered, BAR, TEXT, TEXT),
            (&mut widgets.active, BAR, SIGNAL, SIGNAL),
            (&mut widgets.open, BAR, SIGNAL, TEXT),
        ] {
            state.bg_fill = fill;
            state.weak_bg_fill = fill;
            state.bg_stroke = Stroke::new(1.0_f32, stroke);
            state.fg_stroke = Stroke::new(1.0_f32, foreground);
            state.corner_radius = egui::CornerRadius::ZERO;
            state.expansion = 0.0;
        }

        ctx.all_styles_mut(|style| {
            use egui::TextStyle;
            style.visuals = visuals.clone();
            style.visuals.indent_has_left_vline = false;
            style.spacing.item_spacing = egui::vec2(8.0, 8.0);
            style.spacing.button_padding = egui::vec2(12.0, 6.0);
            style.spacing.interact_size.y = 30.0;
            style.spacing.indent = 26.0;
            style.text_styles = [
                (
                    TextStyle::Small,
                    FontId::new(12.0, FontFamily::Proportional),
                ),
                (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
                (
                    TextStyle::Button,
                    FontId::new(14.0, FontFamily::Proportional),
                ),
                (
                    TextStyle::Monospace,
                    FontId::new(13.0, FontFamily::Monospace),
                ),
                (TextStyle::Heading, FontId::new(28.0, bold_family())),
            ]
            .into();
        });
    }

    fn render_top_bar(&mut self, ui: &mut egui::Ui, runtime: &UiRuntimeState) {
        let show_name = ui.available_width() >= 780.0;
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().button_padding = egui::vec2(8.0, 4.0);
            ui.spacing_mut().item_spacing.x = 14.0;
            shard_mark(ui, 26.0, TEXT);
            if show_name {
                ui.add_space(2.0);
                ui.label(display("blackshard", 17.0));
            }
            ui.add_space(20.0);
            for page in [
                Page::Dashboard,
                Page::Scan,
                Page::Quarantine,
                Page::Activity,
                Page::Settings,
            ] {
                let selected = self.page == page;
                let response = ui
                    .add(
                        egui::Button::new(
                            RichText::new(page.title())
                                .size(15.0)
                                .extra_letter_spacing(15.0 * TRACKING)
                                .color(if selected { SIGNAL } else { TEXT }),
                        )
                        .frame(false),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if response.has_focus() {
                    ui.painter().hline(
                        response.rect.x_range(),
                        response.rect.bottom(),
                        Stroke::new(1.0_f32, SIGNAL),
                    );
                }
                if response.clicked() {
                    self.page = page;
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (label, color) = compact_health(runtime);
                status_mark(ui, &label, color);
            });
        });
    }

    fn keep_notification_agent_running(&mut self, runtime: &UiRuntimeState) {
        const RESTART_INTERVAL: Duration = Duration::from_secs(60);
        let service_answering = matches!(
            runtime.protection,
            ProtectionStatus::Active | ProtectionStatus::Paused | ProtectionStatus::Degraded(_)
        );
        if !self.settings_loaded
            || !self.settings.notify_on_detection
            || !service_answering
            || notification_agent_running(runtime.notification_agent_seen_at, Utc::now())
            || self
                .last_agent_start
                .is_some_and(|started| started.elapsed() < RESTART_INTERVAL)
        {
            return;
        }
        self.last_agent_start = Some(Instant::now());
        if let Err(error) = start_notification_agent() {
            log::warn!("Could not start the notification helper: {error}");
        }
    }

    fn render_notice(&mut self, ui: &mut egui::Ui) {
        let Some(notice) = &self.notice else {
            return;
        };
        let color = match notice.level {
            NoticeLevel::Information | NoticeLevel::Success => TEXT,
            NoticeLevel::Warning => ATTENTION,
            NoticeLevel::Error => ALARM,
        };
        let message = notice.message.clone();
        banner(ui, color, &message);
    }

    fn render_dashboard(&mut self, ui: &mut egui::Ui, runtime: &UiRuntimeState) {
        let hunt = self
            .scan_job
            .as_ref()
            .map(ServiceScanJob::snapshot)
            .filter(|progress| !progress.is_finished());
        let (health, detail, color) = match &hunt {
            Some(progress) => ("hunting".to_owned(), hunt_detail(progress), SIGNAL),
            None => overall_health(runtime),
        };
        let turbo_running = hunt
            .as_ref()
            .is_some_and(|progress| progress.kind == ScanRequestKind::Turbo);
        let time = ui.input(|input| input.time);
        if hunt.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(40));
        }
        let test_available = matches!(runtime.protection, ProtectionStatus::Active)
            && matches!(
                runtime.driver,
                DriverStatus::Connected | DriverStatus::NotRequired
            );
        let test_busy = matches!(
            runtime.protection_test,
            ProtectionTestStatus::Requested | ProtectionTestStatus::Running
        );

        let mut turbo_requested = false;
        ui.horizontal_top(|ui| {
            let mark = if hunt.is_some() {
                hunting_shard(ui, 64.0, color, time)
            } else {
                shard_mark(ui, 64.0, color)
            };
            if mark.triple_clicked() {
                turbo_requested = true;
            }
            ui.add_space(18.0);
            ui.vertical(|ui| {
                if hunt.is_some() {
                    hunting_label(ui, &health, 30.0, color, time);
                } else {
                    ui.label(display(&health, 30.0).color(color));
                }
                if !detail.is_empty() {
                    ui.add_space(2.0);
                    ui.add(egui::Label::new(RichText::new(&detail).color(MUTED)).wrap());
                }
                if let Some(attention) = runtime
                    .attention
                    .as_ref()
                    .filter(|attention| !detail.contains(attention.as_str()))
                {
                    ui.add(egui::Label::new(RichText::new(attention).color(ATTENTION)).wrap());
                }
            });
        });
        if turbo_requested {
            self.turbo();
        }

        ui.add_space(22.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 30.0;
            fact(
                ui,
                runtime.realtime_scanned_files,
                "files checked as they opened",
                TEXT,
            );
            let blocked = runtime.realtime_blocked_files;
            fact(
                ui,
                blocked,
                if blocked == 1 {
                    "threat blocked"
                } else {
                    "threats blocked"
                },
                if blocked > 0 { ALARM } else { TEXT },
            );
            fact(
                ui,
                self.quarantine_records.len() as u64,
                "in quarantine",
                TEXT,
            );
        });

        let mut scan_request = None;
        let mut open_scan_page = false;
        section(ui, |ui| {
            section_title(ui, "scan", "");
            ui.horizontal_wrapped(|ui| {
                if action_button(ui, "quick scan", TEXT, true).clicked() {
                    scan_request = Some(ScanRequestKind::Quick);
                }
                if action_button(ui, "full scan", TEXT, true).clicked() {
                    scan_request = Some(ScanRequestKind::Full);
                }
                if action_button(ui, "a file or folder", TEXT, true).clicked() {
                    open_scan_page = true;
                }
            });
        });
        if let Some(kind) = scan_request {
            self.start_scan(kind);
        }
        if open_scan_page {
            self.page = Page::Scan;
        }

        let mut pause_minutes = None;
        let mut resume_requested = false;
        section(ui, |ui| {
            section_title(ui, "protection", "");
            health_row(
                ui,
                "real-time engine",
                protection_label(&runtime.protection),
            );
            health_row(ui, "kernel filter", driver_label(&runtime.driver));
            health_row(
                ui,
                "clamav signatures",
                clamav_label(runtime.freshclam_version.as_deref()),
            );
            health_row(
                ui,
                "blackshard rules",
                definition_label(&runtime.definitions),
            );
            health_row(
                ui,
                "pop-up warnings",
                notification_label(
                    self.settings.notify_on_detection,
                    runtime.notification_agent_seen_at,
                    Utc::now(),
                ),
            );
            ui.add_space(10.0);

            if let Some(until) = self
                .settings
                .paused_until
                .filter(|_| self.settings.is_paused())
            {
                let seconds = (until - Utc::now()).num_seconds().max(0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "paused. back on by itself in {}:{:02}",
                            seconds / 60,
                            seconds % 60
                        ))
                        .color(PAUSED),
                    );
                    if action_button(ui, "resume and hunt now", ALARM, !turbo_running).clicked() {
                        resume_requested = true;
                    }
                });
            } else if self.settings.real_time_protection && self.settings_loaded {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("pause for").color(MUTED));
                    for minutes in [1, 5, 15] {
                        if action_button(ui, &format!("{minutes} min"), TEXT, !turbo_running)
                            .clicked()
                        {
                            pause_minutes = Some(minutes);
                        }
                    }
                });
            }

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let test = ui
                    .add_enabled(
                        test_available && !test_busy,
                        egui::Button::new(
                            RichText::new("run the harmless protection test")
                                .italics()
                                .color(SIGNAL),
                        )
                        .frame(false),
                    )
                    .on_hover_text("Checks detection and blocking end to end with a harmless file")
                    .on_hover_cursor(egui::CursorIcon::PointingHand);
                if test.has_focus() {
                    ui.painter().hline(
                        test.rect.x_range(),
                        test.rect.bottom(),
                        Stroke::new(1.0_f32, SIGNAL),
                    );
                }
                if test.clicked() {
                    if let Ok(mut state) = self.runtime.lock() {
                        state.protection_test = ProtectionTestStatus::Requested;
                    }
                }
                if test_busy {
                    ui.spinner();
                }
                let (test_status, test_color) = match &runtime.protection_test {
                    ProtectionTestStatus::Idle if !test_available => {
                        ("available once protection is active".to_owned(), MUTED)
                    }
                    ProtectionTestStatus::Idle => (String::new(), MUTED),
                    ProtectionTestStatus::Requested => ("queued".to_owned(), MUTED),
                    ProtectionTestStatus::Running => {
                        ("testing the protection path".to_owned(), MUTED)
                    }
                    ProtectionTestStatus::Passed(detail) => (format!("passed. {detail}"), OK),
                    ProtectionTestStatus::Failed(error) => (format!("failed. {error}"), ALARM),
                };
                ui.add(
                    egui::Label::new(RichText::new(test_status).size(12.0).color(test_color))
                        .wrap(),
                );
            });
        });
        if let Some(minutes) = pause_minutes {
            self.pause_protection(minutes);
        }
        if resume_requested {
            self.turbo();
        }

        let mut show_all_activity = false;
        section(ui, |ui| {
            section_title(ui, "recent activity", "");
            if self.activity.is_empty() {
                empty_state(ui, "nothing yet.");
            } else {
                activity_list(ui, self.activity.iter().take(5));
                if self.activity.len() > 5 {
                    ui.add_space(4.0);
                    show_all_activity = action_button(ui, "all activity", TEXT, true).clicked();
                }
            }
        });
        if show_all_activity {
            self.page = Page::Activity;
        }
    }

    fn render_scan(&mut self, ui: &mut egui::Ui) {
        page_heading(ui, "scan", "");

        let running = self
            .scan_job
            .as_ref()
            .is_some_and(|job| !job.snapshot().is_finished());
        let mut requested = None;
        section(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (label, kind, color) in [
                    ("quick scan", ScanRequestKind::Quick, TEXT),
                    ("full scan", ScanRequestKind::Full, TEXT),
                    ("emergency scan", ScanRequestKind::Turbo, ALARM),
                ] {
                    if action_button(ui, label, color, !running).clicked() {
                        requested = Some(kind);
                    }
                }
            });
            ui.add_space(18.0);
            ui.label("or one file or folder");
            ui.horizontal(|ui| {
                ui.add_sized(
                    [(ui.available_width() - 100.0).max(160.0), 30.0],
                    egui::TextEdit::singleline(&mut self.custom_scan_path)
                        .hint_text(r"C:\Users\you\Downloads\sample.exe")
                        .vertical_align(Align::Center),
                );
                if action_button(ui, "scan it", TEXT, !running).clicked() {
                    requested = Some(ScanRequestKind::Custom { roots: Vec::new() });
                }
            });
        });
        if let Some(kind) = requested {
            if matches!(kind, ScanRequestKind::Custom { .. }) {
                self.start_custom_scan();
            } else if kind == ScanRequestKind::Turbo {
                self.confirmation = Some(Confirmation::Emergency);
            } else {
                self.start_scan(kind);
            }
        }

        let snapshot = self.scan_job.as_ref().map(ServiceScanJob::snapshot);
        let mut cancel_requested = false;
        section(ui, |ui| {
            let Some(progress) = snapshot.as_ref() else {
                section_title(ui, "progress", "");
                empty_state(ui, "no scans yet.");
                return;
            };

            let (phase, phase_color) = scan_phase_label(progress.phase);
            ui.horizontal(|ui| {
                ui.label(display(progress.kind.display_name().to_lowercase(), 20.0));
                status_mark(ui, phase, phase_color);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format_duration(Duration::from_millis(
                            progress.elapsed_millis,
                        )))
                        .color(MUTED),
                    );
                });
            });
            ui.add_space(8.0);

            let fraction = if progress.discovered_files > 0 {
                (progress.scanned_files as f32 / progress.discovered_files as f32).clamp(0.0, 1.0)
            } else {
                0.0
            };
            ui.add(
                egui::ProgressBar::new(fraction)
                    .desired_width(ui.available_width())
                    .desired_height(6.0)
                    .corner_radius(egui::CornerRadius::ZERO)
                    .fill(SIGNAL),
            );
            ui.label(
                RichText::new(format!(
                    "{} of {} files",
                    group_digits(progress.scanned_files),
                    group_digits(progress.discovered_files)
                ))
                .color(TEXT),
            );
            if let Some(path) = &progress.current_path {
                ui.add(egui::Label::new(RichText::new(path).size(12.0).color(MUTED)).truncate());
            }
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                metric(ui, "clean", progress.clean_files, TEXT);
                metric(ui, "suspicious", progress.suspicious_files, ATTENTION);
                metric(ui, "malicious", progress.malicious_files, ALARM);
                metric(ui, "quarantined", progress.quarantined_files, TEXT);
                metric(ui, "unreadable", progress.errors, MUTED);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !progress.is_finished()
                        && action_button(ui, "stop scan", ALARM, true).clicked()
                    {
                        cancel_requested = true;
                    }
                });
            });
            if let Some(failure) = &progress.failure {
                ui.add_space(6.0);
                ui.colored_label(ALARM, failure);
            }
        });
        if cancel_requested {
            if let Some(job) = &self.scan_job {
                job.cancel();
            }
        }

        if let Some(progress) = snapshot {
            if !progress.findings.is_empty() {
                section(ui, |ui| {
                    section_title(ui, "findings", "newest first");
                    for finding in progress.findings.iter().rev() {
                        finding_row(ui, finding);
                    }
                });
            }
        }
    }

    fn render_quarantine(&mut self, ui: &mut egui::Ui) {
        page_heading(
            ui,
            "quarantine",
            "isolated files are encrypted here and cannot run. restore only what you trust.",
        );
        ui.horizontal(|ui| {
            if action_button(ui, "refresh", TEXT, true).clicked() {
                self.refresh_persistent_views();
            }
            ui.label(
                RichText::new(format!(
                    "{} {}",
                    self.quarantine_records.len(),
                    if self.quarantine_records.len() == 1 {
                        "file"
                    } else {
                        "files"
                    }
                ))
                .color(MUTED),
            );
        });

        if self.quarantine_records.is_empty() {
            section(ui, |ui| empty_state(ui, "nothing in quarantine."));
            return;
        }

        let mut confirmation = None;
        for record in &self.quarantine_records {
            let busy = self.busy_quarantine.contains(&record.id);
            section(ui, |ui| {
                ui.horizontal_top(|ui| {
                    let text_width = (ui.available_width() - 200.0).max(160.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(text_width, 0.0),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.label(bold(&record.threat_name).color(ALARM));
                            ui.add(egui::Label::new(&record.original_path).truncate())
                                .on_hover_text(&record.original_path);
                            ui.label(
                                RichText::new(format!(
                                    "isolated {}, {}, risk {}",
                                    record
                                        .quarantined_at
                                        .with_timezone(&Local)
                                        .format("%Y-%m-%d %H:%M"),
                                    format_bytes(record.size),
                                    record.risk_score
                                ))
                                .size(12.0)
                                .color(MUTED),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("sha-256 {}", record.sha256))
                                        .size(12.0)
                                        .color(MUTED),
                                )
                                .truncate(),
                            );
                            if record.state == IsolationState::SourceStillPresent {
                                status_mark(ui, "the original file is still on disk", ALARM);
                            }
                        },
                    );
                    ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                        if action_button(ui, "delete", ALARM, !busy).clicked() {
                            confirmation = Some(Confirmation::Delete(record.clone()));
                        }
                        if action_button(ui, "restore", TEXT, !busy).clicked() {
                            confirmation = Some(Confirmation::Restore(record.clone()));
                        }
                        if busy {
                            ui.spinner();
                        }
                    });
                });
            });
        }
        if confirmation.is_some() {
            self.confirmation = confirmation;
        }
    }

    fn render_activity(&mut self, ui: &mut egui::Ui) {
        page_heading(ui, "activity", "");
        ui.horizontal(|ui| {
            if action_button(ui, "refresh", TEXT, true).clicked() {
                self.refresh_persistent_views();
            }
            if action_button(ui, "clear history", ALARM, !self.activity.is_empty()).clicked() {
                self.confirmation = Some(Confirmation::ClearActivity);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let count = self.activity.len();
                ui.label(
                    RichText::new(format!(
                        "{} {}",
                        group_digits(count as u64),
                        if count == 1 { "event" } else { "events" }
                    ))
                    .color(MUTED),
                );
            });
        });
        section(ui, |ui| {
            if self.activity.is_empty() {
                empty_state(ui, "nothing yet.");
            } else {
                activity_list(ui, &self.activity);
            }
        });
    }

    fn render_settings(&mut self, ui: &mut egui::Ui, runtime: &UiRuntimeState) {
        page_heading(ui, "settings", "");
        let mut changed = false;
        let mut update_requested = false;

        section(ui, |ui| {
            section_title(ui, "protection", "");
            changed |= ui
                .checkbox(
                    &mut self.settings.real_time_protection,
                    "check files as they are opened and run",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.settings.detect_pua,
                    "also catch adware and other unwanted programs (flags some legitimate software)",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.settings.automatic_quarantine,
                    "move confirmed malware to quarantine automatically",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.settings.ransomware_protection,
                    "watch for programs encrypting your documents",
                )
                .changed();
            ui.add_enabled_ui(self.settings.ransomware_protection, |ui| {
                ui.indent("ransomware_options", |ui| {
                    changed |= ui
                        .checkbox(
                            &mut self.settings.ransomware_block_mode,
                            "stop them and quarantine unsigned ones",
                        )
                        .changed();
                    changed |= ui
                        .checkbox(
                            &mut self.settings.rollback_documents,
                            "keep copies of documents to undo ransomware",
                        )
                        .changed();
                });
            });
            changed |= ui
                .checkbox(
                    &mut self.settings.notify_on_detection,
                    "show a windows notification when a threat is stopped",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.settings.scan_archives,
                    "look inside zip and office files",
                )
                .changed();
            changed |= ui
                .checkbox(
                    &mut self.settings.scan_network_drives,
                    "include network drives in full scans",
                )
                .changed();
        });

        section(ui, |ui| {
            section_title(ui, "performance", "");
            changed |= ui
                .checkbox(
                    &mut self.settings.low_resource_mode,
                    "low-resource mode (recommended)",
                )
                .changed();
            ui.horizontal(|ui| {
                ui.label("scan workers");
                changed |= ui
                    .add(
                        egui::DragValue::new(&mut self.settings.worker_count)
                            .range(1..=16)
                            .speed(1),
                    )
                    .changed();
            });
            ui.horizontal(|ui| {
                ui.label("skip files larger than");
                changed |= ui
                    .add(
                        egui::DragValue::new(&mut self.settings.max_file_size_mb)
                            .range(1..=4_096)
                            .suffix(" MiB"),
                    )
                    .changed();
            });
        });

        section(ui, |ui| {
            section_title(ui, "updates", "");
            ui.horizontal(|ui| {
                ui.label("check every");
                changed |= ui
                    .add(
                        egui::DragValue::new(&mut self.settings.definition_update_interval_hours)
                            .range(1..=24)
                            .suffix(" hours"),
                    )
                    .changed();
                if action_button(ui, "check now", TEXT, true).clicked() {
                    update_requested = true;
                }
            });
            health_row(
                ui,
                "clamav signatures",
                clamav_label(runtime.freshclam_version.as_deref()),
            );
            health_row(
                ui,
                "blackshard rules",
                definition_label(&runtime.definitions),
            );
        });

        section(ui, |ui| {
            section_title(ui, "exclusions", "");
            if self.settings.exclusions_withheld {
                ui.label(
                    RichText::new("only administrators can see this list.")
                        .size(13.0)
                        .color(MUTED),
                );
                ui.add_space(6.0);
            }
            ui.horizontal(|ui| {
                ui.add_sized(
                    [(ui.available_width() - 80.0).max(160.0), 30.0],
                    egui::TextEdit::singleline(&mut self.exclusion_input)
                        .hint_text(r"C:\trusted\path")
                        .vertical_align(Align::Center),
                );
                if action_button(ui, "add", TEXT, true).clicked() {
                    let value = self.exclusion_input.trim().trim_matches('"');
                    if !value.is_empty() {
                        self.settings.add_exclusion(PathBuf::from(value));
                        self.exclusion_input.clear();
                        changed = true;
                    }
                }
            });
            let mut remove_index = None;
            for (index, exclusion) in self.settings.exclusions.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if action_button(ui, "remove", ALARM, true).clicked() {
                            remove_index = Some(index);
                        }
                        let path = exclusion.display().to_string();
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                            ui.add(egui::Label::new(&path).truncate())
                                .on_hover_text(&path);
                        });
                    });
                });
            }
            if let Some(index) = remove_index {
                self.settings.exclusions.remove(index);
                changed = true;
            }
        });

        section(ui, |ui| {
            section_title(ui, "about this build", "");
            health_row(ui, "version", (runtime.engine_version.clone(), TEXT));
            health_row(ui, "package", trust_label(&runtime.build_trust));
            health_row(
                ui,
                "independent testing",
                certification_label(&runtime.certification),
            );
        });

        if changed {
            self.queue_settings_save();
        }
        if update_requested {
            if let Ok(mut shared) = self.runtime.lock() {
                shared.update_check_requested = true;
            }
            self.notice = Some(Notice {
                level: NoticeLevel::Information,
                message: "checking for updates. the definitions line will show the result."
                    .to_owned(),
                created: Instant::now(),
            });
        }
    }

    fn render_confirmation(&mut self, ctx: &egui::Context) {
        let Some(confirmation) = self.confirmation.clone() else {
            return;
        };
        let (title, message, confirm_label, confirm_color) = match &confirmation {
            Confirmation::Restore(record) => (
                "restore this file?",
                format!(
                    "Restore {} to {}? The file may still be dangerous and can be isolated again by real-time protection.",
                    record.threat_name,
                    record.original_path
                ),
                "restore",
                ATTENTION,
            ),
            Confirmation::Delete(record) => (
                "delete this file for good?",
                format!(
                    "Permanently delete the quarantined copy of {}? This cannot be undone.",
                    record.original_path
                ),
                "delete permanently",
                ALARM,
            ),
            Confirmation::Emergency => (
                "start an emergency scan?",
                "Real-time protection is turned on, then every local drive is checked at full speed. Anything convicted is stopped, removed and cleaned up after. Your computer will be slower until it finishes."
                    .to_owned(),
                "start emergency scan",
                ALARM,
            ),
            Confirmation::ClearActivity => (
                "clear activity history?",
                "Delete the local activity history? This does not change quarantine or protection settings."
                    .to_owned(),
                "clear history",
                ALARM,
            ),
        };

        let mut accepted = false;
        let mut cancelled = false;
        egui::Window::new(title)
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .fixed_size(egui::vec2(480.0, 0.0))
            .frame(
                egui::Frame::NONE
                    .fill(BG)
                    .stroke(Stroke::new(1.0_f32, TEXT))
                    .inner_margin(egui::Margin::same(24)),
            )
            .show(ctx, |ui| {
                ui.label(display(title, 22.0));
                ui.add_space(8.0);
                ui.label(message);
                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    if action_button(ui, confirm_label, confirm_color, true).clicked() {
                        accepted = true;
                    }
                    if action_button(ui, "cancel", TEXT, true).clicked()
                        || ui.input(|input| input.key_pressed(egui::Key::Escape))
                    {
                        cancelled = true;
                    }
                });
            });

        if accepted {
            match confirmation {
                Confirmation::Restore(record) => {
                    self.begin_quarantine_operation(QuarantineOperation::Restore, record.id)
                }
                Confirmation::Delete(record) => {
                    self.begin_quarantine_operation(QuarantineOperation::Delete, record.id)
                }
                Confirmation::Emergency => self.turbo(),
                Confirmation::ClearActivity => match self.client.clear_activity() {
                    Ok(_) => {
                        self.activity.clear();
                        self.notice = Some(Notice {
                            level: NoticeLevel::Success,
                            message: "activity history cleared.".to_owned(),
                            created: Instant::now(),
                        });
                    }
                    Err(error) if error.code == RpcErrorCode::AccessDenied => {
                        self.notice = Some(match elevation::request_clear_activity() {
                            Ok(()) => Notice {
                                level: NoticeLevel::Information,
                                message: "approve the windows administrator prompt to clear the activity history.".to_owned(),
                                created: Instant::now(),
                            },
                            Err(error) => Notice {
                                level: NoticeLevel::Error,
                                message: format!("administrator approval could not be requested: {error}"),
                                created: Instant::now(),
                            },
                        });
                    }
                    Err(error) => {
                        self.notice = Some(Notice {
                            level: NoticeLevel::Error,
                            message: format!("activity history could not be cleared: {error}"),
                            created: Instant::now(),
                        });
                    }
                },
            }
            self.confirmation = None;
        } else if cancelled {
            self.confirmation = None;
        }
    }
}

impl Drop for BlackshardApp {
    fn drop(&mut self) {
        if self.settings_dirty {
            let _ = self.client.save_settings(self.settings.clone());
        }
    }
}

impl eframe::App for BlackshardApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();
        self.repair_surface_after_a_freeze(ctx);
        self.poll_background_work();
        let runtime = self.runtime_snapshot();

        if should_show_loading_screen(&runtime) {
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(BG))
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space((ui.available_height() / 2.0 - 110.0).max(0.0));
                        shard_mark(ui, 120.0, TEXT);
                        ui.add_space(22.0);
                        let status_text = match &runtime.readiness {
                            Some(crate::readiness::ReadinessState::LoadingSettings) => {
                                "loading settings"
                            }
                            Some(
                                crate::readiness::ReadinessState::LoadingDefinitions
                                | crate::readiness::ReadinessState::LoadingFreshClam,
                            ) => "loading definitions",
                            Some(crate::readiness::ReadinessState::StartingDetectionWorkers) => {
                                "starting detection"
                            }
                            Some(crate::readiness::ReadinessState::ConnectingDriver) => {
                                "connecting to the kernel filter"
                            }
                            Some(crate::readiness::ReadinessState::ValidatingProtocol) => {
                                "checking the protection channel"
                            }
                            _ => "starting blackshard",
                        };
                        ui.label(
                            RichText::new(status_text)
                                .italics()
                                .size(17.0)
                                .color(SIGNAL),
                        );
                    });
                });
            ctx.request_repaint_after(Duration::from_millis(150));
            return;
        }

        start_global_turbo_hotkey(ctx);
        self.keep_notification_agent_running(&runtime);
        if ctx.input(|input| {
            input.modifiers.ctrl && input.modifiers.shift && input.key_pressed(egui::Key::T)
        }) || GLOBAL_TURBO.swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            self.turbo();
        }
        self.follow_pause();
        let scan_running = self
            .scan_job
            .as_ref()
            .is_some_and(|job| !job.snapshot().is_finished());
        if self.turbo_pending && !scan_running {
            self.turbo();
        } else if self
            .settings
            .paused_until
            .is_some_and(|until| Utc::now() >= until)
        {
            self.settings.paused_until = None;
            self.turbo();
        }
        if self.settings.paused_until.is_some()
            || self.pause_watch_until.is_some()
            || self.turbo_pending
        {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        if self.turbo_repaint_at.is_some_and(|at| Instant::now() >= at) {
            self.turbo_repaint_at = None;
            refresh_desktop(false);
        } else if self.turbo_repaint_at.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        egui::Panel::top("blackshard_top")
            .exact_size(56.0)
            .frame(
                egui::Frame::NONE
                    .fill(BAR)
                    .inner_margin(egui::Margin::symmetric(24, 0)),
            )
            .show(ui, |ui| self.render_top_bar(ui, &runtime));

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(BG))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(self.page.title())
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let available = ui.available_width();
                        let gutter = if available < 760.0 { 20.0 } else { 32.0 };
                        let width = (available - 2.0 * gutter).clamp(0.0, MEASURE);
                        let margin = ((available - width) / 2.0).max(0.0);
                        ui.horizontal(|ui| {
                            ui.add_space(margin);
                            ui.vertical(|ui| {
                                ui.set_width(width);
                                ui.add_space(28.0);
                                self.render_notice(ui);
                                if let Some(error) = self.persistent_error.clone().filter(|_| {
                                    !matches!(runtime.protection, ProtectionStatus::Unavailable(_))
                                }) {
                                    banner(ui, ALARM, &error);
                                }
                                match self.page {
                                    Page::Dashboard => self.render_dashboard(ui, &runtime),
                                    Page::Scan => self.render_scan(ui),
                                    Page::Quarantine => self.render_quarantine(ui),
                                    Page::Activity => self.render_activity(ui),
                                    Page::Settings => self.render_settings(ui, &runtime),
                                }
                                ui.add_space(32.0);
                            });
                        });
                    });
            });

        self.render_confirmation(ctx);
        let scan_running = self
            .scan_job
            .as_ref()
            .is_some_and(|job| !job.snapshot().is_finished());
        let operation_running = !self.busy_quarantine.is_empty();
        ctx.request_repaint_after(if scan_running || operation_running {
            Duration::from_millis(150)
        } else {
            Duration::from_secs(1)
        });
    }
}

fn machine_was_frozen(frame_gap_seconds: f64, wall_gap_seconds: f64) -> bool {
    frame_gap_seconds > 4.0 || (wall_gap_seconds - frame_gap_seconds).abs() > 0.25
}

fn should_show_loading_screen(runtime: &UiRuntimeState) -> bool {
    use crate::readiness::ReadinessState;
    if let Some(readiness) = &runtime.readiness {
        matches!(
            readiness,
            ReadinessState::Starting
                | ReadinessState::LoadingSettings
                | ReadinessState::LoadingDefinitions
                | ReadinessState::LoadingFreshClam
                | ReadinessState::StartingDetectionWorkers
                | ReadinessState::ConnectingDriver
                | ReadinessState::ValidatingProtocol
        )
    } else {
        matches!(runtime.protection, ProtectionStatus::Starting)
    }
}

fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    for (name, bytes) in [
        (
            REGULAR_FONT,
            include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf").as_slice(),
        ),
        (
            BOLD_FONT,
            include_bytes!("../assets/fonts/JetBrainsMono-Bold.ttf").as_slice(),
        ),
    ] {
        fonts.font_data.insert(
            name.to_owned(),
            Arc::new(egui::FontData::from_static(bytes)),
        );
    }
    let fallbacks = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    for family in [FontFamily::Proportional, FontFamily::Monospace] {
        fonts
            .families
            .entry(family)
            .or_default()
            .insert(0, REGULAR_FONT.to_owned());
    }
    fonts.families.insert(
        bold_family(),
        std::iter::once(BOLD_FONT.to_owned())
            .chain(fallbacks)
            .collect(),
    );
    ctx.set_fonts(fonts);
}

fn bold_family() -> FontFamily {
    FontFamily::Name(BOLD_FONT.into())
}

fn bold(text: impl Into<String>) -> RichText {
    RichText::new(text).family(bold_family())
}

fn display(text: impl Into<String>, size: f32) -> RichText {
    bold(text)
        .size(size)
        .extra_letter_spacing(size * TRACKING)
        .color(TEXT)
}

const SHARD_BARS: [(u8, u8, u8); 10] = [
    (0, 6, 9),
    (1, 3, 6),
    (1, 7, 9),
    (2, 0, 3),
    (2, 7, 8),
    (3, 1, 4),
    (3, 6, 8),
    (4, 3, 7),
    (5, 4, 6),
    (6, 5, 6),
];

fn shard_mark(ui: &mut egui::Ui, height: f32, color: Color32) -> egui::Response {
    draw_shard(ui, height, |_| color)
}

fn hunting_shard(ui: &mut egui::Ui, height: f32, color: Color32, time: f64) -> egui::Response {
    draw_shard(ui, height, |column| {
        hunt_glow(color, time, f32::from(column) / 6.0)
    })
}

const HUNT_SWEEP_SECONDS: f64 = 1.4;

fn hunt_glow(color: Color32, time: f64, position: f32) -> Color32 {
    let band = (time / HUNT_SWEEP_SECONDS).fract() as f32 * 1.8 - 0.4;
    let light = (1.0 - (position - band).abs() / 0.4).clamp(0.0, 1.0);
    let level = 0.3 + 0.7 * light;
    let scale = |channel: u8| (f32::from(channel) * level).round() as u8;
    Color32::from_rgb(scale(color.r()), scale(color.g()), scale(color.b()))
}

fn hunting_label(ui: &mut egui::Ui, text: &str, size: f32, color: Color32, time: f64) {
    let mut job = egui::text::LayoutJob::default();
    let letters = text.chars().count().max(2) - 1;
    for (index, letter) in text.chars().enumerate() {
        job.append(
            letter.encode_utf8(&mut [0; 4]),
            0.0,
            egui::TextFormat {
                font_id: FontId::new(size, bold_family()),
                extra_letter_spacing: size * TRACKING,
                color: hunt_glow(color, time, index as f32 / letters as f32),
                ..Default::default()
            },
        );
    }
    ui.label(job);
}

fn draw_shard(
    ui: &mut egui::Ui,
    height: f32,
    color_of_column: impl Fn(u8) -> Color32,
) -> egui::Response {
    use egui::emath::GuiRounding;
    let row = height / 9.0;
    let column = row * 1.01;
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(column * 7.0, height), egui::Sense::click());
    let pixels_per_point = ui.pixels_per_point();
    let gap = if column * pixels_per_point < 6.0 {
        0.0
    } else {
        (column * 0.06).max(1.0 / pixels_per_point)
    };
    for (x, top, bottom) in SHARD_BARS {
        let min = rect.min + egui::vec2(f32::from(x) * column, f32::from(top) * row);
        let max =
            rect.min + egui::vec2((f32::from(x) + 1.0) * column - gap, f32::from(bottom) * row);
        ui.painter().rect_filled(
            egui::Rect::from_min_max(min, max).round_to_pixels(pixels_per_point),
            0.0,
            color_of_column(x),
        );
    }
    response
}

fn action_button(ui: &mut egui::Ui, label: &str, color: Color32, enabled: bool) -> egui::Response {
    let text_color = if enabled { color } else { MUTED };
    let galley = egui::WidgetText::from(RichText::new(label).size(14.0).color(text_color))
        .into_galley(
            ui,
            Some(egui::TextWrapMode::Extend),
            f32::INFINITY,
            egui::TextStyle::Button,
        );
    let padding = egui::vec2(12.0, 6.0);
    let (rect, response) = ui.allocate_exact_size(
        galley.size() + 2.0 * padding,
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let hovered = enabled && response.hovered();
        if hovered {
            painter.rect_filled(rect, 0.0, BAR);
        }
        let outline = if !enabled {
            RULE
        } else if response.has_focus() {
            SIGNAL
        } else if hovered {
            color
        } else {
            QUIET_OUTLINE
        };
        painter.rect_stroke(
            rect,
            0.0,
            Stroke::new(1.0_f32, outline),
            egui::StrokeKind::Inside,
        );
        painter.galley(rect.min + padding, galley, text_color);
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

fn status_mark(ui: &mut egui::Ui, label: &str, color: Color32) -> egui::Response {
    let galley = egui::WidgetText::from(bold(label).size(13.0).color(color)).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Body,
    );
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(13.0 + galley.size().x, galley.size().y.max(16.0)),
        egui::Sense::hover(),
    );
    let painter = ui.painter();
    painter.rect_filled(
        egui::Rect::from_center_size(
            egui::pos2(rect.left() + 2.5, rect.center().y),
            egui::vec2(5.0, 14.0),
        ),
        0.0,
        color,
    );
    painter.galley(
        egui::pos2(rect.left() + 13.0, rect.center().y - galley.size().y / 2.0),
        galley,
        color,
    );
    response
}

fn banner(ui: &mut egui::Ui, color: Color32, message: &str) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(3.0, 22.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 0.0, color);
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(message).color(color)).wrap());
    });
    ui.add_space(14.0);
}

fn page_heading(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(display(title, 28.0));
    if !subtitle.is_empty() {
        ui.add(egui::Label::new(RichText::new(subtitle).color(MUTED)).wrap());
    }
    ui.add_space(14.0);
}

fn section_title(ui: &mut egui::Ui, title: &str, subtitle: &str) {
    ui.label(display(title, 16.0));
    if !subtitle.is_empty() {
        ui.add(egui::Label::new(RichText::new(subtitle).size(12.0).color(MUTED)).wrap());
    }
    ui.add_space(4.0);
}

fn section<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.add_space(18.0);
    let top = ui.cursor().top();
    ui.painter().hline(
        ui.available_rect_before_wrap().x_range(),
        top,
        Stroke::new(1.0_f32, RULE),
    );
    egui::Frame::NONE
        .inner_margin(egui::Margin {
            left: 0,
            right: 0,
            top: 18,
            bottom: 8,
        })
        .show(ui, add_contents)
        .inner
}

fn fact(ui: &mut egui::Ui, value: u64, words: &str, color: Color32) -> egui::Response {
    let mut job = egui::text::LayoutJob::default();
    job.append(
        &group_digits(value),
        0.0,
        egui::TextFormat::simple(FontId::new(16.0, bold_family()), color),
    );
    job.append(
        words,
        9.0,
        egui::TextFormat::simple(FontId::new(14.0, FontFamily::Proportional), MUTED),
    );
    ui.add(egui::Label::new(job).extend())
}

fn metric(ui: &mut egui::Ui, label: &str, value: u64, color: Color32) {
    ui.label(bold(group_digits(value)).color(color));
    ui.label(RichText::new(label).color(MUTED));
    ui.add_space(10.0);
}

fn health_row(ui: &mut egui::Ui, label: &str, value: (String, Color32)) {
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).color(MUTED));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.add(egui::Label::new(RichText::new(&value.0).color(value.1)).truncate())
                .on_hover_text(&value.0);
        });
    });
}

fn activity_list<'a>(ui: &mut egui::Ui, events: impl IntoIterator<Item = &'a SecurityEvent>) {
    let today = Local::now().date_naive();
    let mut shown_day = None;
    for event in events {
        let day = event.timestamp.with_timezone(&Local).date_naive();
        if shown_day != Some(day) {
            if shown_day.is_some() {
                ui.add_space(10.0);
            }
            shown_day = Some(day);
            let name = if day == today {
                "today".to_owned()
            } else if today.pred_opt() == Some(day) {
                "yesterday".to_owned()
            } else {
                day.format("%-d %b %Y").to_string().to_lowercase()
            };
            ui.label(bold(name).size(12.0).color(MUTED));
            ui.add_space(2.0);
        }
        activity_row(ui, event);
    }
}

fn activity_row(ui: &mut egui::Ui, event: &SecurityEvent) {
    let (kind, color) = event_kind_label(&event.kind);
    let blocked = event
        .details
        .as_deref()
        .is_some_and(|details| details.contains(BLOCK_ACCEPTED_TOKEN));
    let extra_details = event
        .details
        .as_deref()
        .map(|details| {
            details
                .split("; ")
                .filter(|part| !part.starts_with("block_reply_accepted="))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .filter(|details| !details.is_empty());

    let row = ui.horizontal_top(|ui| {
        let (time, _) = ui.allocate_exact_size(egui::vec2(TIME_COLUMN, 20.0), egui::Sense::hover());
        ui.painter().text(
            time.left_center(),
            egui::Align2::LEFT_CENTER,
            event.timestamp.with_timezone(&Local).format("%H:%M:%S"),
            FontId::new(12.0, FontFamily::Proportional),
            MUTED,
        );
        ui.vertical(|ui| {
            ui.horizontal_wrapped(|ui| {
                status_mark(ui, kind, color);
                ui.label(&event.summary);
            });
            if event.threat_name.is_some() || event.path.is_some() || blocked {
                ui.horizontal_wrapped(|ui| {
                    if let Some(threat) = &event.threat_name {
                        ui.label(bold(threat).size(13.0).color(ALARM));
                    }
                    if blocked {
                        ui.label(RichText::new("blocked").size(12.0));
                    }
                    if let Some(path) = &event.path {
                        ui.add(
                            egui::Label::new(
                                RichText::new(path.display().to_string())
                                    .size(12.0)
                                    .color(MUTED),
                            )
                            .truncate(),
                        );
                    }
                });
            }
        });
    });
    if let Some(details) = extra_details {
        row.response.on_hover_text(details);
    }
    ui.add_space(6.0);
}

fn finding_row(ui: &mut egui::Ui, finding: &ScanFindingView) {
    let (verdict, color) = match finding.verdict {
        DetectionVerdictView::Clean => ("clean", OK),
        DetectionVerdictView::Suspicious => ("suspicious", ATTENTION),
        DetectionVerdictView::Malicious => ("malicious", ALARM),
        DetectionVerdictView::Error => ("could not scan", PENDING),
    };
    ui.horizontal_wrapped(|ui| {
        status_mark(ui, verdict, color);
        ui.label(
            bold(
                finding
                    .threat_name
                    .as_deref()
                    .unwrap_or("unclassified finding"),
            )
            .color(color),
        );
        ui.label(
            RichText::new(format!(
                "risk {}, confidence {}%",
                finding.risk_score, finding.confidence
            ))
            .size(12.0)
            .color(MUTED),
        );
    });
    ui.label(RichText::new(&finding.path).size(13.0).color(TEXT));
    if let Some(state) = finding.quarantine_state {
        ui.colored_label(
            if state == IsolationState::Isolated {
                OK
            } else {
                ALARM
            },
            if state == IsolationState::Isolated {
                "moved to quarantine"
            } else {
                "an encrypted copy is in quarantine, but the original is still on disk"
            },
        );
    }
    if let Some(error) = &finding.action_error {
        ui.colored_label(ALARM, format!("could not remove it: {error}"));
    }
    if let Some(error) = &finding.analysis_error {
        ui.colored_label(MUTED, format!("note: {error}"));
    }
    ui.add_space(10.0);
}

fn empty_state(ui: &mut egui::Ui, message: &str) {
    ui.add_space(10.0);
    ui.label(RichText::new(message).italics().color(MUTED));
    ui.add_space(10.0);
}

fn group_digits(value: u64) -> String {
    let digits = value.to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

fn compact_health(runtime: &UiRuntimeState) -> (String, Color32) {
    match (&runtime.protection, &runtime.driver) {
        (ProtectionStatus::Active, DriverStatus::Connected | DriverStatus::NotRequired) => {
            ("protected".to_owned(), PROTECTED)
        }
        (ProtectionStatus::Paused, _) => ("paused".to_owned(), PAUSED),
        (ProtectionStatus::Unavailable(_), _) => ("not protected".to_owned(), ALARM),
        (_, DriverStatus::Disconnected(_))
        | (_, DriverStatus::NotInstalled)
        | (_, DriverStatus::Error(_)) => ("limited".to_owned(), ALARM),
        (ProtectionStatus::Starting, _) | (_, DriverStatus::Checking) => {
            ("checking".to_owned(), ATTENTION)
        }
        _ => ("limited".to_owned(), ALARM),
    }
}

fn overall_health(runtime: &UiRuntimeState) -> (String, String, Color32) {
    match (&runtime.protection, &runtime.driver) {
        (ProtectionStatus::Active, DriverStatus::Connected) => {
            ("you're protected".to_owned(), String::new(), PROTECTED)
        }
        (ProtectionStatus::Active, DriverStatus::NotRequired) => (
            "you're protected".to_owned(),
            "scripts and macros are checked through AMSI as they run, and scans and quarantine work. installing the signed driver adds checks on every file."
                .to_owned(),
            PROTECTED,
        ),
        (ProtectionStatus::Paused, _) => ("protection is paused".to_owned(), String::new(), PAUSED),
        (ProtectionStatus::Unavailable(reason), _) => (
            "not protected".to_owned(),
            reason.clone(),
            ALARM,
        ),
        (_, DriverStatus::Disconnected(reason)) | (_, DriverStatus::Error(reason)) => (
            "limited protection".to_owned(),
            format!("the kernel filter is not connected, so files are not checked as they open: {reason}"),
            ALARM,
        ),
        (_, DriverStatus::NotInstalled) => (
            "limited protection".to_owned(),
            "the kernel filter is installed but did not load, so files are not checked as they open."
                .to_owned(),
            ALARM,
        ),
        (ProtectionStatus::Degraded(reason), _) => (
            "limited protection".to_owned(),
            format!("part of the engine is not working: {reason}"),
            ATTENTION,
        ),
        (ProtectionStatus::Starting, _) | (_, DriverStatus::Checking) => (
            "checking protection".to_owned(),
            "blackshard is checking the engine and the kernel filter.".to_owned(),
            ATTENTION,
        ),
    }
}

fn protection_label(status: &ProtectionStatus) -> (String, Color32) {
    match status {
        ProtectionStatus::Starting => ("starting".to_owned(), ATTENTION),
        ProtectionStatus::Active => ("running".to_owned(), OK),
        ProtectionStatus::Paused => ("paused".to_owned(), PAUSED),
        ProtectionStatus::Degraded(reason) => (format!("degraded: {reason}"), ATTENTION),
        ProtectionStatus::Unavailable(reason) => (format!("stopped: {reason}"), ALARM),
    }
}

fn driver_label(status: &DriverStatus) -> (String, Color32) {
    match status {
        DriverStatus::Checking => ("checking".to_owned(), ATTENTION),
        DriverStatus::Connected => ("connected".to_owned(), OK),
        DriverStatus::Disconnected(reason) => (format!("disconnected: {reason}"), ALARM),
        DriverStatus::NotRequired => (
            "not installed; scripts covered by AMSI".to_owned(),
            ATTENTION,
        ),
        DriverStatus::NotInstalled => ("did not load".to_owned(), ALARM),
        DriverStatus::Error(reason) => (format!("error: {reason}"), ALARM),
    }
}

fn trust_label(status: &BuildTrustStatus) -> (String, Color32) {
    match status {
        BuildTrustStatus::Checking => ("checking".to_owned(), ATTENTION),
        BuildTrustStatus::AuthenticodeVerified { publisher } => {
            (format!("signed by {publisher}"), OK)
        }
        BuildTrustStatus::UnsignedDevelopmentBuild => {
            ("unsigned development build".to_owned(), ATTENTION)
        }
        BuildTrustStatus::VerificationFailed(reason) => {
            (format!("signature invalid: {reason}"), ALARM)
        }
    }
}

fn certification_label(status: &CertificationStatus) -> (String, Color32) {
    match status {
        CertificationStatus::NotEvaluated => ("not evaluated yet".to_owned(), MUTED),
        CertificationStatus::EvaluationInProgress => ("evaluation in progress".to_owned(), PENDING),
        CertificationStatus::IndependentlyCertified { authority } => {
            (format!("certified by {authority}"), OK)
        }
    }
}

const NOTIFICATION_AGENT_STALE_SECONDS: i64 = 20;

fn notification_agent_running(seen_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    seen_at.is_some_and(|seen| (now - seen).num_seconds() < NOTIFICATION_AGENT_STALE_SECONDS)
}

fn notification_label(
    enabled: bool,
    seen_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> (String, Color32) {
    if !enabled {
        ("off in settings".to_owned(), MUTED)
    } else if notification_agent_running(seen_at, now) {
        ("on".to_owned(), OK)
    } else {
        ("not running; starting them again".to_owned(), ALARM)
    }
}

pub fn start_notification_agent() -> std::io::Result<()> {
    let helper = std::env::current_exe()?.with_file_name("blackshard-service.exe");
    let mut command = std::process::Command::new(helper);
    command
        .arg("--notification-agent")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.spawn().map(|_| ())
}

fn clamav_label(daily_version: Option<&str>) -> (String, Color32) {
    match daily_version {
        Some(version) => (format!("loaded, daily {version}"), OK),
        None => ("not loaded yet".to_owned(), ATTENTION),
    }
}

fn definition_label(status: &DefinitionStatus) -> (String, Color32) {
    match status {
        DefinitionStatus::BuiltInOnly { version } => (
            format!(
                "built in, version {}",
                version.strip_prefix("embedded-").unwrap_or(version)
            ),
            OK,
        ),
        DefinitionStatus::Updating { current_version } => (
            format!(
                "updating from {}",
                current_version.as_deref().unwrap_or("nothing installed")
            ),
            PENDING,
        ),
        DefinitionStatus::Current {
            version,
            expires_at,
        } => (
            format!(
                "{version}, good until {}",
                expires_at.with_timezone(&Local).format("%Y-%m-%d %H:%M")
            ),
            OK,
        ),
        DefinitionStatus::Stale {
            version,
            expired_at,
        } => (
            format!(
                "{version} expired {}",
                expired_at.with_timezone(&Local).format("%Y-%m-%d %H:%M")
            ),
            ATTENTION,
        ),
        DefinitionStatus::Failed(reason) => (format!("update failed: {reason}"), ALARM),
    }
}

fn hunt_detail(progress: &ScanProgressView) -> String {
    let plural = |count: u64, one: &'static str, many: &'static str| {
        format!(
            "{} {}",
            group_digits(count),
            if count == 1 { one } else { many }
        )
    };
    let checked = format!(
        "checked {} of {} files",
        group_digits(progress.scanned_files),
        group_digits(progress.discovered_files)
    );
    match &progress.kind {
        ScanRequestKind::Turbo => format!(
            "{checked} at full speed. {} stopped and removed so far.",
            plural(progress.quarantined_files, "threat", "threats")
        ),
        kind => format!(
            "{}: {checked}. {} found so far.",
            match kind {
                ScanRequestKind::Quick => "quick scan",
                ScanRequestKind::Full => "full scan",
                _ => "one file or folder",
            },
            plural(progress.malicious_files, "threat", "threats")
        ),
    }
}

fn scan_phase_label(phase: ScanPhaseView) -> (&'static str, Color32) {
    match phase {
        ScanPhaseView::Enumerating => ("finding files", PENDING),
        ScanPhaseView::Scanning => ("hunting", SIGNAL),
        ScanPhaseView::Cancelling => ("stopping", ATTENTION),
        ScanPhaseView::Completed => ("done", OK),
        ScanPhaseView::Cancelled => ("stopped", ATTENTION),
        ScanPhaseView::Failed => ("failed", ALARM),
    }
}

fn event_kind_label(kind: &EventKind) -> (&'static str, Color32) {
    match kind {
        EventKind::ProtectionStarted => ("protection", OK),
        EventKind::ProtectionStopped => ("protection", ATTENTION),
        EventKind::ScanStarted => ("scan", PENDING),
        EventKind::ScanCompleted => ("scan", OK),
        EventKind::Detection => ("detection", ALARM),
        EventKind::Quarantined => ("quarantine", ALARM),
        EventKind::QuarantineFailed => ("not removed", ALARM),
        EventKind::Restored => ("restored", ATTENTION),
        EventKind::UpdateInstalled => ("update", OK),
        EventKind::UpdateFailed => ("update", ALARM),
        EventKind::Error => ("error", ALARM),
        EventKind::ActivityCleared => ("cleared", ATTENTION),
    }
}

fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    let hours = seconds / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let seconds = seconds % 60;
    if hours > 0 {
        format!("{hours:02}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes:02}:{seconds:02}")
    }
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let bytes = bytes as f64;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes / GIB)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes / MIB)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes / KIB)
    } else {
        format!("{} B", bytes as u64)
    }
}

static GLOBAL_TURBO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn start_global_turbo_hotkey(ctx: &egui::Context) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let ctx = ctx.clone();
        thread::spawn(move || {
            #[repr(C)]
            struct Message {
                window: isize,
                message: u32,
                wparam: usize,
                lparam: isize,
                time: u32,
                x: i32,
                y: i32,
                private: u32,
            }
            #[link(name = "user32")]
            extern "system" {
                fn RegisterHotKey(window: isize, id: i32, modifiers: u32, key: u32) -> i32;
                fn GetMessageW(message: *mut Message, window: isize, first: u32, last: u32) -> i32;
            }
            const MOD_ALT: u32 = 0x1;
            const MOD_CONTROL: u32 = 0x2;
            const MOD_SHIFT: u32 = 0x4;
            const MOD_NOREPEAT: u32 = 0x4000;
            const WM_HOTKEY: u32 = 0x0312;
            let modifiers = MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT;
            if unsafe { RegisterHotKey(0, 1, modifiers, u32::from(b'T')) } == 0 {
                log::warn!(
                    "Ctrl+Alt+Shift+T is taken by another program; turbo stays in-window only"
                );
                return;
            }
            let mut message = Message {
                window: 0,
                message: 0,
                wparam: 0,
                lparam: 0,
                time: 0,
                x: 0,
                y: 0,
                private: 0,
            };
            while unsafe { GetMessageW(&mut message, 0, 0, 0) } > 0 {
                if message.message == WM_HOTKEY {
                    GLOBAL_TURBO.store(true, std::sync::atomic::Ordering::Release);
                    ctx.request_repaint();
                }
            }
        });
    });
}

fn repairs_summary(repairs: &[String]) -> String {
    if repairs.is_empty() {
        return String::new();
    }
    let names: Vec<&str> = repairs
        .iter()
        .take(3)
        .map(|repair| repair.split(" (").next().unwrap_or(repair))
        .collect();
    let more = repairs.len().saturating_sub(names.len());
    format!(
        " repaired: {}{}.",
        names.join("; "),
        if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        }
    )
}

fn refresh_desktop(wallpaper: bool) {
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};
    #[link(name = "user32")]
    extern "system" {
        fn RedrawWindow(
            window: isize,
            rect: *const std::ffi::c_void,
            region: isize,
            flags: u32,
        ) -> i32;
        fn SystemParametersInfoW(
            action: u32,
            parameter: u32,
            value: *mut std::ffi::c_void,
            flags: u32,
        ) -> i32;
    }
    const SPI_SETDESKWALLPAPER: u32 = 0x0014;
    const SPIF_UPDATEINIFILE_SENDCHANGE: u32 = 0x0003;
    const RDW_INVALIDATE_ERASE_ALLCHILDREN_FRAME: u32 = 0x0001 | 0x0004 | 0x0080 | 0x0400;
    unsafe {
        if wallpaper {
            let key: Vec<u16> = "Control Panel\\Desktop\0".encode_utf16().collect();
            let name: Vec<u16> = "Wallpaper\0".encode_utf16().collect();
            let mut path = vec![0u16; 1024];
            let mut size = (path.len() * 2) as u32;
            if RegGetValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                path.as_mut_ptr().cast(),
                &mut size,
            ) == 0
            {
                SystemParametersInfoW(
                    SPI_SETDESKWALLPAPER,
                    0,
                    path.as_mut_ptr().cast(),
                    SPIF_UPDATEINIFILE_SENDCHANGE,
                );
            }
        }
        RedrawWindow(
            0,
            std::ptr::null(),
            0,
            RDW_INVALIDATE_ERASE_ALLCHILDREN_FRAME,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ui_state_never_claims_active_protection() {
        let state = UiRuntimeState::default();
        assert_ne!(compact_health(&state).0, "protected");
        assert_ne!(overall_health(&state).0, "you're protected");
    }

    #[test]
    fn active_label_requires_engine_and_filter() {
        let mut state = UiRuntimeState {
            protection: ProtectionStatus::Active,
            driver: DriverStatus::Disconnected("test".to_owned()),
            ..UiRuntimeState::default()
        };
        assert_eq!(compact_health(&state).0, "limited");

        state.driver = DriverStatus::Connected;
        assert_eq!(compact_health(&state).0, "protected");
    }

    #[test]
    fn a_frozen_or_restored_machine_is_noticed_and_a_normal_second_is_not() {
        assert!(!machine_was_frozen(1.0, 1.0));
        assert!(!machine_was_frozen(0.15, 0.2));
        assert!(machine_was_frozen(9.0, 9.0));
        assert!(machine_was_frozen(0.5, 0.88));
        assert!(machine_was_frozen(0.5, 3_600.0));
        assert!(machine_was_frozen(0.5, -60.0));
    }

    #[test]
    fn the_icon_script_draws_the_same_shard_as_the_app() {
        let script = include_str!("../tools/New-BlackshardIcon.ps1");
        let table = script
            .split_once("$bars = @(")
            .and_then(|(_, rest)| {
                rest.split_once(
                    "
)",
                )
            })
            .map(|(table, _)| table)
            .expect("the icon script holds its bar table");
        let bars: Vec<(u8, u8, u8)> = table
            .lines()
            .filter_map(|line| {
                let inner = line.trim().strip_prefix("@(")?;
                let numbers: Vec<u8> = inner
                    .trim_end_matches(',')
                    .trim_end_matches(')')
                    .split(',')
                    .map(|number| number.trim().parse().ok())
                    .collect::<Option<_>>()?;
                match numbers[..] {
                    [column, top, bottom] => Some((column, top, bottom)),
                    _ => None,
                }
            })
            .collect();
        assert_eq!(bars, SHARD_BARS);
    }

    #[test]
    fn protected_wears_the_yellow_and_a_pause_is_plain_white() {
        let mut state = UiRuntimeState {
            protection: ProtectionStatus::Active,
            driver: DriverStatus::Connected,
            ..UiRuntimeState::default()
        };
        assert_eq!(overall_health(&state).2, SIGNAL);
        assert_eq!(compact_health(&state).1, SIGNAL);

        state.protection = ProtectionStatus::Paused;
        assert_eq!(overall_health(&state).2, TEXT);
        assert_eq!(compact_health(&state).1, TEXT);
    }

    #[test]
    fn the_hunt_sweep_lights_one_part_of_the_mark_and_never_blacks_out_the_rest() {
        let time = HUNT_SWEEP_SECONDS * 0.4;
        let lit = hunt_glow(SIGNAL, time, 0.3);
        let unlit = hunt_glow(SIGNAL, time, 1.0);
        assert!(lit.r() > 240, "{lit:?}");
        assert!(unlit.r() < lit.r() && unlit.r() >= 76);
        assert!(hunt_glow(SIGNAL, time + 0.5, 1.0).r() > unlit.r());
    }

    #[test]
    fn every_running_scan_is_described_as_a_hunt() {
        let mut progress = ScanProgressView {
            id: Uuid::nil(),
            kind: ScanRequestKind::Quick,
            phase: ScanPhaseView::Scanning,
            started_at: Utc::now(),
            finished_at: None,
            current_path: None,
            discovered_files: 2_000,
            scanned_files: 1_500,
            scanned_bytes: 0,
            clean_files: 1_499,
            suspicious_files: 0,
            malicious_files: 1,
            quarantined_files: 1,
            errors: 0,
            findings: Vec::new(),
            elapsed_millis: 0,
            failure: None,
            repairs: Vec::new(),
        };
        assert_eq!(
            hunt_detail(&progress),
            "quick scan: checked 1,500 of 2,000 files. 1 threat found so far."
        );
        progress.kind = ScanRequestKind::Turbo;
        assert_eq!(
            hunt_detail(&progress),
            "checked 1,500 of 2,000 files at full speed. 1 threat stopped and removed so far."
        );
        assert_eq!(scan_phase_label(ScanPhaseView::Scanning).0, "hunting");
    }

    #[test]
    fn known_driver_failure_overrides_starting_state() {
        let state = UiRuntimeState {
            driver: DriverStatus::NotInstalled,
            ..UiRuntimeState::default()
        };
        assert_eq!(compact_health(&state).0, "limited");
        assert_eq!(overall_health(&state).0, "limited protection");
    }

    #[test]
    fn a_userland_install_reads_as_protected_rather_than_broken() {
        let state = UiRuntimeState {
            protection: ProtectionStatus::Active,
            driver: DriverStatus::NotRequired,
            tier: crate::readiness::ProtectionTier::Userland,
            ..UiRuntimeState::default()
        };

        assert_eq!(compact_health(&state).0, "protected");
        let (headline, detail, colour) = overall_health(&state);
        assert_eq!(headline, "you're protected");
        assert_eq!(colour, PROTECTED);

        assert!(detail.contains("AMSI"), "{detail}");
        assert!(detail.contains("signed driver"), "{detail}");
    }

    #[test]
    fn an_absent_driver_is_not_reported_in_red_when_none_is_installed() {
        assert_eq!(driver_label(&DriverStatus::NotRequired).1, ATTENTION);
        assert_eq!(driver_label(&DriverStatus::NotInstalled).1, ALARM);
    }

    #[test]
    fn missing_pop_up_warnings_are_shown_in_red() {
        let now = Utc::now();
        assert_eq!(
            notification_label(true, Some(now - chrono::Duration::seconds(3)), now),
            ("on".to_owned(), OK)
        );
        assert_eq!(notification_label(true, None, now).1, ALARM);
        assert_eq!(
            notification_label(true, Some(now - chrono::Duration::seconds(60)), now).1,
            ALARM
        );
        assert_eq!(notification_label(false, None, now).1, MUTED);
    }

    #[test]
    fn built_in_rules_are_not_a_warning_and_clamav_shows_its_version() {
        let (label, colour) = definition_label(&DefinitionStatus::BuiltInOnly {
            version: "embedded-0.1.0".to_owned(),
        });
        assert_eq!(label, "built in, version 0.1.0");
        assert_eq!(colour, OK);

        assert_eq!(
            clamav_label(Some("28194")),
            ("loaded, daily 28194".to_owned(), OK)
        );
        assert_eq!(clamav_label(None).1, ATTENTION);
    }

    #[test]
    fn byte_formatting_uses_binary_units() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1_048_576), "1.0 MiB");
    }

    #[test]
    fn counts_are_grouped_in_thousands() {
        assert_eq!(group_digits(0), "0");
        assert_eq!(group_digits(999), "999");
        assert_eq!(group_digits(12_402), "12,402");
        assert_eq!(group_digits(1_000_000), "1,000,000");
    }
}

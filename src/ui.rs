//! Apsis 原生桌面工作台界面。
//!
//! 视觉与交互严格遵循 `apple-design-dna` 官网级设计规范，并配合后台异步执行器消除界面卡顿：
//! 1. 双字重字体体系（常规体 + 独立 `AppleBold` 粗体字族），配合 34px/28px/22px 大号指标与 14px/13px 级差。
//! 2. 经典明色（`#F5F5F7` 铝镁画布 / `#FFFFFF` 纯白大圆角 Bento 卡片）与旗舰暗色（`#000000` / `#161617`）。
//! 3. 点缀色 `#0071E3` 严格收敛于主要胶囊按钮、操作链接与激活态；状态切换采用 `#34C759` 苹果绿拨动开关。
//! 4. 全部收录、切换、清态、回滚与 CLI 探针均运行于独立后台线程，主界面永远保持即时响应不卡死。

use crate::config::{detect_official_agy_cli, AppConfig};
use crate::local_reader::{
    install_or_verify_official_agy_cli, try_read_official_cli_quota_verified,
    ClipboardQuotaWatcher, CurrentDesktopState, OfficialCliSetupReport,
};
use crate::model::{format_duration_zh, AccountProfile, PlanTier, QuotaSnapshot};
use crate::monitor::{LogQuotaMonitor, MonitorEvent, MonitorPhase};
use crate::switcher::{AccountManager, SwitchOutcome};
use crate::win_cred::{SystemCredentialMutex, WindowsCredentialStore};
use crate::win_process::WindowsProcessController;
use chrono::Utc;
use eframe::egui::{
    self, Align, Color32, FontData, FontDefinitions, FontFamily, Id, Key, Order, Pos2, Rect,
    RichText, Rounding, Sense, Shadow, Stroke, Vec2,
};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc, Arc, Mutex,
};

/// 自定义苹果风粗体字族名，确保大标题与大号配额数字呈现扎实雕塑感。
const APPLE_BOLD_FAMILY: &str = "AppleBold";

/// 字号层级体系（大标题与指标 -> 卡片标题 -> 正文 -> 辅助说明，全界面杜绝小于 13px 的文字）。
const FONT_METRIC_XL: f32 = 34.0;
const FONT_HERO_TITLE: f32 = 28.0;
const FONT_METRIC_MD: f32 = 22.0;
const FONT_CARD_TITLE: f32 = 17.5;
const FONT_WORDMARK: f32 = 18.5;
const FONT_BODY: f32 = 14.0;
const FONT_META: f32 = 13.0;

/// 居中主内容区最大阅读宽度（参照 Apple 官网 980px 单栏容器基准）。
const MAX_STAGE_WIDTH: f32 = 980.0;

/// 辅助构造粗体字体族引用。
fn bold_family() -> FontFamily {
    FontFamily::Name(Arc::from(APPLE_BOLD_FAMILY))
}

/// 顶部导航视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Accounts,
    Monitor,
    Settings,
}

/// 账号网格排序模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SortMode {
    QuotaHighFirst,
    LastUsed,
    AliasAsc,
}

impl SortMode {
    fn label(&self) -> &'static str {
        match self {
            SortMode::QuotaHighFirst => "可用优先",
            SortMode::LastUsed => "最近使用",
            SortMode::AliasAsc => "名称",
        }
    }
}

/// 后台工作线程回传给界面主线程的异步执行结果。
enum WorkerMessage {
    Captured {
        silent: bool,
        result: Result<AccountProfile, String>,
    },
    Switched(Result<SwitchOutcome, String>),
    PreparedFreshLogin(Result<bool, String>),
    RolledBack(Result<PathBuf, String>),
    OneClickConfigured {
        auto_triggered: bool,
        result: Result<OfficialCliSetupReport, String>,
    },
    QuotaProfileSynced {
        current: usize,
        total: usize,
        profile: AccountProfile,
    },
    QuotaBatchFinished {
        silent: bool,
        updated_count: usize,
        total_count: usize,
        errors: Vec<String>,
    },
}

/// 苹果官网风格色彩与物理阴影 Token 系统。
#[derive(Clone, Copy)]
struct Palette {
    bg_canvas: Color32,
    bg_surface: Color32,
    bg_subtle: Color32,
    border: Color32,
    text_primary: Color32,
    text_secondary: Color32,
    text_tertiary: Color32,
    blue: Color32,
    blue_hover: Color32,
    blue_soft: Color32,
    green: Color32,
    amber: Color32,
    red: Color32,
    card_shadow: Shadow,
    modal_backdrop: Color32,
}

impl Palette {
    fn of(dark: bool) -> Self {
        if dark {
            Self {
                bg_canvas: Color32::from_rgb(0, 0, 0),
                bg_surface: Color32::from_rgb(22, 22, 23),
                bg_subtle: Color32::from_rgb(36, 36, 38),
                border: Color32::from_rgba_unmultiplied(255, 255, 255, 26),
                text_primary: Color32::from_rgb(245, 245, 247),
                text_secondary: Color32::from_rgb(161, 161, 166),
                text_tertiary: Color32::from_rgb(134, 134, 139),
                blue: Color32::from_rgb(10, 132, 255),
                blue_hover: Color32::from_rgb(64, 156, 255),
                blue_soft: Color32::from_rgba_unmultiplied(10, 132, 255, 36),
                green: Color32::from_rgb(48, 209, 88),
                amber: Color32::from_rgb(255, 159, 10),
                red: Color32::from_rgb(255, 69, 58),
                card_shadow: Shadow {
                    offset: Vec2::new(0.0, 8.0),
                    blur: 24.0,
                    spread: 0.0,
                    color: Color32::from_rgba_unmultiplied(0, 0, 0, 100),
                },
                modal_backdrop: Color32::from_rgba_unmultiplied(0, 0, 0, 145),
            }
        } else {
            Self {
                bg_canvas: Color32::from_rgb(245, 245, 247),
                bg_surface: Color32::from_rgb(255, 255, 255),
                bg_subtle: Color32::from_rgb(236, 236, 240),
                border: Color32::from_rgba_unmultiplied(0, 0, 0, 18),
                text_primary: Color32::from_rgb(29, 29, 31),
                text_secondary: Color32::from_rgb(110, 110, 115),
                text_tertiary: Color32::from_rgb(134, 134, 139),
                blue: Color32::from_rgb(0, 113, 227),
                blue_hover: Color32::from_rgb(0, 119, 237),
                blue_soft: Color32::from_rgba_unmultiplied(0, 113, 227, 22),
                green: Color32::from_rgb(52, 199, 89),
                amber: Color32::from_rgb(217, 119, 6),
                red: Color32::from_rgb(225, 45, 36),
                card_shadow: Shadow {
                    offset: Vec2::new(0.0, 4.0),
                    blur: 16.0,
                    spread: 0.0,
                    color: Color32::from_rgba_unmultiplied(0, 0, 0, 10),
                },
                modal_backdrop: Color32::from_rgba_unmultiplied(20, 20, 22, 86),
            }
        }
    }
}

/// 账号元数据编辑 Apple Sheet 弹窗状态。
#[derive(Default)]
struct EditProfileDialogState {
    open: bool,
    profile_id: String,
    alias: String,
    email: String,
    tier: PlanTier,
    notes: String,
    auto_rotate_enabled: bool,
}

/// 偏好设置表单草稿状态。
struct SettingsDraft {
    appdata_dir: String,
    exe_path: String,
    vault_dir: String,
    agy_cli_path: String,
    logs_dir: String,
    idle_confirm_secs: String,
    stop_signal_grace_secs: String,
    cooldown_after_switch_secs: String,
    mark_rate_limit_hours: String,
    quota_keywords_text: String,
    stopped_keywords_text: String,
    recovery_keywords_text: String,
    sync_windows_credentials: bool,
    include_partitions: bool,
    hot_capture_without_stopping: bool,
    auto_backup_before_switch: bool,
    auto_stop_process: bool,
    force_kill_after_timeout: bool,
    auto_restart_after_switch: bool,
    auto_start_monitor: bool,
    auto_clipboard_quota_sync: bool,
    auto_capture_new_login: bool,
}

impl SettingsDraft {
    fn from_config(cfg: &AppConfig) -> Self {
        Self {
            appdata_dir: cfg.appdata_dir.display().to_string(),
            exe_path: cfg.exe_path.display().to_string(),
            vault_dir: cfg.vault_dir.display().to_string(),
            agy_cli_path: cfg
                .agy_cli_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            logs_dir: cfg.monitor.logs_dir.display().to_string(),
            idle_confirm_secs: cfg.monitor.idle_confirm_secs.to_string(),
            stop_signal_grace_secs: cfg.monitor.stop_signal_grace_secs.to_string(),
            cooldown_after_switch_secs: cfg.monitor.cooldown_after_switch_secs.to_string(),
            mark_rate_limit_hours: cfg.monitor.mark_rate_limit_hours.to_string(),
            quota_keywords_text: cfg.monitor.quota_keywords.join("\n"),
            stopped_keywords_text: cfg.monitor.task_stopped_keywords.join("\n"),
            recovery_keywords_text: cfg.monitor.recovery_keywords.join("\n"),
            sync_windows_credentials: cfg.sync_windows_credentials,
            include_partitions: cfg.include_partitions,
            hot_capture_without_stopping: cfg.hot_capture_without_stopping,
            auto_backup_before_switch: cfg.auto_backup_before_switch,
            auto_stop_process: cfg.auto_stop_process,
            force_kill_after_timeout: cfg.force_kill_after_timeout,
            auto_restart_after_switch: cfg.auto_restart_after_switch,
            auto_start_monitor: cfg.auto_start_monitor,
            auto_clipboard_quota_sync: cfg.auto_clipboard_quota_sync,
            auto_capture_new_login: cfg.auto_capture_new_login,
        }
    }
}

/// Apsis 主桌面应用实例。
pub struct SwitcherApp {
    config_path: PathBuf,
    manager: AccountManager<WindowsProcessController, WindowsCredentialStore>,
    monitor: LogQuotaMonitor,
    desktop_state: CurrentDesktopState,
    active_tab: NavTab,
    search_query: String,
    sort_mode: SortMode,
    status_notice: Option<(bool, String)>,
    logs_expanded: bool,
    ui_logs: VecDeque<String>,
    last_poll_instant: std::time::Instant,
    last_automation_instant: std::time::Instant,
    last_quota_refresh_instant: std::time::Instant,
    last_cli_sync_instant: std::time::Instant,
    /// 最近一次切号完成时间戳（切号后 15 秒保护期内避免跨号轮询干扰新启动的桌面端）。
    last_switch_instant: Option<std::time::Instant>,
    clipboard_watcher: ClipboardQuotaWatcher,
    awaiting_new_login: bool,
    pending_new_scope: Option<(String, u8)>,
    auto_captured_scopes: HashSet<String>,
    busy_label: Option<String>,
    /// 后台切号/收录/全账号配额同步串行互斥锁，确保 Windows 凭据读写绝对无竞态。
    cred_op_lock: Arc<Mutex<()>>,
    /// 是否正在后台轮询同步账号配额（轻量异步，不禁用界面按钮）。
    quota_sync_running: bool,
    /// 后台同步进度提示（显示于顶栏右侧状态区）。
    quota_sync_status: Option<String>,
    /// 用户主动切号或收录时用于优雅中止后台配额轮询的取消标记。
    cancel_quota_sync: Arc<AtomicBool>,
    worker_tx: mpsc::Sender<WorkerMessage>,
    worker_rx: mpsc::Receiver<WorkerMessage>,
    edit_dlg: EditProfileDialogState,
    confirm_delete_id: Option<String>,
    settings_draft: SettingsDraft,
    /// 已校验通过的官方 `agy` CLI 版本号（用于首页一键配置横幅状态展示）。
    cli_version_label: Option<String>,
}

impl SwitcherApp {
    /// 初始化苹果风字体栈、加载配置与仓库，并立即激活全自动值守与额度追踪闭环。
    pub fn new(cc: &eframe::CreationContext<'_>, config_path: PathBuf) -> Self {
        install_apple_typography(&cc.egui_ctx);

        let mut cfg = AppConfig::load_or_default(&config_path).unwrap_or_default();
        // GUI 桌面端精简为单开关自动值守，彻底禁用演练模式以免用户误开启导致不真实切号
        if cfg.monitor.dry_run {
            cfg.monitor.dry_run = false;
            let _ = cfg.save(&config_path);
        }
        apply_theme(&cc.egui_ctx, cfg.dark_mode);
        let settings_draft = SettingsDraft::from_config(&cfg);

        let mut manager = AccountManager::new(cfg, WindowsProcessController, WindowsCredentialStore)
            .expect("初始化账号管理仓库失败");
        let now = Utc::now();
        let _ = manager.refresh_active_auto_quota(now);
        let desktop_state = manager.inspect_desktop();

        let mut monitor = LogQuotaMonitor::default();
        let mut initial_notice = None;
        if manager.config.auto_start_monitor {
            let logs_dir = manager.config.monitor.logs_dir.clone();
            let tracked = monitor.start(&logs_dir, now);
            initial_notice = Some((
                true,
                format!("全自动值守已就绪 · 正在监听 {} 个日志文件", tracked),
            ));
        }

        let (worker_tx, worker_rx) = mpsc::channel();

        let mut app = Self {
            config_path,
            manager,
            monitor,
            desktop_state,
            active_tab: NavTab::Accounts,
            search_query: String::new(),
            sort_mode: SortMode::QuotaHighFirst,
            status_notice: initial_notice,
            logs_expanded: false,
            ui_logs: VecDeque::with_capacity(100),
            last_poll_instant: std::time::Instant::now(),
            last_automation_instant: std::time::Instant::now(),
            last_quota_refresh_instant: std::time::Instant::now(),
            last_cli_sync_instant: std::time::Instant::now(),
            last_switch_instant: None,
            clipboard_watcher: ClipboardQuotaWatcher::new(),
            awaiting_new_login: false,
            pending_new_scope: None,
            auto_captured_scopes: HashSet::new(),
            busy_label: None,
            cred_op_lock: Arc::new(Mutex::new(())),
            quota_sync_running: false,
            quota_sync_status: None,
            cancel_quota_sync: Arc::new(AtomicBool::new(false)),
            worker_tx,
            worker_rx,
            edit_dlg: EditProfileDialogState::default(),
            confirm_delete_id: None,
            settings_draft,
            cli_version_label: None,
        };

        app.push_ui_log("就绪：纯本地文件层切换与只读日志监控已启动（零反代风险）");

        // 启动“打开即用”闭环：
        // 1. 若本机尚未安装官方 agy-cli，立即在后台自动从官方源下载安装；
        // 2. 若桌面端存在未收录新号且允许自动收录，先无感收录再同步全账号额度；
        // 3. 若已有收录账号，启动时立即在后台自动轮询刷新全部账号的实时官方配额。
        if !app.is_official_cli_ready() {
            app.spawn_one_click_setup(&cc.egui_ctx, true);
        } else if app.manager.config.auto_capture_new_login
            && app.has_untracked_logged_in_account()
            && (app.manager.config.hot_capture_without_stopping || !app.desktop_state.is_running())
        {
            if let Some(sc) = app.desktop_state.scope_id.clone() {
                app.auto_captured_scopes.insert(sc);
            }
            app.spawn_capture(&cc.egui_ctx, String::new(), PlanTier::Unknown, String::new(), None, true);
        } else if !app.manager.index.profiles.is_empty() {
            app.spawn_quota_sync(&cc.egui_ctx, None, true);
        }

        app
    }

    fn refresh_state(&mut self) {
        let _ = self.manager.reload_index();
        self.desktop_state = self.manager.inspect_desktop();
    }

    fn has_untracked_logged_in_account(&self) -> bool {
        let Some(scope) = self.desktop_state.scope_id.as_deref() else {
            return false;
        };
        if scope.trim().is_empty() {
            return false;
        }
        !self
            .manager
            .index
            .profiles
            .iter()
            .any(|p| p.scope_id.as_deref() == Some(scope))
    }

    fn set_notice(&mut self, ok: bool, msg: impl Into<String>) {
        let text = msg.into();
        self.push_ui_log(&text);
        self.status_notice = Some((ok, text));
    }

    fn push_ui_log(&mut self, msg: &str) {
        if self.ui_logs.len() >= 100 {
            self.ui_logs.pop_front();
        }
        let ts = Utc::now().format("%H:%M:%S");
        self.ui_logs.push_back(format!("[{}] {}", ts, msg));
    }

    fn save_config(&mut self) {
        if let Err(e) = self.manager.config.save(&self.config_path) {
            self.set_notice(false, format!("保存偏好设置失败: {}", e));
        }
    }

    /// 统一开启或关闭自动值守开关，并同步持久化至配置文件。
    fn apply_monitor_switch(&mut self, enable: bool, now: chrono::DateTime<Utc>) {
        self.manager.config.auto_start_monitor = enable;
        self.settings_draft.auto_start_monitor = enable;
        if enable {
            let logs_dir = self.manager.config.monitor.logs_dir.clone();
            let count = self.monitor.start(&logs_dir, now);
            self.last_poll_instant = std::time::Instant::now();
            self.set_notice(true, format!("已开启全自动值守，监听 {} 个日志文件", count));
        } else {
            self.monitor.stop(now);
            self.set_notice(true, "已关闭日志自动值守");
        }
        self.save_config();
    }

    /// 统一的“刷新全部账号额度”触发逻辑：
    /// 若桌面端有未收录账号且允许自动入库则先收录入库，随后统一后台实时刷新全部已收录账号配额。
    fn trigger_refresh_or_capture(&mut self, ctx: &egui::Context) {
        self.refresh_state();
        if self.has_untracked_logged_in_account() {
            if self.manager.config.auto_capture_new_login
                && (self.manager.config.hot_capture_without_stopping
                    || !self.desktop_state.is_running())
            {
                self.spawn_capture(
                    ctx,
                    String::new(),
                    PlanTier::Unknown,
                    String::new(),
                    None,
                    false,
                );
                return;
            }
        }
        if !self.manager.index.profiles.is_empty() {
            self.spawn_quota_sync(ctx, None, false);
        } else if self.desktop_state.scope_id.is_some() {
            self.set_notice(false, "当前账号尚未收录，请先点击「一键收录当前号」");
        } else {
            self.set_notice(false, "请先在 Antigravity 桌面端登录账号");
        }
    }

    /// 将当前选定或新账号的收录动作放入后台线程执行，界面绝不阻塞。
    fn spawn_capture(
        &mut self,
        ctx: &egui::Context,
        alias: String,
        tier: PlanTier,
        notes: String,
        overwrite_id: Option<String>,
        silent: bool,
    ) {
        if self.busy_label.is_some() {
            return;
        }
        self.cancel_quota_sync.store(true, Ordering::SeqCst);
        self.busy_label = Some(if silent {
            "正在自动收录新登录账号".to_string()
        } else if self.manager.config.hot_capture_without_stopping {
            "正在无感收录账号快照".to_string()
        } else {
            "正在安全收录账号快照".to_string()
        });

        let cfg = self.manager.config.clone();
        let tx = self.worker_tx.clone();
        let ctx_clone = ctx.clone();
        let op_lock = Arc::clone(&self.cred_op_lock);

        std::thread::spawn(move || {
            let _guard = op_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _sys_lock = SystemCredentialMutex::lock_global();
            let res = AccountManager::new(cfg, WindowsProcessController, WindowsCredentialStore)
                .map_err(|e| e.to_string())
                .and_then(|mut mgr| {
                    mgr.capture_current_account(
                        &alias,
                        tier,
                        &notes,
                        None,
                        overwrite_id.as_deref(),
                        true,
                    )
                    .map_err(|e| e.to_string())
                });
            let _ = tx.send(WorkerMessage::Captured { silent, result: res });
            ctx_clone.request_repaint();
        });
    }

    /// 后台线程执行一键原子切号与重启（包含托盘驻留强退与残留清理）。
    fn spawn_switch(&mut self, ctx: &egui::Context, profile_id: String, alias: String) {
        if self.busy_label.is_some() {
            return;
        }
        self.cancel_quota_sync.store(true, Ordering::SeqCst);
        self.busy_label = Some(format!("正在切换至「{}」", alias));

        let cfg = self.manager.config.clone();
        let tx = self.worker_tx.clone();
        let ctx_clone = ctx.clone();
        let op_lock = Arc::clone(&self.cred_op_lock);

        std::thread::spawn(move || {
            let _guard = op_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _sys_lock = SystemCredentialMutex::lock_global();
            let res = AccountManager::new(cfg, WindowsProcessController, WindowsCredentialStore)
                .map_err(|e| e.to_string())
                .and_then(|mut mgr| mgr.switch_to_profile(&profile_id).map_err(|e| e.to_string()));
            let _ = tx.send(WorkerMessage::Switched(res));
            ctx_clone.request_repaint();
        });
    }

    /// 后台线程执行清态并拉起 Antigravity 登录新号。
    fn spawn_prepare_fresh_login(&mut self, ctx: &egui::Context) {
        if self.busy_label.is_some() {
            return;
        }
        self.cancel_quota_sync.store(true, Ordering::SeqCst);
        self.busy_label = Some("正在安全清态并重启桌面端".to_string());

        let cfg = self.manager.config.clone();
        let tx = self.worker_tx.clone();
        let ctx_clone = ctx.clone();
        let op_lock = Arc::clone(&self.cred_op_lock);

        std::thread::spawn(move || {
            let _guard = op_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _sys_lock = SystemCredentialMutex::lock_global();
            let res = AccountManager::new(cfg, WindowsProcessController, WindowsCredentialStore)
                .map_err(|e| e.to_string())
                .and_then(|mut mgr| mgr.prepare_fresh_login().map_err(|e| e.to_string()));
            let _ = tx.send(WorkerMessage::PreparedFreshLogin(res));
            ctx_clone.request_repaint();
        });
    }

    /// 后台线程回滚上一次切换或清态前的状态。
    fn spawn_rollback(&mut self, ctx: &egui::Context) {
        if self.busy_label.is_some() {
            return;
        }
        self.cancel_quota_sync.store(true, Ordering::SeqCst);
        self.busy_label = Some("正在还原最近回滚点".to_string());

        let cfg = self.manager.config.clone();
        let tx = self.worker_tx.clone();
        let ctx_clone = ctx.clone();
        let op_lock = Arc::clone(&self.cred_op_lock);

        std::thread::spawn(move || {
            let _guard = op_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _sys_lock = SystemCredentialMutex::lock_global();
            let res = AccountManager::new(cfg, WindowsProcessController, WindowsCredentialStore)
                .map_err(|e| e.to_string())
                .and_then(|mut mgr| mgr.rollback_last_switch().map_err(|e| e.to_string()));
            let _ = tx.send(WorkerMessage::RolledBack(res));
            ctx_clone.request_repaint();
        });
    }

    /// 判断本机是否已具备可调用的官方 `agy` CLI 可执行文件。
    fn is_official_cli_ready(&self) -> bool {
        self.manager
            .config
            .agy_cli_path
            .as_ref()
            .map(|p| p.is_file())
            .unwrap_or(false)
            || detect_official_agy_cli().is_some()
    }

    /// 后台线程一键检测/官方自动安装 `agy-cli` 并打通开箱即用环境。
    fn spawn_one_click_setup(&mut self, ctx: &egui::Context, auto_triggered: bool) {
        if self.busy_label.is_some() {
            return;
        }
        self.cancel_quota_sync.store(true, Ordering::SeqCst);
        self.busy_label = Some(if self.is_official_cli_ready() {
            "正在一键校验配置官方环境".to_string()
        } else {
            "正在从官方自动安装 agy-cli".to_string()
        });

        let cli_path = self.manager.config.agy_cli_path.clone();
        let tx = self.worker_tx.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let result = install_or_verify_official_agy_cli(cli_path.as_deref());
            let _ = tx.send(WorkerMessage::OneClickConfigured {
                auto_triggered,
                result,
            });
            ctx_clone.request_repaint();
        });
    }

    /// 后台无阻塞异步同步全部账号（或指定单个账号）的官方实时配额。
    /// 不阻塞界面切换/编辑操作，并在轮询完成后通过 RAII 守卫 100% 还原桌面端当前激活凭据。
    fn spawn_quota_sync(
        &mut self,
        ctx: &egui::Context,
        target_profile_id: Option<String>,
        silent: bool,
    ) {
        if self.quota_sync_running || self.busy_label.is_some() {
            if !silent {
                self.set_notice(true, "后台正在实时同步账号配额，请稍候");
            }
            return;
        }
        if self.manager.index.profiles.is_empty() {
            return;
        }

        self.quota_sync_running = true;
        self.cancel_quota_sync.store(false, Ordering::SeqCst);
        self.last_cli_sync_instant = std::time::Instant::now();
        self.quota_sync_status = Some("正在实时同步账号配额...".to_string());

        let cfg = self.manager.config.clone();
        let tx = self.worker_tx.clone();
        let ctx_clone = ctx.clone();
        let op_lock = Arc::clone(&self.cred_op_lock);
        let cancel_flag = Arc::clone(&self.cancel_quota_sync);

        std::thread::spawn(move || {
            let _guard = op_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _sys_lock = SystemCredentialMutex::lock_global();
            if cancel_flag.load(Ordering::SeqCst) {
                let _ = tx.send(WorkerMessage::QuotaBatchFinished {
                    silent: true,
                    updated_count: 0,
                    total_count: 0,
                    errors: Vec::new(),
                });
                ctx_clone.request_repaint();
                return;
            }

            match AccountManager::new(cfg, WindowsProcessController, WindowsCredentialStore) {
                Ok(mut mgr) => {
                    if let Some(pid) = target_profile_id {
                        match mgr
                            .refresh_profile_quota_with_probe(&pid, try_read_official_cli_quota_verified)
                        {
                            Ok(profile) => {
                                let _ = tx.send(WorkerMessage::QuotaProfileSynced {
                                    current: 1,
                                    total: 1,
                                    profile,
                                });
                                let _ = tx.send(WorkerMessage::QuotaBatchFinished {
                                    silent,
                                    updated_count: 1,
                                    total_count: 1,
                                    errors: Vec::new(),
                                });
                            }
                            Err(e) => {
                                let _ = tx.send(WorkerMessage::QuotaBatchFinished {
                                    silent,
                                    updated_count: 0,
                                    total_count: 1,
                                    errors: vec![e],
                                });
                            }
                        }
                    } else {
                        let total_count = mgr.index.profiles.len();
                        let tx_step = tx.clone();
                        let ctx_step = ctx_clone.clone();
                        let cancel_step = Arc::clone(&cancel_flag);
                        let (updated_count, errors) = mgr.refresh_all_profiles_quota_with_probe(
                            try_read_official_cli_quota_verified,
                            move |current, total, profile| {
                                let _ = tx_step.send(WorkerMessage::QuotaProfileSynced {
                                    current,
                                    total,
                                    profile: profile.clone(),
                                });
                                ctx_step.request_repaint();
                                !cancel_step.load(Ordering::SeqCst)
                            },
                        );
                        let _ = tx.send(WorkerMessage::QuotaBatchFinished {
                            silent,
                            updated_count,
                            total_count,
                            errors,
                        });
                    }
                }
                Err(e) => {
                    let _ = tx.send(WorkerMessage::QuotaBatchFinished {
                        silent,
                        updated_count: 0,
                        total_count: 0,
                        errors: vec![e.to_string()],
                    });
                }
            }
            ctx_clone.request_repaint();
        });
    }

    /// 在主线程消费后台任务回执并刷新桌面观测状态。
    fn drain_worker_messages(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.worker_rx.try_recv() {
            match msg {
                WorkerMessage::Captured { silent, result } => {
                    self.busy_label = None;
                    match result {
                        Ok(profile) => {
                            self.awaiting_new_login = false;
                            self.pending_new_scope = None;
                            if let Some(sc) = &profile.scope_id {
                                self.auto_captured_scopes.insert(sc.clone());
                            }
                            self.refresh_state();
                            let prefix = if silent { "已自动收录账号" } else { "已保存账号快照" };
                            self.set_notice(true, format!("{}「{}」", prefix, profile.alias));
                            // 收录完成后立即自动同步全部账号最新官方配额
                            self.spawn_quota_sync(ctx, None, true);
                        }
                        Err(err) => {
                            if !silent {
                                self.set_notice(false, format!("收录失败: {}", err));
                            }
                        }
                    }
                }
                WorkerMessage::Switched(res) => {
                    self.busy_label = None;
                    match res {
                        Ok(outcome) => {
                            self.awaiting_new_login = false;
                            self.pending_new_scope = None;
                            self.last_switch_instant = Some(std::time::Instant::now());
                            self.refresh_state();
                            let _ = self.manager.refresh_active_auto_quota(Utc::now());
                            self.set_notice(
                                true,
                                format!(
                                    "已切换至「{}」{}",
                                    outcome.target_profile.alias,
                                    if outcome.restarted {
                                        "并重启桌面端"
                                    } else {
                                        ""
                                    }
                                ),
                            );
                            // 切号刚完成后的 15 秒保护期内，只零凭据直刷刚刚切换到的激活号，避免临时切凭据干扰桌面端冷启动登录
                            self.spawn_quota_sync(ctx, Some(outcome.target_profile.id), true);
                        }
                        Err(err) => self.set_notice(false, format!("切换失败: {}", err)),
                    }
                }
                WorkerMessage::PreparedFreshLogin(res) => {
                    self.busy_label = None;
                    match res {
                        Ok(restarted) => {
                            self.awaiting_new_login = true;
                            self.pending_new_scope = None;
                            self.auto_captured_scopes.clear();
                            self.refresh_state();
                            let notice =
                                match (restarted, self.manager.config.auto_capture_new_login) {
                                    (true, true) => "已清态并重启桌面端，登录新号后将自动收录入库",
                                    (false, true) => "已清理当前登录态，请在桌面端登录新号",
                                    (true, false) => {
                                        "已清态并重启桌面端，登录新号后请点击「一键收录当前号」"
                                    }
                                    (false, false) => {
                                        "已清理当前登录态，登录新号后请点击「一键收录当前号」"
                                    }
                                };
                            self.set_notice(true, notice);
                        }
                        Err(err) => self.set_notice(false, format!("清态失败: {}", err)),
                    }
                }
                WorkerMessage::RolledBack(res) => {
                    self.busy_label = None;
                    match res {
                        Ok(dir) => {
                            self.refresh_state();
                            self.set_notice(true, format!("已恢复至回滚点: {}", dir.display()));
                        }
                        Err(err) => self.set_notice(false, format!("回滚失败: {}", err)),
                    }
                }
                WorkerMessage::OneClickConfigured {
                    auto_triggered,
                    result,
                } => {
                    self.busy_label = None;
                    match result {
                        Ok(report) => {
                            self.cli_version_label = report.version.clone();
                            self.manager.config.agy_cli_path = Some(report.cli_path.clone());
                            if !auto_triggered {
                                // 用户主动点击首页“一键配置”时，同步开启推荐的开箱即用自动化策略
                                self.manager.config.hot_capture_without_stopping = true;
                                self.manager.config.auto_capture_new_login = true;
                                self.manager.config.auto_clipboard_quota_sync = true;
                                self.manager.config.auto_start_monitor = true;
                                if !self.monitor.is_running() {
                                    let logs_dir = self.manager.config.monitor.logs_dir.clone();
                                    self.monitor.start(&logs_dir, Utc::now());
                                    self.last_poll_instant = std::time::Instant::now();
                                }
                            }
                            self.settings_draft = SettingsDraft::from_config(&self.manager.config);
                            self.save_config();
                            self.refresh_state();

                            let ver_txt = report
                                .version
                                .as_deref()
                                .map(|v| format!(" (v{})", v))
                                .unwrap_or_default();
                            let msg = if report.freshly_installed {
                                format!("已从官方自动安装 agy-cli{} 并完成开箱即用配置", ver_txt)
                            } else if auto_triggered {
                                format!("官方 agy-cli{} 自动配置就绪", ver_txt)
                            } else {
                                format!("一键配置完成：官方 agy-cli{} 与自动值守已就绪", ver_txt)
                            };
                            self.set_notice(true, msg);

                            // 一键打通后：若有未收录新号且允许自动收录则先收录，否则直接同步全部已收录账号实时额度
                            if self.manager.config.auto_capture_new_login
                                && self.has_untracked_logged_in_account()
                                && (self.manager.config.hot_capture_without_stopping
                                    || !self.desktop_state.is_running())
                            {
                                if let Some(sc) = self.desktop_state.scope_id.clone() {
                                    self.auto_captured_scopes.insert(sc);
                                }
                                self.spawn_capture(
                                    ctx,
                                    String::new(),
                                    PlanTier::Unknown,
                                    String::new(),
                                    None,
                                    auto_triggered,
                                );
                            } else if !self.manager.index.profiles.is_empty() {
                                self.spawn_quota_sync(ctx, None, auto_triggered);
                            }
                        }
                        Err(err) => self.set_notice(false, err),
                    }
                }
                WorkerMessage::QuotaProfileSynced {
                    current,
                    total,
                    profile,
                } => {
                    self.quota_sync_status =
                        Some(format!("正在同步全部账号配额 {}/{}", current, total));
                    if let Some(slot) = self
                        .manager
                        .index
                        .profiles
                        .iter_mut()
                        .find(|p| p.id == profile.id)
                    {
                        *slot = profile;
                    }
                }
                WorkerMessage::QuotaBatchFinished {
                    silent,
                    updated_count,
                    total_count,
                    errors,
                } => {
                    self.quota_sync_running = false;
                    self.quota_sync_status = None;
                    self.last_cli_sync_instant = std::time::Instant::now();
                    self.refresh_state();
                    if errors.is_empty() {
                        if updated_count > 0 && !silent {
                            self.set_notice(
                                true,
                                format!("已实时同步全部 {}/{} 个账号官方配额", updated_count, total_count),
                            );
                        } else if updated_count > 0 {
                            self.push_ui_log(&format!(
                                "后台自动同步完成：{}/{} 个账号已更新至最新官方配额",
                                updated_count, total_count
                            ));
                        }
                    } else {
                        let summary = errors.join("；");
                        if silent {
                            self.push_ui_log(&format!(
                                "后台同步部分账号跳过 ({}/{}): {}",
                                updated_count, total_count, summary
                            ));
                        } else {
                            self.set_notice(
                                updated_count > 0,
                                format!(
                                    "已同步 {}/{} 个账号（{}）",
                                    updated_count, total_count, summary
                                ),
                            );
                        }
                    }
                }
            }
        }
    }

    /// 自动化后台心跳：剪贴板 `/usage` 感知、新登录自动热收录、本地日志限流与恢复检测。
    fn tick_automation(&mut self, ctx: &egui::Context) {
        if self.busy_label.is_some() {
            return;
        }

        let now = Utc::now();

        // 1. 每 1.5 秒轻量执行剪贴板监听与新登录识别
        if self.last_automation_instant.elapsed() >= std::time::Duration::from_millis(1500) {
            self.last_automation_instant = std::time::Instant::now();
            self.desktop_state = self.manager.inspect_desktop();

            if self.manager.config.auto_clipboard_quota_sync {
                if let Some(clip_quota) = self.clipboard_watcher.poll_clipboard_quota(now) {
                    if let Some(active) = self.manager.match_active_profile(&self.desktop_state).cloned() {
                        if let Ok(updated) = self.manager.update_quota(&active.id, clip_quota) {
                            self.set_notice(
                                true,
                                format!("已从剪贴板自动同步「{}」最新额度", updated.alias),
                            );
                        }
                    }
                }
            }

            let allow_background_capture = self.manager.config.auto_capture_new_login
                && (self.manager.config.hot_capture_without_stopping
                    || !self.desktop_state.is_running());
            if allow_background_capture {
                if let Some(scope) = self.desktop_state.scope_id.clone() {
                    let already_saved = self
                        .manager
                        .index
                        .profiles
                        .iter()
                        .any(|p| p.scope_id.as_deref() == Some(scope.as_str()));
                    if !already_saved && !self.auto_captured_scopes.contains(&scope) {
                        let ready = match &mut self.pending_new_scope {
                            Some((prev, hits)) if prev == &scope => {
                                *hits = hits.saturating_add(1);
                                *hits >= 2
                            }
                            _ => {
                                self.pending_new_scope = Some((scope.clone(), 1));
                                false
                            }
                        };
                        if ready && self.desktop_state.email.is_some() {
                            self.auto_captured_scopes.insert(scope);
                            self.pending_new_scope = None;
                            self.spawn_capture(
                                ctx,
                                String::new(),
                                PlanTier::Unknown,
                                String::new(),
                                None,
                                true,
                            );
                        }
                    } else {
                        self.pending_new_scope = None;
                    }
                }
            } else {
                self.pending_new_scope = None;
            }
        }

        // 2. 每 5 秒检查一次日志限流状态及限流到期自动回血
        if self.last_quota_refresh_instant.elapsed() >= std::time::Duration::from_secs(5) {
            self.last_quota_refresh_instant = std::time::Instant::now();
            if let Some(updated) = self.manager.refresh_active_auto_quota(now) {
                self.push_ui_log(&format!(
                    "自动额度更新：「{}」来源={}",
                    updated.alias,
                    updated.quota.source.display_name()
                ));
            }
        }

        // 3. 后台全账号实时配额自动同步（每 120 秒常规全量同步，或遇到刚到点重置/未获取窗口超过 45 秒即自动重刷）
        // 切号刚完成 15 秒冷启动保护期内跳过跨号轮询，确保新拉起的桌面端平稳加载当前号凭据
        let switch_settled = self
            .last_switch_instant
            .map(|t| t.elapsed() >= std::time::Duration::from_secs(15))
            .unwrap_or(true);
        let need_reset_reprobe = self.last_cli_sync_instant.elapsed()
            >= std::time::Duration::from_secs(45)
            && self
                .manager
                .index
                .profiles
                .iter()
                .any(|p| p.quota.has_unfetched_or_elapsed_window(now));
        let due_periodic_sync =
            self.last_cli_sync_instant.elapsed() >= std::time::Duration::from_secs(120);

        if switch_settled
            && (need_reset_reprobe || due_periodic_sync)
            && !self.quota_sync_running
            && !self.manager.index.profiles.is_empty()
            && self.is_official_cli_ready()
        {
            self.last_cli_sync_instant = std::time::Instant::now();
            self.spawn_quota_sync(ctx, None, true);
        }
    }

    fn tick_monitor_if_due(&mut self) {
        if self.busy_label.is_some() || !self.monitor.is_running() {
            return;
        }
        if matches!(self.monitor.phase, MonitorPhase::QuotaHitWaitingIdle { .. }) {
            self.cancel_quota_sync.store(true, Ordering::SeqCst);
        }
        if self.quota_sync_running {
            return;
        }
        let interval = std::time::Duration::from_millis(
            self.manager.config.monitor.poll_interval_ms.max(250),
        );
        if self.last_poll_instant.elapsed() < interval {
            return;
        }
        self.last_poll_instant = std::time::Instant::now();

        let res = self.monitor.poll_once(&mut self.manager, Utc::now());
        for ev in res.events {
            match ev {
                MonitorEvent::QuotaHitDetected { matched_line } => {
                    self.set_notice(
                        false,
                        format!("捕获到额度不足信号，正在确认任务停止: {}", matched_line),
                    );
                }
                MonitorEvent::RecoveredCancelled => {
                    self.set_notice(true, "检测到任务已恢复执行，已取消自动切号");
                }
                MonitorEvent::DryRunWouldSwitch {
                    target_alias,
                    reason,
                } => {
                    self.set_notice(
                        true,
                        format!("演练命中：满足条件将切往「{}」（{}）", target_alias, reason),
                    );
                }
                MonitorEvent::AutoSwitched {
                    from_alias,
                    to_alias,
                    restarted,
                } => {
                    self.desktop_state = self.manager.inspect_desktop();
                    self.set_notice(
                        true,
                        format!(
                            "已自动从「{}」切换至「{}」{}",
                            from_alias.unwrap_or_else(|| "原账号".to_string()),
                            to_alias,
                            if restarted { "并重启桌面端" } else { "" }
                        ),
                    );
                }
                MonitorEvent::Alert(msg) => {
                    self.set_notice(false, msg);
                }
            }
        }
    }
}

impl eframe::App for SwitcherApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_worker_messages(ctx);
        self.tick_automation(ctx);
        self.tick_monitor_if_due();

        let refresh_ms = if self.busy_label.is_some() { 100 } else { 1000 };
        ctx.request_repaint_after(std::time::Duration::from_millis(refresh_ms));

        let pal = Palette::of(self.manager.config.dark_mode);
        let now = Utc::now();

        self.render_top_navbar(ctx, &pal);
        self.render_bottom_bar(ctx, &pal);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(pal.bg_canvas)
                    .inner_margin(egui::Margin::symmetric(28.0, 22.0)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    // 居中苹果式 980px 舞台容器，大屏时两侧保持呼吸留白
                    let stage_w = ui.available_width().min(MAX_STAGE_WIDTH);
                    ui.vertical_centered(|ui| {
                        ui.allocate_ui_with_layout(
                            Vec2::new(stage_w, 0.0),
                            egui::Layout::top_down(Align::Min),
                            |ui| match self.active_tab {
                                NavTab::Accounts => self.render_accounts_workspace(ui, ctx, &pal, now),
                                NavTab::Monitor => self.render_monitor_workspace(ui, ctx, &pal, now),
                                NavTab::Settings => self.render_settings_workspace(ui, ctx, &pal),
                            },
                        );
                    });
                });
            });

        // 居中的自绘苹果风 Sheet 浮层（取代丑陋原生可拖动窗口）
        self.render_edit_sheet(ctx, &pal);
        self.render_delete_sheet(ctx, &pal);
    }
}

impl SwitcherApp {
    /// 顶部纯净导航栏：左品牌徽标，中苹果胶囊分段器，右连接状态与外观切换。
    fn render_top_navbar(&mut self, ctx: &egui::Context, pal: &Palette) {
        egui::TopBottomPanel::top("apsis_apple_navbar")
            .frame(
                egui::Frame::none()
                    .fill(pal.bg_surface)
                    .stroke(Stroke::new(1.0_f32, pal.border))
                    .inner_margin(egui::Margin::symmetric(28.0, 12.0)),
            )
            .show(ctx, |ui| {
                let stage_w = ui.available_width().min(MAX_STAGE_WIDTH);
                ui.vertical_centered(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(stage_w, 32.0),
                        egui::Layout::left_to_right(Align::Center),
                        |ui| {
                            draw_apsis_nav_mark(ui, pal);
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new("Apsis")
                                    .size(FONT_WORDMARK)
                                    .family(bold_family())
                                    .color(pal.text_primary),
                            );

                            ui.add_space(28.0);

                            let prev_tab = self.active_tab;
                            apple_segmented_control(
                                ui,
                                pal,
                                &mut self.active_tab,
                                &[
                                    (NavTab::Accounts, "账号概览"),
                                    (NavTab::Monitor, "自动值守"),
                                    (NavTab::Settings, "偏好设置"),
                                ],
                            );
                            if self.active_tab == NavTab::Settings && prev_tab != NavTab::Settings {
                                self.settings_draft =
                                    SettingsDraft::from_config(&self.manager.config);
                            }

                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                let theme_label = if self.manager.config.dark_mode {
                                    "浅色外观"
                                } else {
                                    "深色外观"
                                };
                                if apple_secondary_pill(ui, pal, theme_label, 28.0).clicked() {
                                    self.manager.config.dark_mode = !self.manager.config.dark_mode;
                                    apply_theme(ctx, self.manager.config.dark_mode);
                                    self.save_config();
                                }

                                ui.add_space(6.0);
                                let is_busy = self.busy_label.is_some();
                                ui.add_enabled_ui(!is_busy, |ui| {
                                    if apple_link_button(ui, pal, "刷新额度").clicked() {
                                        self.trigger_refresh_or_capture(ctx);
                                    }
                                });

                                ui.add_space(12.0);
                                let (dot_color, proc_text) = if let Some(busy) = &self.busy_label {
                                    (pal.blue, busy.clone())
                                } else if let Some(sync_msg) = &self.quota_sync_status {
                                    (pal.blue, sync_msg.clone())
                                } else if self.desktop_state.is_running() {
                                    (pal.green, "桌面端已连接".to_string())
                                } else {
                                    (pal.text_tertiary, "桌面端未运行".to_string())
                                };
                                status_dot(ui, dot_color);
                                ui.label(
                                    RichText::new(proc_text)
                                        .size(FONT_META)
                                        .color(pal.text_secondary),
                                );
                            });
                        },
                    );
                });
            });
    }

    /// 底部轻量状态条与可折叠运行日志。
    fn render_bottom_bar(&mut self, ctx: &egui::Context, pal: &Palette) {
        egui::TopBottomPanel::bottom("apsis_apple_bottom_bar")
            .frame(
                egui::Frame::none()
                    .fill(pal.bg_surface)
                    .stroke(Stroke::new(1.0_f32, pal.border))
                    .inner_margin(egui::Margin::symmetric(28.0, 9.0)),
            )
            .show(ctx, |ui| {
                let stage_w = ui.available_width().min(MAX_STAGE_WIDTH);
                ui.vertical_centered(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(stage_w, 0.0),
                        egui::Layout::top_down(Align::Min),
                        |ui| {
                            ui.horizontal(|ui| {
                                let privacy_on = self.manager.config.privacy_mask_enabled;
                                let left_max_w = (stage_w - 92.0).max(160.0);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(left_max_w, 18.0),
                                    egui::Layout::left_to_right(Align::Center),
                                    |ui| {
                                        if let Some((ok, msg)) = &self.status_notice {
                                            status_dot(ui, if *ok { pal.green } else { pal.red });
                                            let display_msg = if privacy_on {
                                                redact_emails_in_text(msg)
                                            } else {
                                                msg.clone()
                                            };
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(display_msg)
                                                        .size(FONT_META)
                                                        .color(pal.text_primary),
                                                )
                                                .truncate(),
                                            );
                                        } else {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(
                                                        "零反代纯本地直切引擎 · 对话记录与工作区始终隔离保护",
                                                    )
                                                    .size(FONT_META)
                                                    .color(pal.text_secondary),
                                                )
                                                .truncate(),
                                            );
                                        }
                                    },
                                );

                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    let lbl = if self.logs_expanded {
                                        "收起日志"
                                    } else {
                                        "运行日志"
                                    };
                                    if apple_link_button(ui, pal, lbl).clicked() {
                                        self.logs_expanded = !self.logs_expanded;
                                    }
                                });
                            });

                            if self.logs_expanded {
                                let privacy_on = self.manager.config.privacy_mask_enabled;
                                ui.add_space(8.0);
                                draw_hairline(ui, pal.border);
                                ui.add_space(8.0);
                                egui::ScrollArea::vertical()
                                    .max_height(130.0)
                                    .stick_to_bottom(true)
                                    .show(ui, |ui| {
                                        for line in &self.ui_logs {
                                            let display_line = if privacy_on {
                                                redact_emails_in_text(line)
                                            } else {
                                                line.clone()
                                            };
                                            ui.label(
                                                RichText::new(display_line)
                                                    .size(FONT_META)
                                                    .color(pal.text_secondary),
                                            );
                                        }
                                        if !self.monitor.recent_logs.is_empty() {
                                            ui.add_space(4.0);
                                            ui.label(
                                                RichText::new("值守状态流水")
                                                    .size(FONT_META)
                                                    .family(bold_family())
                                                    .color(pal.text_primary),
                                            );
                                            for line in &self.monitor.recent_logs {
                                                let display_line = if privacy_on {
                                                    redact_emails_in_text(line)
                                                } else {
                                                    line.clone()
                                                };
                                                ui.label(
                                                    RichText::new(display_line)
                                                        .size(FONT_META)
                                                        .color(pal.text_secondary),
                                                );
                                            }
                                        }
                                    });
                            }
                        },
                    );
                });
            });
    }

    /// 视图 1：账号概览工作台（一键配置环境横幅 + 2-Up 自适应 Bento Hero 双大卡 + 2 列等宽账号矩阵）。
    fn render_accounts_workspace(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pal: &Palette,
        now: chrono::DateTime<Utc>,
    ) {
        let matched = self
            .manager
            .match_active_profile(&self.desktop_state)
            .cloned();
        let is_busy = self.busy_label.is_some();

        // 顶部横幅：首页「一键配置（官方自动安装 agy-cli · 打开即用）」
        let cli_ready = self.is_official_cli_ready();
        egui::Frame::none()
            .fill(pal.bg_surface)
            .rounding(Rounding::same(18.0))
            .stroke(Stroke::new(1.0_f32, pal.border))
            .shadow(pal.card_shadow)
            .inner_margin(egui::Margin::symmetric(20.0, 13.0))
            .show(ui, |ui| {
                let avail_w = ui.available_width();
                ui.set_min_width(avail_w);
                let btn_reserve_w = if cli_ready { 108.0 } else { 228.0 };
                let left_w = (avail_w - btn_reserve_w - 16.0).max(160.0);

                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(left_w, 0.0),
                        egui::Layout::left_to_right(Align::Center),
                        |ui| {
                            status_dot(ui, if cli_ready { pal.green } else { pal.amber });
                            ui.add_space(4.0);
                            ui.vertical(|ui| {
                                ui.set_max_width((left_w - 22.0).max(120.0));
                                let title = if cli_ready {
                                    if let Some(ver) = &self.cli_version_label {
                                        format!("官方环境已就绪 (agy v{})", ver)
                                    } else {
                                        "官方开箱即用环境已就绪".to_string()
                                    }
                                } else {
                                    "官方配额引擎待配置".to_string()
                                };
                                let subtitle = if cli_ready {
                                    "免登录实时配额 · 无感热收录 · 日志自动值守均已打通，可随时点击右侧一键自检同步"
                                } else {
                                    "尚未安装官方 agy-cli，点击右侧一键从官方源自动安装，打开即用免登录查额度"
                                };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(title)
                                            .size(FONT_BODY)
                                            .family(bold_family())
                                            .color(pal.text_primary),
                                    )
                                    .truncate(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(subtitle)
                                            .size(FONT_META)
                                            .color(pal.text_secondary),
                                    )
                                    .truncate(),
                                );
                            });
                        },
                    );

                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(!is_busy, |ui| {
                            if cli_ready {
                                if apple_secondary_pill(ui, pal, "一键配置", 30.0).clicked() {
                                    self.spawn_one_click_setup(ctx, false);
                                }
                            } else if apple_primary_pill(ui, pal, "一键配置（官方安装 agy-cli）", 30.0).clicked() {
                                self.spawn_one_click_setup(ctx, false);
                            }
                        });
                    });
                });
            });

        ui.add_space(14.0);

        // 上半区：2-Up Hero Bento 双大卡（解除 250px 硬编码高度，内容驱动自适应高度，右卡变化时左卡单向同步等高）
        let gap = 16.0;
        let col_w = ((ui.available_width() - gap) * 0.5).max(320.0);
        let hero_right_h_id = Id::new("apsis_hero_right_h");
        let synced_left_min_h = ctx
            .data(|d| d.get_temp::<f32>(hero_right_h_id))
            .unwrap_or(224.0)
            .max(220.0);

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;

            // 左 Hero 卡：当前桌面会话 + 一键隐藏隐私按钮 + 零弹窗一键收录 / 登录新号
            ui.allocate_ui_with_layout(
                Vec2::new(col_w, 0.0),
                egui::Layout::top_down(Align::Min),
                |ui| {
                    apple_bento_card(pal, 22.0, false).show(ui, |ui| {
                        let inner_w = col_w - 48.0;
                        let privacy_on = self.manager.config.privacy_mask_enabled;
                        ui.set_min_size(Vec2::new(inner_w, synced_left_min_h));
                        ui.set_max_width(inner_w);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("当前桌面会话")
                                    .size(FONT_META)
                                    .family(bold_family())
                                    .color(pal.text_secondary),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if apple_privacy_pill(ui, pal, privacy_on).clicked() {
                                    self.manager.config.privacy_mask_enabled = !privacy_on;
                                    self.save_config();
                                    let tip = if self.manager.config.privacy_mask_enabled {
                                        "已开启隐私模糊马赛克保护"
                                    } else {
                                        "已恢复显示隐私信息"
                                    };
                                    self.set_notice(true, tip);
                                }
                            });
                        });
                        ui.add_space(6.0);

                        let hero_title = matched
                            .as_ref()
                            .map(|p| p.alias.clone())
                            .or_else(|| {
                                self.desktop_state
                                    .email
                                    .as_deref()
                                    .and_then(|m| m.split('@').next().map(str::to_string))
                            })
                            .unwrap_or_else(|| {
                                if self.awaiting_new_login {
                                    "等待新号登录".to_string()
                                } else {
                                    "尚未登录账号".to_string()
                                }
                            });
                        if privacy_on
                            && alias_exposes_email(&hero_title, self.desktop_state.email.as_deref())
                        {
                            draw_mosaic_blur_pill(
                                ui,
                                pal,
                                self.manager.config.dark_mode,
                                176.0,
                                28.0,
                                stable_hash_u64(&hero_title),
                            );
                        } else {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&hero_title)
                                        .size(FONT_HERO_TITLE)
                                        .family(bold_family())
                                        .color(pal.text_primary),
                                )
                                .truncate(),
                            );
                        }
                        ui.add_space(4.0);

                        if let Some(email) = &self.desktop_state.email {
                            let suffix = if let Some(p) = &matched {
                                format!("  ·  {}", p.tier.display_name())
                            } else {
                                "  ·  尚未收录".to_string()
                            };
                            if privacy_on {
                                ui.horizontal(|ui| {
                                    draw_mosaic_blur_pill(
                                        ui,
                                        pal,
                                        self.manager.config.dark_mode,
                                        154.0,
                                        16.0,
                                        stable_hash_u64(email),
                                    );
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(suffix)
                                                .size(FONT_BODY)
                                                .color(pal.text_secondary),
                                        )
                                        .truncate(),
                                    );
                                });
                            } else {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("{}{}", email, suffix))
                                            .size(FONT_BODY)
                                            .color(pal.text_secondary),
                                    )
                                    .truncate(),
                                );
                            }
                        } else {
                            let subhead = if self.desktop_state.is_running() {
                                "请在 Antigravity 窗口内完成 Google 账号登录"
                            } else {
                                "未检测到登录会话，可切换已有账号或登录新账号"
                            };
                            ui.add(
                                egui::Label::new(
                                    RichText::new(subhead)
                                        .size(FONT_BODY)
                                        .color(pal.text_secondary),
                                )
                                .truncate(),
                            );
                        }

                        ui.add_space(18.0);
                        ui.horizontal(|ui| {
                            let primary_text = if matched.is_some() {
                                "同步最新快照"
                            } else {
                                "一键收录当前号"
                            };
                            let overwrite_id = matched.as_ref().map(|p| p.id.clone());
                            ui.add_enabled_ui(!is_busy, |ui| {
                                if apple_primary_pill(ui, pal, primary_text, 36.0).clicked() {
                                    self.spawn_capture(
                                        ctx,
                                        String::new(),
                                        PlanTier::Unknown,
                                        String::new(),
                                        overwrite_id,
                                        false,
                                    );
                                }
                                ui.add_space(8.0);
                                if apple_secondary_pill(ui, pal, "登录新账号", 36.0).clicked() {
                                    self.spawn_prepare_fresh_login(ctx);
                                }
                            });
                        });

                        ui.add_space(10.0);
                        let hint = if self.manager.config.hot_capture_without_stopping {
                            "无感热收录已启用，收录或同步不中断当前对话与进程"
                        } else if self.manager.config.auto_stop_process {
                            "冷收录模式：收录或同步时将先安全关闭桌面端"
                        } else {
                            "冷收录手动停机模式：收录前需先手动退出桌面端"
                        };
                        ui.add(
                            egui::Label::new(
                                RichText::new(hint)
                                    .size(FONT_META)
                                    .color(pal.text_tertiary),
                            )
                            .truncate(),
                        );
                    });
                },
            );

            // 右 Hero 卡：34px 大号配额指标 + 苹果绿全自动值守一键开关
            ui.allocate_ui_with_layout(
                Vec2::new(col_w, 0.0),
                egui::Layout::top_down(Align::Min),
                |ui| {
                    let inner_w = col_w - 48.0;
                    let right_resp = apple_bento_card(pal, 22.0, false).show(ui, |ui| {
                        ui.set_min_size(Vec2::new(inner_w, 220.0));
                        ui.set_max_width(inner_w);

                        ui.horizontal(|ui| {
                            let title_max_w = (inner_w - 130.0).max(110.0);
                            ui.allocate_ui_with_layout(
                                Vec2::new(title_max_w, 22.0),
                                egui::Layout::left_to_right(Align::Center),
                                |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new("实时配额与自动值守")
                                                .size(FONT_META)
                                                .family(bold_family())
                                                .color(pal.text_secondary),
                                        )
                                        .truncate(),
                                    );
                                },
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                let mut monitor_on = self.monitor.is_running();
                                if apple_switch(ui, pal, &mut monitor_on) {
                                    self.apply_monitor_switch(monitor_on, now);
                                }
                                ui.add_space(10.0);
                                ui.add_enabled_ui(!is_busy, |ui| {
                                    if apple_link_button(ui, pal, "立即获取").clicked() {
                                        self.trigger_refresh_or_capture(ctx);
                                    }
                                });
                            });
                        });

                        ui.add_space(6.0);

                        if let Some(active) = &matched {
                            let s5 = QuotaSnapshot::effective_window_status(
                                active.quota.window_5h_percent,
                                active.quota.window_5h_reset_at,
                                now,
                            );
                            let sw = QuotaSnapshot::effective_window_status(
                                active.quota.window_weekly_percent,
                                active.quota.window_weekly_reset_at,
                                now,
                            );
                            let is_rl = active.quota.is_rate_limited(now);
                            let has_real_data =
                                is_rl || s5.effective_percent.is_some() || sw.effective_percent.is_some();

                            let (headline_metric, headline_color) = if is_rl {
                                ("已限流".to_string(), pal.red)
                            } else if let Some(v) = s5.effective_percent {
                                (format!("{:.0}%", v), pal.text_primary)
                            } else {
                                ("未获取".to_string(), pal.text_secondary)
                            };

                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(headline_metric)
                                        .size(FONT_METRIC_XL)
                                        .family(bold_family())
                                        .color(headline_color),
                                );
                                ui.add_space(10.0);
                                ui.vertical(|ui| {
                                    ui.add_space(6.0);
                                    let src_line = if has_real_data {
                                        format!("{} · 5小时可用上限", active.quota.source.display_name())
                                    } else {
                                        "正在后台自动同步全部账号官方实时配额".to_string()
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(src_line)
                                                .size(FONT_META)
                                                .color(pal.text_secondary),
                                        )
                                        .truncate(),
                                    );
                                    let sub_line = if has_real_data {
                                        s5.countdown_label.clone()
                                    } else {
                                        "基于官方 agy CLI 免登录实时查询".to_string()
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(sub_line)
                                                .size(FONT_META)
                                                .color(if s5.is_reset_elapsed {
                                                    pal.green
                                                } else {
                                                    pal.text_tertiary
                                                }),
                                        )
                                        .truncate(),
                                    );
                                });
                            });

                            ui.add_space(10.0);
                            if active.quota.has_dual_pool_buckets() {
                                render_dual_pool_compact_rows(ui, pal, &active.quota, now);
                            } else {
                                apple_quota_bar_row(
                                    ui,
                                    pal,
                                    "5小时窗口",
                                    s5.effective_percent,
                                    &s5.countdown_label,
                                    s5.is_reset_elapsed,
                                );
                                ui.add_space(8.0);
                                apple_quota_bar_row(
                                    ui,
                                    pal,
                                    "周配额窗口",
                                    sw.effective_percent,
                                    &sw.countdown_label,
                                    sw.is_reset_elapsed,
                                );
                            }
                        } else {
                            ui.label(
                                RichText::new("待收录")
                                    .size(FONT_METRIC_XL)
                                    .family(bold_family())
                                    .color(pal.text_secondary),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(
                                    "点击左侧一键收录后，Apsis 将自动调用官方 CLI 无感拉取 Gemini 与 Claude & GPT 实时配额。",
                                )
                                .size(FONT_BODY)
                                .color(pal.text_secondary),
                            );
                        }

                        ui.add_space(10.0);
                        let (dot_color, mon_text) = self.monitor_summary_text(pal, now);
                        ui.horizontal(|ui| {
                            status_dot(ui, dot_color);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(mon_text)
                                        .size(FONT_META)
                                        .color(pal.text_secondary),
                                )
                                .truncate(),
                            );
                        });
                    });

                    let measured_inner_h = (right_resp.response.rect.height() - 48.0).max(220.0);
                    ctx.data_mut(|d| d.insert_temp(hero_right_h_id, measured_inner_h));
                },
            );
        });

        ui.add_space(26.0);

        // 下半区标题栏：已收录账号 + 简洁排序与搜索
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("已收录账号 ({})", self.manager.index.profiles.len()))
                    .size(FONT_CARD_TITLE)
                    .family(bold_family())
                    .color(pal.text_primary),
            );
            ui.add_space(12.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.search_query)
                    .hint_text("筛选名称或邮箱")
                    .desired_width(180.0),
            );

            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                apple_segmented_control(
                    ui,
                    pal,
                    &mut self.sort_mode,
                    &[
                        (SortMode::QuotaHighFirst, SortMode::QuotaHighFirst.label()),
                        (SortMode::LastUsed, SortMode::LastUsed.label()),
                        (SortMode::AliasAsc, SortMode::AliasAsc.label()),
                    ],
                );
            });
        });

        ui.add_space(14.0);

        let active_id = matched.map(|p| p.id);
        let query = self.search_query.trim().to_ascii_lowercase();
        let mut profiles: Vec<AccountProfile> = self
            .manager
            .index
            .profiles
            .iter()
            .filter(|p| {
                if query.is_empty() {
                    return true;
                }
                p.alias.to_ascii_lowercase().contains(&query)
                    || p.email
                        .as_deref()
                        .map(|e| e.to_ascii_lowercase().contains(&query))
                        .unwrap_or(false)
                    || p.notes.to_ascii_lowercase().contains(&query)
            })
            .cloned()
            .collect();

        match self.sort_mode {
            SortMode::QuotaHighFirst => profiles.sort_by(|a, b| {
                let sa = a.quota.auto_select_score(now);
                let sb = b.quota.auto_select_score(now);
                sb.0.partial_cmp(&sa.0)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| sb.1.partial_cmp(&sa.1).unwrap_or(std::cmp::Ordering::Equal))
            }),
            SortMode::LastUsed => profiles.sort_by(|a, b| b.last_used_at.cmp(&a.last_used_at)),
            SortMode::AliasAsc => profiles.sort_by(|a, b| a.alias.cmp(&b.alias)),
        }

        if profiles.is_empty() {
            apple_bento_card(pal, 20.0, false).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add_space(28.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("尚未收录账号")
                            .size(FONT_CARD_TITLE)
                            .family(bold_family())
                            .color(pal.text_primary),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("在 Antigravity 登录账号后，Apsis 将自动识别收录，或点击上方「一键收录当前号」。")
                            .size(FONT_BODY)
                            .color(pal.text_secondary),
                    );
                });
                ui.add_space(28.0);
            });
            return;
        }

        // 2-Up 等宽 Bento 账号卡片网格
        let total_w = ui.available_width();
        let tile_w = ((total_w - gap) * 0.5).max(320.0);
        for pair in profiles.chunks(2) {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for profile in pair {
                    let is_active = active_id.as_deref() == Some(profile.id.as_str());
                    ui.allocate_ui_with_layout(
                        Vec2::new(tile_w, 0.0),
                        egui::Layout::top_down(Align::Min),
                        |ui| {
                            self.render_bento_account_tile(
                                ui,
                                ctx,
                                pal,
                                now,
                                profile,
                                is_active,
                                tile_w,
                            );
                        },
                    );
                }
            });
            ui.add_space(gap);
        }
    }

    /// 渲染单个 Apple Bento 风格账号卡片：纯净排版，隐去工程细节，大号额度一眼直达。
    fn render_bento_account_tile(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pal: &Palette,
        now: chrono::DateTime<Utc>,
        profile: &AccountProfile,
        is_active: bool,
        tile_w: f32,
    ) {
        let is_busy = self.busy_label.is_some();
        apple_bento_card(pal, 20.0, is_active).show(ui, |ui| {
            ui.set_min_width(tile_w - 48.0);

            // 顶栏：左账号名与邮箱（开启隐私隐藏时显示模糊马赛克条，未开启正常显示），右苹果蓝切换胶囊或当前激活状态
            let privacy_on = self.manager.config.privacy_mask_enabled;
            ui.horizontal(|ui| {
                let row_w = ui.available_width();
                let left_max_w = (row_w - 96.0).max(140.0);
                ui.vertical(|ui| {
                    ui.set_max_width(left_max_w);
                    if privacy_on
                        && alias_exposes_email(&profile.alias, profile.email.as_deref())
                    {
                        draw_mosaic_blur_pill(
                            ui,
                            pal,
                            self.manager.config.dark_mode,
                            140.0,
                            20.0,
                            stable_hash_u64(&profile.alias),
                        );
                    } else {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&profile.alias)
                                    .size(FONT_CARD_TITLE)
                                    .family(bold_family())
                                    .color(pal.text_primary),
                            )
                            .truncate(),
                        );
                    }
                    ui.add_space(2.0);
                    if let Some(email) = profile.email.as_deref() {
                        if privacy_on {
                            ui.horizontal(|ui| {
                                draw_mosaic_blur_pill(
                                    ui,
                                    pal,
                                    self.manager.config.dark_mode,
                                    136.0,
                                    14.5,
                                    stable_hash_u64(email),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!("  ·  {}", profile.tier.display_name()))
                                            .size(FONT_META)
                                            .color(pal.text_secondary),
                                    )
                                    .truncate(),
                                );
                            });
                        } else {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!(
                                        "{}  ·  {}",
                                        email,
                                        profile.tier.display_name()
                                    ))
                                    .size(FONT_META)
                                    .color(pal.text_secondary),
                                )
                                .truncate(),
                            );
                        }
                    } else {
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "未标注邮箱  ·  {}",
                                    profile.tier.display_name()
                                ))
                                .size(FONT_META)
                                .color(pal.text_secondary),
                            )
                            .truncate(),
                        );
                    }
                });

                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled_ui(!is_busy, |ui| {
                        if is_active {
                            ui.label(
                                RichText::new("当前使用中")
                                    .size(FONT_BODY)
                                    .family(bold_family())
                                    .color(pal.blue),
                            );
                        } else if apple_primary_pill(ui, pal, "切换", 30.0).clicked() {
                            self.spawn_switch(ctx, profile.id.clone(), profile.alias.clone());
                        }
                    });
                });
            });

            ui.add_space(16.0);

            // 中部：对齐客户端的双模型池（Gemini / Claude & GPT）或双窗口状态
            let s5 = QuotaSnapshot::effective_window_status(
                profile.quota.window_5h_percent,
                profile.quota.window_5h_reset_at,
                now,
            );
            let sw = QuotaSnapshot::effective_window_status(
                profile.quota.window_weekly_percent,
                profile.quota.window_weekly_reset_at,
                now,
            );
            let is_rl = profile.quota.is_rate_limited(now);

            if profile.quota.has_dual_pool_buckets() {
                render_dual_pool_card_grid(ui, pal, &profile.quota, now);
            } else {
                ui.columns(2, |cols| {
                    cols[0].vertical(|ui| {
                        let (pct_5h, c_5h) = if is_rl {
                            ("限流中".to_string(), pal.red)
                        } else if let Some(v) = s5.effective_percent {
                            (format!("{:.0}%", v), pal.text_primary)
                        } else {
                            ("--".to_string(), pal.text_secondary)
                        };
                        ui.label(
                            RichText::new(pct_5h)
                                .size(FONT_METRIC_MD)
                                .family(bold_family())
                                .color(c_5h),
                        );
                        ui.add_space(4.0);
                        apple_progress_bar(ui, pal, s5.effective_percent);
                        ui.add_space(4.0);
                        let cd_text = if is_rl {
                            let left = profile
                                .quota
                                .rate_limited_until
                                .map(|t| format_duration_zh(t - now))
                                .unwrap_or_default();
                            format!("5小时窗口 · 冷却 {}", left)
                        } else {
                            format!("5小时窗口 · {}", s5.countdown_label)
                        };
                        ui.label(
                            RichText::new(cd_text)
                                .size(FONT_META)
                                .color(if s5.is_reset_elapsed {
                                    pal.green
                                } else {
                                    pal.text_tertiary
                                }),
                        );
                    });

                    cols[1].vertical(|ui| {
                        let (pct_wk, c_wk) = if let Some(v) = sw.effective_percent {
                            (format!("{:.0}%", v), pal.text_primary)
                        } else {
                            ("--".to_string(), pal.text_secondary)
                        };
                        ui.label(
                            RichText::new(pct_wk)
                                .size(FONT_METRIC_MD)
                                .family(bold_family())
                                .color(c_wk),
                        );
                        ui.add_space(4.0);
                        apple_progress_bar(ui, pal, sw.effective_percent);
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!("周配额 · {}", sw.countdown_label))
                                .size(FONT_META)
                                .color(if sw.is_reset_elapsed {
                                    pal.green
                                } else {
                                    pal.text_tertiary
                                }),
                        );
                    });
                });

                if !profile.quota.model_buckets.is_empty() {
                    ui.add_space(10.0);
                    let buckets_str: Vec<String> = profile
                        .quota
                        .model_buckets
                        .iter()
                        .map(|b| format!("{} {:.0}%", b.name, b.remaining_percent))
                        .collect();
                    ui.label(
                        RichText::new(buckets_str.join("  ·  "))
                            .size(FONT_META)
                            .color(pal.text_secondary),
                    );
                }
            }

            ui.add_space(14.0);
            draw_hairline(ui, pal.border);
            ui.add_space(10.0);

            // 底栏：来源与轻量苹果蓝文字操作（左侧严格预留右操作区宽度防撞）
            ui.horizontal(|ui| {
                let row_w = ui.available_width();
                let reserve_r = if is_active { 150.0 } else { 96.0 };
                let left_w = (row_w - reserve_r).max(80.0);
                let status_note = format!(
                    "{}  ·  {}",
                    profile.quota.source.display_name(),
                    if profile.auto_rotate_enabled {
                        "自动轮换"
                    } else {
                        "已固定不轮换"
                    }
                );
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 18.0),
                    egui::Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(status_note)
                                    .size(FONT_META)
                                    .color(pal.text_tertiary),
                            )
                            .truncate(),
                        );
                    },
                );

                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if apple_danger_link(ui, pal, "移除").clicked() {
                        self.confirm_delete_id = Some(profile.id.clone());
                    }
                    ui.add_space(10.0);
                    if apple_link_button(ui, pal, "编辑").clicked() {
                        self.edit_dlg = EditProfileDialogState {
                            open: true,
                            profile_id: profile.id.clone(),
                            alias: profile.alias.clone(),
                            email: profile.email.clone().unwrap_or_default(),
                            tier: profile.tier,
                            notes: profile.notes.clone(),
                            auto_rotate_enabled: profile.auto_rotate_enabled,
                        };
                    }
                    if is_active {
                        ui.add_space(10.0);
                        ui.add_enabled_ui(!is_busy, |ui| {
                            if apple_link_button(ui, pal, "重部署").clicked() {
                                self.spawn_switch(ctx, profile.id.clone(), profile.alias.clone());
                            }
                        });
                    }
                });
            });
        });
    }

    /// 视图 2：全自动值守专注工作台。
    fn render_monitor_workspace(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pal: &Palette,
        now: chrono::DateTime<Utc>,
    ) {
        let is_busy = self.busy_label.is_some();

        apple_bento_card(pal, 22.0, false).show(ui, |ui| {
            let card_w = ui.available_width() - 48.0;
            ui.set_min_width(card_w);
            ui.horizontal(|ui| {
                let left_w = (card_w - 68.0).max(200.0);
                ui.vertical(|ui| {
                    ui.set_max_width(left_w);
                    ui.label(
                        RichText::new("额度耗尽全自动值守")
                            .size(FONT_HERO_TITLE)
                            .family(bold_family())
                            .color(pal.text_primary),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "持续尾随本地日志增量；确认命中限流且任务停止后，自动强清残留进程、切换最优备选号并重启。",
                        )
                        .size(FONT_BODY)
                        .color(pal.text_secondary),
                    );
                });

                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    let mut running = self.monitor.is_running();
                    if apple_switch(ui, pal, &mut running) {
                        self.apply_monitor_switch(running, now);
                    }
                });
            });

            ui.add_space(16.0);
            draw_hairline(ui, pal.border);
            ui.add_space(16.0);

            ui.columns(2, |cols| {
                cols[0].vertical(|ui| {
                    ui.label(
                        RichText::new("值守状态与阈值")
                            .size(FONT_CARD_TITLE)
                            .family(bold_family())
                            .color(pal.text_primary),
                    );
                    ui.add_space(8.0);
                    let (dot_c, summary) = self.monitor_summary_text(pal, now);
                    ui.horizontal(|ui| {
                        status_dot(ui, dot_c);
                        ui.label(
                            RichText::new(summary)
                                .size(FONT_BODY)
                                .color(pal.text_primary),
                        );
                    });
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!(
                            "监听目录  ·  {}",
                            self.manager.config.monitor.logs_dir.display()
                        ))
                        .size(FONT_META)
                        .color(pal.text_secondary),
                    );
                    ui.label(
                        RichText::new(format!(
                            "静默确认 {}s  ·  显式停止复核 {}s  ·  切后防抖 {}s",
                            self.manager.config.monitor.idle_confirm_secs,
                            self.manager.config.monitor.stop_signal_grace_secs,
                            self.manager.config.monitor.cooldown_after_switch_secs
                        ))
                        .size(FONT_META)
                        .color(pal.text_tertiary),
                    );

                    ui.add_space(14.0);
                    ui.add_enabled_ui(!is_busy, |ui| {
                        if apple_secondary_pill(ui, pal, "通过官方 CLI 同步全部账号额度", 32.0).clicked() {
                            self.trigger_refresh_or_capture(ctx);
                        }
                    });
                });

                cols[1].vertical(|ui| {
                    let privacy_on = self.manager.config.privacy_mask_enabled;
                    ui.label(
                        RichText::new("自动接管顺位队列")
                            .size(FONT_CARD_TITLE)
                            .family(bold_family())
                            .color(pal.text_primary),
                    );
                    ui.add_space(8.0);
                    let active_id = self
                        .manager
                        .match_active_profile(&self.desktop_state)
                        .map(|p| p.id.clone());
                    match self
                        .manager
                        .select_best_candidate_for_auto_switch(active_id.as_deref(), now)
                    {
                        Ok(next) => {
                            if privacy_on
                                && alias_exposes_email(&next.alias, next.email.as_deref())
                            {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("首选接管：")
                                            .size(FONT_BODY)
                                            .family(bold_family())
                                            .color(pal.blue),
                                    );
                                    draw_mosaic_blur_pill(
                                        ui,
                                        pal,
                                        self.manager.config.dark_mode,
                                        116.0,
                                        15.5,
                                        stable_hash_u64(&next.alias),
                                    );
                                });
                            } else {
                                ui.label(
                                    RichText::new(format!("首选接管：{}", next.alias))
                                        .size(FONT_BODY)
                                        .family(bold_family())
                                        .color(pal.blue),
                                );
                            }
                        }
                        Err(reason) => {
                            ui.label(
                                RichText::new(format!("暂无可用接管账号：{}", reason))
                                    .size(FONT_BODY)
                                    .color(pal.amber),
                            );
                        }
                    }

                    ui.add_space(6.0);
                    for p in &self.manager.index.profiles {
                        let is_cur = active_id.as_deref() == Some(p.id.as_str());
                        let status = if is_cur {
                            "当前使用中".to_string()
                        } else if !p.auto_rotate_enabled {
                            "不参与轮换".to_string()
                        } else if p.quota.is_rate_limited(now) {
                            "限流冷却中".to_string()
                        } else {
                            let (s5, sw) = p.quota.auto_select_score(now);
                            format!("待命 · 5小时 {:.0}% · 周 {:.0}%", s5, sw)
                        };
                        if privacy_on && alias_exposes_email(&p.alias, p.email.as_deref()) {
                            ui.horizontal(|ui| {
                                draw_mosaic_blur_pill(
                                    ui,
                                    pal,
                                    self.manager.config.dark_mode,
                                    108.0,
                                    14.0,
                                    stable_hash_u64(&p.alias),
                                );
                                ui.label(
                                    RichText::new(format!("   /   {}", status))
                                        .size(FONT_META)
                                        .color(pal.text_secondary),
                                );
                            });
                        } else {
                            ui.label(
                                RichText::new(format!("{}   /   {}", p.alias, status))
                                    .size(FONT_META)
                                    .color(pal.text_secondary),
                            );
                        }
                    }
                });
            });
        });

        ui.add_space(16.0);

        apple_bento_card(pal, 20.0, false).show(ui, |ui| {
            ui.set_min_width(ui.available_width() - 48.0);
            ui.label(
                RichText::new("值守事件记录")
                    .size(FONT_CARD_TITLE)
                    .family(bold_family())
                    .color(pal.text_primary),
            );
            ui.add_space(8.0);
            if self.monitor.recent_logs.is_empty() {
                ui.label(
                    RichText::new("当日志捕获到额度耗尽、停止信号或触发自动切号重启时，记录会实时呈现于此。")
                        .size(FONT_BODY)
                        .color(pal.text_secondary),
                );
            } else {
                for line in self.monitor.recent_logs.iter().rev() {
                    ui.label(
                        RichText::new(line)
                            .size(FONT_META)
                            .color(pal.text_secondary),
                    );
                }
            }
        });
    }

    /// 视图 3：苹果系统设置风格偏好面板（清晰分组，去除冗余噪点）。
    fn render_settings_workspace(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        pal: &Palette,
    ) {
        let mut trigger_save = false;
        let mut trigger_rollback = false;
        let is_busy = self.busy_label.is_some();

        apple_bento_card(pal, 22.0, false).show(ui, |ui| {
            ui.set_min_width(ui.available_width() - 48.0);
            ui.label(
                RichText::new("高度自动化策略")
                    .size(FONT_CARD_TITLE)
                    .family(bold_family())
                    .color(pal.text_primary),
            );
            ui.add_space(12.0);

            if apple_toggle_row(
                ui,
                pal,
                &mut self.settings_draft.hot_capture_without_stopping,
                "无感热收录：收录或同步快照时采用共享读模式，绝不关闭正在运行的桌面端",
            ) {
                self.manager.config.hot_capture_without_stopping =
                    self.settings_draft.hot_capture_without_stopping;
                self.save_config();
            }
            ui.add_space(8.0);
            if apple_toggle_row(
                ui,
                pal,
                &mut self.settings_draft.auto_capture_new_login,
                "自动新号入库：检测到桌面端登录尚未收录的新账号时，自动静默创建快照",
            ) {
                let enabled = self.settings_draft.auto_capture_new_login;
                self.manager.config.auto_capture_new_login = enabled;
                if enabled {
                    self.auto_captured_scopes.clear();
                    self.pending_new_scope = None;
                }
                self.save_config();
            }
            ui.add_space(8.0);
            if apple_toggle_row(
                ui,
                pal,
                &mut self.settings_draft.auto_clipboard_quota_sync,
                "剪贴板自动同步：复制官方 /usage 用量文本后，自动同步精确百分比与重置倒计时",
            ) {
                let enabled = self.settings_draft.auto_clipboard_quota_sync;
                self.manager.config.auto_clipboard_quota_sync = enabled;
                if enabled {
                    self.clipboard_watcher.sync_baseline();
                }
                self.save_config();
            }
            ui.add_space(8.0);
            let mut monitor_on = self.monitor.is_running();
            if apple_toggle_row(
                ui,
                pal,
                &mut monitor_on,
                "开启日志自动值守（启动软件时自动保持开启）",
            ) {
                self.apply_monitor_switch(monitor_on, Utc::now());
            }

            ui.add_space(18.0);
            draw_hairline(ui, pal.border);
            ui.add_space(16.0);

            ui.label(
                RichText::new("切号与进程控制安全策略")
                    .size(FONT_CARD_TITLE)
                    .family(bold_family())
                    .color(pal.text_primary),
            );
            ui.add_space(12.0);

            if apple_toggle_row(
                ui,
                pal,
                &mut self.settings_draft.auto_stop_process,
                "切号与清态前自动关闭 Antigravity 桌面端进程",
            ) {
                self.manager.config.auto_stop_process = self.settings_draft.auto_stop_process;
                self.save_config();
            }
            ui.add_space(8.0);
            if apple_toggle_row(
                ui,
                pal,
                &mut self.settings_draft.force_kill_after_timeout,
                "托盘驻留强退兜底：优雅退出超时 1.2 秒后强力结束进程树并清理 lockfile（强烈建议开启）",
            ) {
                self.manager.config.force_kill_after_timeout =
                    self.settings_draft.force_kill_after_timeout;
                self.save_config();
            }
            ui.add_space(8.0);
            if apple_toggle_row(
                ui,
                pal,
                &mut self.settings_draft.auto_restart_after_switch,
                "切号或清态完成后自动重新启动 Antigravity 桌面端",
            ) {
                self.manager.config.auto_restart_after_switch =
                    self.settings_draft.auto_restart_after_switch;
                self.save_config();
            }
            ui.add_space(8.0);
            if apple_toggle_row(
                ui,
                pal,
                &mut self.settings_draft.auto_backup_before_switch,
                "切号或清态前自动回存当前激活账号的最新本地状态",
            ) {
                self.manager.config.auto_backup_before_switch =
                    self.settings_draft.auto_backup_before_switch;
                self.save_config();
            }
            ui.add_space(8.0);
            if apple_toggle_row(
                ui,
                pal,
                &mut self.settings_draft.sync_windows_credentials,
                "同步受 Windows DPAPI 本地加密保护的凭据库条目",
            ) {
                self.manager.config.sync_windows_credentials =
                    self.settings_draft.sync_windows_credentials;
                self.save_config();
            }
            ui.add_space(8.0);
            if apple_toggle_row(
                ui,
                pal,
                &mut self.settings_draft.include_partitions,
                "包含 Partitions 内嵌浏览器大型缓存与子窗体分区目录（默认关闭以保持秒级切换）",
            ) {
                self.manager.config.include_partitions = self.settings_draft.include_partitions;
                self.save_config();
            }

            ui.add_space(18.0);
            draw_hairline(ui, pal.border);
            ui.add_space(16.0);

            ui.label(
                RichText::new("目录与官方 CLI 路径")
                    .size(FONT_CARD_TITLE)
                    .family(bold_family())
                    .color(pal.text_primary),
            );
            ui.add_space(10.0);

            egui::Grid::new("apple_settings_paths")
                .num_columns(2)
                .spacing([18.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("AppData 目录").size(FONT_BODY).color(pal.text_secondary));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_draft.appdata_dir)
                            .desired_width(520.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("Antigravity.exe").size(FONT_BODY).color(pal.text_secondary));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_draft.exe_path)
                            .desired_width(520.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("加密仓库目录").size(FONT_BODY).color(pal.text_secondary));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_draft.vault_dir)
                            .desired_width(520.0),
                    );
                    ui.end_row();

                    ui.label(RichText::new("官方 agy CLI").size(FONT_BODY).color(pal.text_secondary));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_draft.agy_cli_path)
                            .desired_width(520.0)
                            .hint_text("可选，未安装时留空即可"),
                    );
                    ui.end_row();

                    ui.label(RichText::new("日志监控目录").size(FONT_BODY).color(pal.text_secondary));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.settings_draft.logs_dir)
                            .desired_width(520.0),
                    );
                    ui.end_row();
                });

            ui.add_space(18.0);
            draw_hairline(ui, pal.border);
            ui.add_space(16.0);

            ui.label(
                RichText::new("值守防误切时间窗与关键词")
                    .size(FONT_CARD_TITLE)
                    .family(bold_family())
                    .color(pal.text_primary),
            );
            ui.add_space(10.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("静默确认(秒)").size(FONT_BODY));
                ui.add(
                    egui::TextEdit::singleline(&mut self.settings_draft.idle_confirm_secs)
                        .desired_width(52.0),
                );
                ui.add_space(12.0);
                ui.label(RichText::new("显式停止复核(秒)").size(FONT_BODY));
                ui.add(
                    egui::TextEdit::singleline(&mut self.settings_draft.stop_signal_grace_secs)
                        .desired_width(52.0),
                );
                ui.add_space(12.0);
                ui.label(RichText::new("切后防抖冷却(秒)").size(FONT_BODY));
                ui.add(
                    egui::TextEdit::singleline(&mut self.settings_draft.cooldown_after_switch_secs)
                        .desired_width(52.0),
                );
                ui.add_space(12.0);
                ui.label(RichText::new("默认限流时长(小时)").size(FONT_BODY));
                ui.add(
                    egui::TextEdit::singleline(&mut self.settings_draft.mark_rate_limit_hours)
                        .desired_width(52.0),
                );
            });

            ui.add_space(10.0);
            ui.columns(3, |cols| {
                cols[0].vertical(|ui| {
                    ui.label(RichText::new("额度不足关键词").size(FONT_META).color(pal.text_secondary));
                    ui.add(
                        egui::TextEdit::multiline(&mut self.settings_draft.quota_keywords_text)
                            .desired_rows(4)
                            .desired_width(f32::INFINITY),
                    );
                });
                cols[1].vertical(|ui| {
                    ui.label(RichText::new("任务停止关键词").size(FONT_META).color(pal.text_secondary));
                    ui.add(
                        egui::TextEdit::multiline(&mut self.settings_draft.stopped_keywords_text)
                            .desired_rows(4)
                            .desired_width(f32::INFINITY),
                    );
                });
                cols[2].vertical(|ui| {
                    ui.label(RichText::new("重试恢复关键词").size(FONT_META).color(pal.text_secondary));
                    ui.add(
                        egui::TextEdit::multiline(&mut self.settings_draft.recovery_keywords_text)
                            .desired_rows(4)
                            .desired_width(f32::INFINITY),
                    );
                });
            });

            ui.add_space(20.0);
            ui.horizontal(|ui| {
                if apple_primary_pill(ui, pal, "保存目录与阈值设置", 36.0).clicked() {
                    trigger_save = true;
                }
                ui.add_space(10.0);
                if self.manager.index.last_rollback_dir.is_some() {
                    ui.add_enabled_ui(!is_busy, |ui| {
                        if apple_secondary_pill(ui, pal, "回滚至上次切换前状态", 36.0).clicked() {
                            trigger_rollback = true;
                        }
                    });
                }
            });
        });

        if trigger_save {
            self.manager.config.appdata_dir = PathBuf::from(self.settings_draft.appdata_dir.trim());
            self.manager.config.exe_path = PathBuf::from(self.settings_draft.exe_path.trim());
            self.manager.config.vault_dir = PathBuf::from(self.settings_draft.vault_dir.trim());
            self.manager.config.agy_cli_path = if self.settings_draft.agy_cli_path.trim().is_empty()
            {
                None
            } else {
                Some(PathBuf::from(self.settings_draft.agy_cli_path.trim()))
            };
            self.manager.config.sync_windows_credentials =
                self.settings_draft.sync_windows_credentials;
            self.manager.config.include_partitions = self.settings_draft.include_partitions;
            self.manager.config.hot_capture_without_stopping =
                self.settings_draft.hot_capture_without_stopping;
            self.manager.config.auto_backup_before_switch =
                self.settings_draft.auto_backup_before_switch;
            self.manager.config.auto_stop_process = self.settings_draft.auto_stop_process;
            self.manager.config.force_kill_after_timeout =
                self.settings_draft.force_kill_after_timeout;
            self.manager.config.auto_restart_after_switch =
                self.settings_draft.auto_restart_after_switch;
            self.manager.config.auto_start_monitor = self.settings_draft.auto_start_monitor;
            self.manager.config.auto_clipboard_quota_sync =
                self.settings_draft.auto_clipboard_quota_sync;
            self.manager.config.auto_capture_new_login =
                self.settings_draft.auto_capture_new_login;

            self.manager.config.monitor.logs_dir =
                PathBuf::from(self.settings_draft.logs_dir.trim());
            if let Ok(v) = self.settings_draft.idle_confirm_secs.trim().parse::<u64>() {
                self.manager.config.monitor.idle_confirm_secs = v.max(2);
            }
            if let Ok(v) = self
                .settings_draft
                .stop_signal_grace_secs
                .trim()
                .parse::<u64>()
            {
                self.manager.config.monitor.stop_signal_grace_secs = v.max(1);
            }
            if let Ok(v) = self
                .settings_draft
                .cooldown_after_switch_secs
                .trim()
                .parse::<u64>()
            {
                self.manager.config.monitor.cooldown_after_switch_secs = v.max(5);
            }
            if let Ok(v) = self
                .settings_draft
                .mark_rate_limit_hours
                .trim()
                .parse::<u64>()
            {
                self.manager.config.monitor.mark_rate_limit_hours = v.max(1);
            }
            self.manager.config.monitor.quota_keywords =
                split_lines_nonempty(&self.settings_draft.quota_keywords_text);
            self.manager.config.monitor.task_stopped_keywords =
                split_lines_nonempty(&self.settings_draft.stopped_keywords_text);
            self.manager.config.monitor.recovery_keywords =
                split_lines_nonempty(&self.settings_draft.recovery_keywords_text);

            self.save_config();
            self.refresh_state();
            self.set_notice(true, "偏好设置已保存生效");
        }

        if trigger_rollback {
            self.spawn_rollback(ctx);
        }
    }

    fn monitor_summary_text(&self, pal: &Palette, now: chrono::DateTime<Utc>) -> (Color32, String) {
        match &self.monitor.phase {
            MonitorPhase::Stopped => (
                pal.text_tertiary,
                format!(
                    "自动值守已暂停  ·  静默 {}s 确认停止后自动切号",
                    self.manager.config.monitor.idle_confirm_secs
                ),
            ),
            MonitorPhase::Watching { tracked_files } => (
                pal.green,
                format!("值守运行中：监听 {} 个日志文件", tracked_files),
            ),
            MonitorPhase::QuotaHitWaitingIdle {
                last_activity_at,
                stop_signal_at,
                matched_line,
                ..
            } => {
                let elapsed = (now - *last_activity_at).num_seconds().max(0);
                let target_wait = if stop_signal_at.is_some() {
                    self.manager.config.monitor.stop_signal_grace_secs
                } else {
                    self.manager.config.monitor.idle_confirm_secs
                };
                let remain = (target_wait as i64 - elapsed).max(0);
                (
                    pal.amber,
                    format!("捕获额度不足，确认任务停止倒计时 {}s（{}）", remain, matched_line),
                )
            }
            MonitorPhase::Switching { target_alias } => {
                (pal.blue, format!("正在自动切换至「{}」并重启", target_alias))
            }
            MonitorPhase::Cooldown {
                until,
                last_switched_to,
            } => {
                let left = (*until - now).num_seconds().max(0);
                (
                    pal.blue,
                    format!("已自动切至「{}」，防抖冷却剩余 {}s", last_switched_to, left),
                )
            }
            MonitorPhase::NoCandidateAlert { message } => (pal.red, message.clone()),
        }
    }

    /// Apple Sheet 居中浮层：编辑账号名称、套餐与轮换规则。
    fn render_edit_sheet(&mut self, ctx: &egui::Context, pal: &Palette) {
        if !self.edit_dlg.open {
            return;
        }
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.edit_dlg.open = false;
            return;
        }

        let mut close_sheet = false;
        let mut save_sheet = false;

        show_apple_sheet(ctx, pal, "edit_sheet", 420.0, |ui| {
            ui.label(
                RichText::new("编辑账号信息")
                    .size(FONT_CARD_TITLE)
                    .family(bold_family())
                    .color(pal.text_primary),
            );
            ui.add_space(12.0);

            egui::Grid::new("apple_edit_grid")
                .num_columns(2)
                .spacing([14.0, 10.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("名称").size(FONT_BODY).color(pal.text_secondary));
                    ui.text_edit_singleline(&mut self.edit_dlg.alias);
                    ui.end_row();

                    ui.label(RichText::new("邮箱").size(FONT_BODY).color(pal.text_secondary));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.edit_dlg.email)
                            .password(self.manager.config.privacy_mask_enabled),
                    );
                    ui.end_row();

                    ui.label(RichText::new("套餐").size(FONT_BODY).color(pal.text_secondary));
                    egui::ComboBox::from_id_salt("apple_edit_tier")
                        .selected_text(self.edit_dlg.tier.display_name())
                        .show_ui(ui, |ui| {
                            for t in [
                                PlanTier::Free,
                                PlanTier::AiPro,
                                PlanTier::AiUltra,
                                PlanTier::Enterprise,
                                PlanTier::Unknown,
                            ] {
                                ui.selectable_value(&mut self.edit_dlg.tier, t, t.display_name());
                            }
                        });
                    ui.end_row();

                    ui.label(RichText::new("备注").size(FONT_BODY).color(pal.text_secondary));
                    ui.text_edit_singleline(&mut self.edit_dlg.notes);
                    ui.end_row();
                });

            ui.add_space(12.0);
            apple_toggle_row(
                ui,
                pal,
                &mut self.edit_dlg.auto_rotate_enabled,
                "允许在日志监控触发时自动轮换至该账号",
            );
            ui.add_space(16.0);

            ui.horizontal(|ui| {
                if apple_primary_pill(ui, pal, "保存", 34.0).clicked() {
                    save_sheet = true;
                }
                ui.add_space(8.0);
                if apple_secondary_pill(ui, pal, "取消", 34.0).clicked() {
                    close_sheet = true;
                }
            });
        });

        if close_sheet {
            self.edit_dlg.open = false;
        }
        if save_sheet {
            match self.manager.update_profile_meta(
                &self.edit_dlg.profile_id,
                self.edit_dlg.alias.clone(),
                Some(self.edit_dlg.email.clone()),
                self.edit_dlg.tier,
                self.edit_dlg.notes.clone(),
                self.edit_dlg.auto_rotate_enabled,
            ) {
                Ok(p) => {
                    self.edit_dlg.open = false;
                    self.set_notice(true, format!("已保存「{}」信息", p.alias));
                }
                Err(e) => self.set_notice(false, format!("更新失败: {}", e)),
            }
        }
    }

    /// Apple Sheet 居中浮层：移除账号确认。
    fn render_delete_sheet(&mut self, ctx: &egui::Context, pal: &Palette) {
        let Some(target_id) = self.confirm_delete_id.clone() else {
            return;
        };
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.confirm_delete_id = None;
            return;
        }

        let alias = self
            .manager
            .find_profile(&target_id)
            .map(|p| p.alias.clone())
            .unwrap_or_else(|| target_id.clone());

        let mut close_sheet = false;
        let mut confirm_delete = false;

        show_apple_sheet(ctx, pal, "delete_sheet", 380.0, |ui| {
            ui.label(
                RichText::new(format!("移除「{}」", alias))
                    .size(FONT_CARD_TITLE)
                    .family(bold_family())
                    .color(pal.text_primary),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("将删除该账号的本地切换快照，你的历史对话与工作区文件完全保留不受影响。")
                    .size(FONT_BODY)
                    .color(pal.text_secondary),
            );
            ui.add_space(18.0);
            ui.horizontal(|ui| {
                if apple_danger_pill(ui, pal, "确认移除", 34.0).clicked() {
                    confirm_delete = true;
                }
                ui.add_space(8.0);
                if apple_secondary_pill(ui, pal, "取消", 34.0).clicked() {
                    close_sheet = true;
                }
            });
        });

        if close_sheet {
            self.confirm_delete_id = None;
        }
        if confirm_delete {
            match self.manager.delete_profile(&target_id) {
                Ok(_) => self.set_notice(true, format!("已移除「{}」", alias)),
                Err(e) => self.set_notice(false, format!("移除失败: {}", e)),
            }
            self.confirm_delete_id = None;
        }
    }
}

/// 渲染符合 Apple Design DNA 的居中大圆角 Sheet 浮层与半透明背景遮罩。
fn show_apple_sheet(
    ctx: &egui::Context,
    pal: &Palette,
    id_salt: &str,
    width: f32,
    content: impl FnOnce(&mut egui::Ui),
) {
    let screen = ctx.screen_rect();
    egui::Area::new(Id::new(format!("{}_backdrop", id_salt)))
        .order(Order::Middle)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(rect, Rounding::ZERO, pal.modal_backdrop);
        });

    egui::Area::new(Id::new(format!("{}_card", id_salt)))
        .order(Order::Foreground)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            egui::Frame::none()
                .fill(pal.bg_surface)
                .rounding(Rounding::same(24.0))
                .stroke(Stroke::new(1.0_f32, pal.border))
                .shadow(Shadow {
                    offset: Vec2::new(0.0, 12.0),
                    blur: 32.0,
                    spread: 0.0,
                    color: Color32::from_rgba_unmultiplied(0, 0, 0, 55),
                })
                .inner_margin(egui::Margin::same(24.0))
                .show(ui, |ui| {
                    ui.set_width(width);
                    content(ui);
                });
        });
}

/// 生成统一苹果 Bento 圆角白卡/钛灰卡容器（连续大圆角 + 1px 微边界 + 物理环境阴影）。
fn apple_bento_card(pal: &Palette, radius: f32, highlighted: bool) -> egui::Frame {
    let border = if highlighted {
        Stroke::new(1.5_f32, pal.blue)
    } else {
        Stroke::new(1.0_f32, pal.border)
    };
    egui::Frame::none()
        .fill(pal.bg_surface)
        .rounding(Rounding::same(radius))
        .stroke(border)
        .shadow(pal.card_shadow)
        .inner_margin(egui::Margin::same(24.0))
}

/// 顶栏 Apsis 双弧轨道几何标志（Squircle 苹果圆角矩形底）。
fn draw_apsis_nav_mark(ui: &mut egui::Ui, pal: &Palette) {
    let size = Vec2::splat(26.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();

    p.rect_filled(rect, Rounding::same(7.0), Color32::from_rgb(20, 22, 27));
    let c = rect.center();

    let mut left_pts = Vec::with_capacity(9);
    let mut right_pts = Vec::with_capacity(9);
    for i in 0..=8 {
        let t = -1.0 + 2.0 * (i as f32 / 8.0);
        let y = c.y + t * 7.0;
        let bulge = (1.0 - t * t) * 4.0;
        left_pts.push(Pos2::new(c.x - 5.6 + bulge, y));
        right_pts.push(Pos2::new(c.x + 5.6 - bulge, y));
    }
    p.add(egui::Shape::line(
        left_pts,
        Stroke::new(2.1_f32, Color32::WHITE),
    ));
    p.add(egui::Shape::line(
        right_pts,
        Stroke::new(2.1_f32, pal.blue),
    ));
    p.circle_filled(c, 1.9, Color32::WHITE);
}

/// 6px 极简语义圆点。
fn status_dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
}

/// 1px 极细水平分割线。
fn draw_hairline(ui: &mut egui::Ui, color: Color32) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, 1.0), Sense::hover());
    ui.painter().rect_filled(rect, Rounding::ZERO, color);
}

/// 在右 Hero 大卡内按 Gemini 与 Claude & GPT 两组清晰渲染双模型池配额条与实时重置倒计时。
fn render_dual_pool_compact_rows(
    ui: &mut egui::Ui,
    pal: &Palette,
    quota: &QuotaSnapshot,
    now: chrono::DateTime<Utc>,
) {
    let g5 = quota.bucket_effective_status("Gemini 5h", now);
    let gw = quota.bucket_effective_status("Gemini 周", now);
    let c5 = quota.bucket_effective_status("Claude & GPT 5h", now);
    let cw = quota.bucket_effective_status("Claude & GPT 周", now);

    ui.columns(2, |cols| {
        cols[0].vertical(|ui| {
            ui.label(
                RichText::new("Gemini Models")
                    .size(FONT_META)
                    .family(bold_family())
                    .color(pal.text_primary),
            );
            ui.add_space(6.0);
            if let Some(st) = g5 {
                render_window_quota_block(
                    ui,
                    pal,
                    "5h 窗口",
                    st.effective_percent,
                    &st.countdown_label,
                    st.is_reset_elapsed,
                    FONT_BODY,
                );
            }
            if let Some(st) = gw {
                ui.add_space(6.0);
                render_window_quota_block(
                    ui,
                    pal,
                    "周上限",
                    st.effective_percent,
                    &st.countdown_label,
                    st.is_reset_elapsed,
                    FONT_BODY,
                );
            }
        });
        cols[1].vertical(|ui| {
            ui.label(
                RichText::new("Claude & GPT")
                    .size(FONT_META)
                    .family(bold_family())
                    .color(pal.text_primary),
            );
            ui.add_space(6.0);
            if let Some(st) = c5 {
                render_window_quota_block(
                    ui,
                    pal,
                    "5h 窗口",
                    st.effective_percent,
                    &st.countdown_label,
                    st.is_reset_elapsed,
                    FONT_BODY,
                );
            }
            if let Some(st) = cw {
                ui.add_space(6.0);
                render_window_quota_block(
                    ui,
                    pal,
                    "周上限",
                    st.effective_percent,
                    &st.countdown_label,
                    st.is_reset_elapsed,
                    FONT_BODY,
                );
            }
        });
    });
}

/// 在账号 Bento 卡片内直接还原 Antigravity 桌面端的双模型池配额详情视图（三行对称结构，彻底告别文字重叠）。
fn render_dual_pool_card_grid(
    ui: &mut egui::Ui,
    pal: &Palette,
    quota: &QuotaSnapshot,
    now: chrono::DateTime<Utc>,
) {
    let g5 = quota.bucket_effective_status("Gemini 5h", now);
    let gw = quota.bucket_effective_status("Gemini 周", now);
    let c5 = quota.bucket_effective_status("Claude & GPT 5h", now);
    let cw = quota.bucket_effective_status("Claude & GPT 周", now);

    ui.columns(2, |cols| {
        cols[0].vertical(|ui| {
            ui.label(
                RichText::new("Gemini Models")
                    .size(FONT_META)
                    .family(bold_family())
                    .color(pal.text_secondary),
            );
            ui.add_space(6.0);
            if let Some(st) = g5 {
                render_window_quota_block(
                    ui,
                    pal,
                    "5小时",
                    st.effective_percent,
                    &st.countdown_label,
                    st.is_reset_elapsed,
                    16.5,
                );
            }
            if let Some(st) = gw {
                ui.add_space(8.0);
                render_window_quota_block(
                    ui,
                    pal,
                    "周配额",
                    st.effective_percent,
                    &st.countdown_label,
                    st.is_reset_elapsed,
                    16.5,
                );
            }
        });

        cols[1].vertical(|ui| {
            ui.label(
                RichText::new("Claude & GPT")
                    .size(FONT_META)
                    .family(bold_family())
                    .color(pal.text_secondary),
            );
            ui.add_space(6.0);
            if let Some(st) = c5 {
                render_window_quota_block(
                    ui,
                    pal,
                    "5小时",
                    st.effective_percent,
                    &st.countdown_label,
                    st.is_reset_elapsed,
                    16.5,
                );
            }
            if let Some(st) = cw {
                ui.add_space(8.0);
                render_window_quota_block(
                    ui,
                    pal,
                    "周配额",
                    st.effective_percent,
                    &st.countdown_label,
                    st.is_reset_elapsed,
                    16.5,
                );
            }
        });
    });
}

/// 物理防碰撞的窗口配额三行块：第 1 行左右端标题与百分比，第 2 行进度条，第 3 行独立展示重置倒计时。
fn render_window_quota_block(
    ui: &mut egui::Ui,
    pal: &Palette,
    title: &str,
    percent: Option<f32>,
    countdown: &str,
    is_reset_elapsed: bool,
    pct_font_size: f32,
) {
    ui.vertical(|ui| {
        let pct_str = percent
            .map(|v| format!("{:.0}%", v))
            .unwrap_or_else(|| "--".to_string());
        let pct_color = if percent.is_some() {
            pal.text_primary
        } else {
            pal.text_secondary
        };
        render_lr_header_row(
            ui,
            RichText::new(title).size(FONT_META).color(pal.text_secondary),
            RichText::new(pct_str)
                .size(pct_font_size)
                .family(bold_family())
                .color(pct_color),
        );
        ui.add_space(4.0);
        apple_progress_bar(ui, pal, percent);
        ui.add_space(3.0);
        let cd_color = if is_reset_elapsed {
            pal.green
        } else {
            pal.text_tertiary
        };
        ui.add(
            egui::Label::new(
                RichText::new(countdown)
                    .size(FONT_META)
                    .color(cd_color),
            )
            .truncate(),
        );
    });
}

/// 在单行内安全绘制左标签与右数值：先精确测量右侧数值像素宽度，左侧标签严格截断在剩余宽度内，物理级杜绝文字重叠。
fn render_lr_header_row(ui: &mut egui::Ui, left_text: RichText, right_text: RichText) {
    let avail_w = ui.available_width().max(60.0);
    let right_galley = egui::WidgetText::from(right_text).into_galley(
        ui,
        Some(egui::TextWrapMode::Extend),
        f32::INFINITY,
        egui::TextStyle::Body,
    );
    let right_w = right_galley.size().x;
    let left_max_w = (avail_w - right_w - 8.0).max(20.0);
    let left_galley = egui::WidgetText::from(left_text).into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        left_max_w,
        egui::TextStyle::Body,
    );
    let row_h = left_galley.size().y.max(right_galley.size().y).max(18.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(avail_w, row_h), Sense::hover());
    let painter = ui.painter();
    let left_pos = Pos2::new(rect.left(), rect.center().y - left_galley.size().y * 0.5);
    let right_pos = Pos2::new(
        rect.right() - right_w,
        rect.center().y - right_galley.size().y * 0.5,
    );
    painter.galley(left_pos, left_galley, Color32::TRANSPARENT);
    painter.galley(right_pos, right_galley, Color32::TRANSPARENT);
}

/// 带标题、百分比与 6px 圆润轨道的配额条（单模型池兜底模式复用三行防重叠组件）。
fn apple_quota_bar_row(
    ui: &mut egui::Ui,
    pal: &Palette,
    title: &str,
    percent: Option<f32>,
    countdown: &str,
    is_reset_elapsed: bool,
) {
    render_window_quota_block(
        ui,
        pal,
        title,
        percent,
        countdown,
        is_reset_elapsed,
        FONT_BODY,
    );
}

/// 6px 高苹果风平滑圆角进度条（#34C759 / #F59E0B / #FF3B30）。
fn apple_progress_bar(ui: &mut egui::Ui, pal: &Palette, percent: Option<f32>) {
    let bar_w = ui.available_width().max(48.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 6.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(3.0), pal.bg_subtle);

    if let Some(p) = percent {
        let frac = (p / 100.0).clamp(0.0, 1.0);
        if frac > 0.0 {
            let color = if p >= 50.0 {
                pal.green
            } else if p >= 20.0 {
                pal.amber
            } else {
                pal.red
            };
            let fill_rect =
                Rect::from_min_size(rect.min, Vec2::new(rect.width() * frac, rect.height()));
            painter.rect_filled(fill_rect, Rounding::same(3.0), color);
        }
    }
}

/// 苹果 macOS/iOS 风格药丸分段选择器。
fn apple_segmented_control<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    pal: &Palette,
    current: &mut T,
    items: &[(T, &str)],
) {
    egui::Frame::none()
        .fill(pal.bg_subtle)
        .rounding(Rounding::same(999.0))
        .inner_margin(egui::Margin::same(3.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                for (val, label) in items {
                    let selected = *current == *val;
                    let text_rich = RichText::new(*label).size(FONT_BODY).color(if selected {
                        pal.text_primary
                    } else {
                        pal.text_secondary
                    });
                    let btn = egui::Button::new(if selected {
                        text_rich.family(bold_family())
                    } else {
                        text_rich
                    })
                    .fill(if selected {
                        pal.bg_surface
                    } else {
                        Color32::TRANSPARENT
                    })
                    .stroke(if selected {
                        Stroke::new(1.0_f32, pal.border)
                    } else {
                        Stroke::NONE
                    })
                    .rounding(Rounding::same(999.0))
                    .min_size(Vec2::new(0.0, 26.0));

                    if ui.add(btn).clicked() {
                        *current = *val;
                    }
                }
            });
        });
}

/// 正统苹果系统绿拨动开关（无文字标签，用于卡片右上角）。
fn apple_switch(ui: &mut egui::Ui, pal: &Palette, value: &mut bool) -> bool {
    let desired = Vec2::new(42.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let mut changed = false;
    if resp.clicked() {
        *value = !*value;
        changed = true;
    }
    let how_on = ui.ctx().animate_bool_responsive(resp.id, *value);
    let track_color = if *value { pal.green } else { pal.bg_subtle };
    let painter = ui.painter();
    painter.rect_filled(rect, Rounding::same(12.0), track_color);
    if !*value {
        painter.rect_stroke(rect, Rounding::same(12.0), Stroke::new(1.0_f32, pal.border));
    }
    let knob_x = (rect.left() + 12.0) + (rect.width() - 24.0) * how_on;
    painter.circle_filled(Pos2::new(knob_x, rect.center().y), 9.5, Color32::WHITE);
    changed
}

/// 带文字说明的苹果风开关行。
fn apple_toggle_row(
    ui: &mut egui::Ui,
    pal: &Palette,
    value: &mut bool,
    label: &str,
) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        if apple_switch(ui, pal, value) {
            changed = true;
        }
        ui.add_space(8.0);
        let text_resp = ui.add(
            egui::Label::new(
                RichText::new(label)
                    .size(FONT_BODY)
                    .color(pal.text_primary),
            )
            .sense(Sense::click()),
        );
        if text_resp.clicked() {
            *value = !*value;
            changed = true;
        }
    });
    changed
}

/// Apple `#0071E3` 交互蓝实心药丸主按钮（`Rounding::same(999.0)`）。
fn apple_primary_pill(
    ui: &mut egui::Ui,
    pal: &Palette,
    text: &str,
    height: f32,
) -> egui::Response {
    ui.add(
        egui::Button::new(
            RichText::new(text)
                .size(FONT_BODY)
                .color(Color32::WHITE),
        )
        .fill(pal.blue)
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(999.0))
        .min_size(Vec2::new(0.0, height)),
    )
}

/// Apple 极简次级灰色药丸按钮（`rgba(0,0,0,0.05)` / `rgba(255,255,255,0.1)`）。
fn apple_secondary_pill(
    ui: &mut egui::Ui,
    pal: &Palette,
    text: &str,
    height: f32,
) -> egui::Response {
    ui.add(
        egui::Button::new(
            RichText::new(text)
                .size(FONT_BODY)
                .color(pal.text_primary),
        )
        .fill(pal.bg_subtle)
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(999.0))
        .min_size(Vec2::new(0.0, height)),
    )
}

/// Apple 警示性红色药丸按钮（仅用于确认删除等不可逆操作）。
fn apple_danger_pill(
    ui: &mut egui::Ui,
    pal: &Palette,
    text: &str,
    height: f32,
) -> egui::Response {
    ui.add(
        egui::Button::new(
            RichText::new(text)
                .size(FONT_BODY)
                .color(Color32::WHITE),
        )
        .fill(pal.red)
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(999.0))
        .min_size(Vec2::new(0.0, height)),
    )
}

/// Apple 官网文字超链接按钮（交互蓝文字，无边框底色）。
fn apple_link_button(ui: &mut egui::Ui, pal: &Palette, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(FONT_META).color(pal.blue))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE)
            .min_size(Vec2::ZERO),
    )
}

/// Apple 红色警示文字链接。
fn apple_danger_link(ui: &mut egui::Ui, pal: &Palette, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).size(FONT_META).color(pal.red))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::NONE)
            .min_size(Vec2::ZERO),
    )
}

fn split_lines_nonempty(text: &str) -> Vec<String> {
    text.lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// 配置 Apple 官方明/暗视觉系统 Token。
fn apply_theme(ctx: &egui::Context, dark_mode: bool) {
    let pal = Palette::of(dark_mode);
    let mut visuals = if dark_mode {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.window_fill = pal.bg_surface;
    visuals.panel_fill = pal.bg_canvas;
    visuals.faint_bg_color = pal.bg_subtle;
    visuals.extreme_bg_color = pal.bg_surface;
    visuals.window_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.window_rounding = Rounding::same(20.0);

    visuals.widgets.noninteractive.bg_fill = pal.bg_surface;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.noninteractive.rounding = Rounding::same(10.0);

    visuals.widgets.inactive.bg_fill = pal.bg_subtle;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.inactive.rounding = Rounding::same(10.0);

    visuals.widgets.hovered.bg_fill = pal.bg_subtle;
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, pal.blue_hover);
    visuals.widgets.hovered.rounding = Rounding::same(10.0);

    visuals.widgets.active.bg_fill = pal.blue_soft;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, pal.text_primary);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, pal.blue);
    visuals.widgets.active.rounding = Rounding::same(10.0);

    visuals.selection.bg_fill = pal.blue_soft;
    visuals.selection.stroke = Stroke::new(1.0_f32, pal.blue);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.button_padding = Vec2::new(16.0, 6.0);
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.text_styles.insert(
        egui::TextStyle::Body,
        egui::FontId::proportional(FONT_BODY),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        egui::FontId::proportional(FONT_BODY),
    );
    style.text_styles.insert(
        egui::TextStyle::Heading,
        egui::FontId::new(FONT_CARD_TITLE, bold_family()),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        egui::FontId::proportional(FONT_META),
    );
    ctx.set_style(style);
}

/// 加载 Windows 本机双字重字体栈（`SegUIVar / segoeui + 微软雅黑` 常规体 & `segoeuib + 微软雅黑粗体` 雕塑大字族）。
fn install_apple_typography(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let latin_reg_bytes = [r"C:\Windows\Fonts\SegUIVar.ttf", r"C:\Windows\Fonts\segoeui.ttf"]
        .into_iter()
        .find_map(|p| std::fs::read(p).ok());
    let cjk_reg_bytes = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\msyh.ttf",
        r"C:\Windows\Fonts\simhei.ttf",
    ]
    .into_iter()
    .find_map(|p| std::fs::read(p).ok());

    let latin_bold_bytes = std::fs::read(r"C:\Windows\Fonts\segoeuib.ttf").ok();
    let cjk_bold_bytes = [r"C:\Windows\Fonts\msyhbd.ttc", r"C:\Windows\Fonts\msyhbd.ttf"]
        .into_iter()
        .find_map(|p| std::fs::read(p).ok());

    let mut reg_chain = Vec::new();
    if let Some(bytes) = latin_reg_bytes {
        fonts
            .font_data
            .insert("apple_latin_reg".to_owned(), FontData::from_owned(bytes));
        reg_chain.push("apple_latin_reg".to_owned());
    }
    if let Some(bytes) = cjk_reg_bytes {
        fonts
            .font_data
            .insert("apple_cjk_reg".to_owned(), FontData::from_owned(bytes));
        reg_chain.push("apple_cjk_reg".to_owned());
    }

    if !reg_chain.is_empty() {
        let prop = fonts.families.entry(FontFamily::Proportional).or_default();
        for name in reg_chain.iter().rev() {
            prop.insert(0, name.clone());
        }
        let mono = fonts.families.entry(FontFamily::Monospace).or_default();
        for name in reg_chain.iter().rev() {
            mono.insert(0, name.clone());
        }
    }

    // 注册独立粗体字族 `AppleBold`
    let mut bold_chain = Vec::new();
    if let Some(bytes) = latin_bold_bytes {
        fonts
            .font_data
            .insert("apple_latin_bold".to_owned(), FontData::from_owned(bytes));
        bold_chain.push("apple_latin_bold".to_owned());
    }
    if let Some(bytes) = cjk_bold_bytes {
        fonts
            .font_data
            .insert("apple_cjk_bold".to_owned(), FontData::from_owned(bytes));
        bold_chain.push("apple_cjk_bold".to_owned());
    }
    for name in reg_chain {
        if !bold_chain.contains(&name) {
            bold_chain.push(name);
        }
    }
    if let Some(default_prop) = fonts.families.get(&FontFamily::Proportional).cloned() {
        for fallback in default_prop {
            if !bold_chain.contains(&fallback) {
                bold_chain.push(fallback);
            }
        }
    }
    fonts
        .families
        .insert(FontFamily::Name(Arc::from(APPLE_BOLD_FAMILY)), bold_chain);

    ctx.set_fonts(fonts);
}

/// 主页左 Hero 卡一键隐私模糊切换胶囊按钮。
fn apple_privacy_pill(ui: &mut egui::Ui, pal: &Palette, active: bool) -> egui::Response {
    let text = if active { "显示隐私" } else { "隐藏隐私" };
    let (fill, text_color, stroke) = if active {
        (pal.blue_soft, pal.blue, Stroke::new(1.0_f32, pal.blue))
    } else {
        (pal.bg_subtle, pal.text_secondary, Stroke::NONE)
    };
    ui.add(
        egui::Button::new(RichText::new(text).size(FONT_META).color(text_color))
            .fill(fill)
            .stroke(stroke)
            .rounding(Rounding::same(999.0))
            .min_size(Vec2::new(0.0, 24.0)),
    )
}

/// 判断别名是否包含 `@` 或邮箱前缀（防止开启隐私隐藏时别名为邮箱前缀导致间接泄漏）。
fn alias_exposes_email(alias: &str, email: Option<&str>) -> bool {
    let a = alias.trim();
    if a.contains('@') {
        return true;
    }
    if let Some(mail) = email.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((local, _)) = mail.split_once('@') {
            let local_trimmed = local.trim();
            if local_trimmed.chars().count() >= 3
                && a.to_ascii_lowercase()
                    .contains(&local_trimmed.to_ascii_lowercase())
            {
                return true;
            }
        }
    }
    false
}

/// 计算用于马赛克矩阵伪随机着色的稳定 64 位种子，保证每帧静止不闪烁。
fn stable_hash_u64(text: &str) -> u64 {
    let mut h = DefaultHasher::new();
    text.hash(&mut h);
    h.finish()
}

/// 自绘 Apple 风格柔和模糊马赛克遮罩胶囊（完全不渲染原始文本，物理级防截图/录屏还原）。
fn draw_mosaic_blur_pill(
    ui: &mut egui::Ui,
    pal: &Palette,
    dark_mode: bool,
    width: f32,
    height: f32,
    seed: u64,
) {
    let w = width.min(ui.available_width()).max(44.0);
    let h = height.max(13.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, h), Sense::hover());
    let painter = ui.painter();
    let radius = (h * 0.30).clamp(4.0, 9.0);

    // 1. 柔和磨砂胶囊底层
    let base_fill = if dark_mode {
        Color32::from_rgba_unmultiplied(46, 46, 50, 220)
    } else {
        Color32::from_rgba_unmultiplied(230, 232, 236, 235)
    };
    painter.rect_filled(rect, Rounding::same(radius), base_fill);

    // 2. 多行错落半透明像素马赛克矩阵（形成物理级高斯马赛克质感）
    let inner = rect.shrink(2.5);
    if inner.width() > 6.0 && inner.height() > 4.0 {
        let rows: usize = if h >= 22.0 { 3 } else { 2 };
        let cell_h = inner.height() / rows as f32;
        let cell_w = cell_h.clamp(4.5, 8.0);
        let cols = ((inner.width() / cell_w).floor() as usize).max(4);
        let step_w = inner.width() / cols as f32;

        let mut rng = seed ^ 0x9E37_79B9_7F4A_7C15;
        for r in 0..rows {
            for c in 0..cols {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let tone = ((rng >> 32) % 4) as u8;
                let block_color = if dark_mode {
                    match tone {
                        0 => Color32::from_rgba_unmultiplied(68, 68, 74, 210),
                        1 => Color32::from_rgba_unmultiplied(88, 88, 96, 185),
                        2 => Color32::from_rgba_unmultiplied(54, 54, 58, 220),
                        _ => Color32::from_rgba_unmultiplied(108, 108, 116, 165),
                    }
                } else {
                    match tone {
                        0 => Color32::from_rgba_unmultiplied(186, 190, 198, 200),
                        1 => Color32::from_rgba_unmultiplied(208, 211, 218, 185),
                        2 => Color32::from_rgba_unmultiplied(166, 170, 178, 190),
                        _ => Color32::from_rgba_unmultiplied(222, 224, 230, 175),
                    }
                };
                let cell_rect = Rect::from_min_size(
                    Pos2::new(
                        inner.left() + c as f32 * step_w + 0.5,
                        inner.top() + r as f32 * cell_h + 0.5,
                    ),
                    Vec2::new((step_w - 1.0).max(1.0), (cell_h - 1.0).max(1.0)),
                );
                painter.rect_filled(cell_rect, Rounding::same(1.2), block_color);
            }
        }
    }

    // 3. 柔和前景薄雾高光滤镜 + 微边界，模拟磨砂高斯模糊效果
    let haze_fill = if dark_mode {
        Color32::from_rgba_unmultiplied(28, 28, 32, 65)
    } else {
        Color32::from_rgba_unmultiplied(255, 255, 255, 60)
    };
    painter.rect_filled(rect, Rounding::same(radius), haze_fill);
    painter.rect_stroke(rect, Rounding::same(radius), Stroke::new(0.8_f32, pal.border));
}

/// 对底部状态栏或展开日志中出现的邮箱字符串执行脱敏替换。
fn redact_emails_in_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for chunk in input.split_inclusive(|c: char| c.is_whitespace()) {
        let trimmed = chunk.trim_end();
        let ws_suffix = &chunk[trimmed.len()..];
        if trimmed.contains('@') {
            let clean = trimmed.trim_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | '"' | '\'' | '「' | '」' | '（' | '）'
                )
            });
            if clean.contains('@') {
                if let Some(pos) = trimmed.find(clean) {
                    out.push_str(&trimmed[..pos]);
                    out.push_str("••••@••••");
                    out.push_str(&trimmed[pos + clean.len()..]);
                    out.push_str(ws_suffix);
                    continue;
                }
            }
        }
        out.push_str(chunk);
    }
    out
}

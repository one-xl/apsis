//! 应用配置与 Antigravity 2.0 文件白名单/黑名单定义模块。

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// 允许备份与替换的 Antigravity 2.0 顶层认证与状态文件白名单。
pub const AUTH_WHITELIST_FILES: &[&str] = &[
    "credential-user-scope",
    "app_storage.json",
    "Local State",
    "Preferences",
];

/// 允许备份与替换的 Antigravity 2.0 核心会话目录白名单。
pub const AUTH_WHITELIST_DIRS: &[&str] = &["Network", "Local Storage", "Session Storage"];

/// 可选的多分区浏览器状态目录名（包含时可保留内置网页登录会话）。
pub const OPTIONAL_PARTITIONS_DIR: &str = "Partitions";

/// 强制排除的缓存目录与运行锁文件黑名单（绝不备份、绝不纳入快照）。
pub const EXCLUDED_CACHE_AND_LOCK_NAMES: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "GPUPersistentCache",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
    "ShaderCache",
    "GrShaderCache",
    "ScriptCache",
    "CacheStorage",
    "Service Worker",
    "WebStorage",
    "Shared Dictionary",
    "DIPS",
    "DIPS-wal",
    "declarative_performance_observer.db",
    "declarative_performance_observer.db-journal",
    "lockfile",
    "LOCK",
    "SingletonLock",
    "SingletonCookie",
    "SingletonSocket",
];

/// 配置读写错误类型。
#[derive(Debug, Error)]
pub enum ConfigError {
    /// 读写文件系统失败。
    #[error("配置读写失败: {0}")]
    Io(#[from] std::io::Error),
    /// JSON 解析或序列化失败。
    #[error("配置格式解析失败: {0}")]
    Json(#[from] serde_json::Error),
}

/// 一键日志监控与自动切号策略配置。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct MonitorConfig {
    /// Antigravity 桌面端日志目录（默认 `%APPDATA%\Antigravity\logs`）。
    pub logs_dir: PathBuf,
    /// GUI/CLI 轮询日志增量的时间间隔（毫秒）。
    pub poll_interval_ms: u64,
    /// 命中额度不足且未看到显式停止词时，需日志连续静默多少秒才确认任务已停止。
    pub idle_confirm_secs: u64,
    /// 命中显式停止词后，再静默观察多少秒以防底层仍在自动重试。
    pub stop_signal_grace_secs: u64,
    /// 自动切号并重启桌面端后的冷却防抖时长（秒），防止新进程启动期重复触发。
    pub cooldown_after_switch_secs: u64,
    /// 因日志检测到额度不足被自动切走时，给当前账号标记的默认限流小时数。
    pub mark_rate_limit_hours: u64,
    /// 演练模式：仅检测并记录告警，不实际修改文件或重启进程。
    pub dry_run: bool,
    /// 判定“额度不足 / 限流”的日志关键词列表（大小写不敏感）。
    pub quota_keywords: Vec<String>,
    /// 判定“任务已停止”的显式日志关键词列表（大小写不敏感）。
    pub task_stopped_keywords: Vec<String>,
    /// 判定“底层已自动重试恢复”的日志关键词列表（大小写不敏感）。
    pub recovery_keywords: Vec<String>,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            logs_dir: default_logs_dir(),
            poll_interval_ms: 1000,
            idle_confirm_secs: 15,
            stop_signal_grace_secs: 3,
            cooldown_after_switch_secs: 60,
            mark_rate_limit_hours: 5,
            dry_run: false,
            quota_keywords: vec![
                "RESOURCE_EXHAUSTED".to_string(),
                "quota exceeded".to_string(),
                "quota reached".to_string(),
                "individual quota".to_string(),
                "status 429".to_string(),
                "HTTP 429".to_string(),
                "code: 429".to_string(),
                "Too Many Requests".to_string(),
                "rate_limit_exceeded".to_string(),
                "额度不足".to_string(),
                "配额已用完".to_string(),
                "额度已用尽".to_string(),
            ],
            task_stopped_keywords: vec![
                "task stopped".to_string(),
                "turn ended".to_string(),
                "execution halted".to_string(),
                "paused due to quota".to_string(),
                "stopped due to".to_string(),
                "aborted".to_string(),
                "任务已停止".to_string(),
                "已暂停".to_string(),
                "停止执行".to_string(),
            ],
            recovery_keywords: vec![
                "retry succeeded".to_string(),
                "streaming resumed".to_string(),
                "resumed".to_string(),
                "重试成功".to_string(),
            ],
        }
    }
}

/// 应用程序全局配置。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AppConfig {
    /// 配置结构版本号（用于旧版自动平滑升级）。
    pub config_version: u32,
    /// Antigravity 2.0 的 Roaming 数据目录（默认 `%APPDATA%\Antigravity`）。
    pub appdata_dir: PathBuf,
    /// Antigravity 2.0 主程序路径（默认 `%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe`）。
    pub exe_path: PathBuf,
    /// 本工具保存加密快照、索引与回滚点的本地仓库目录（默认 `%LOCALAPPDATA%\agy-switcher\vault`）。
    pub vault_dir: PathBuf,
    /// 可选的官方 `agy` CLI 可执行文件路径（仅用户显式启用只读刷新时使用）。
    pub agy_cli_path: Option<PathBuf>,
    /// 切换时是否同步导出/导入 Windows 凭据管理器中的 Antigravity 作用域凭据。
    pub sync_windows_credentials: bool,
    /// 备份与恢复时是否包含 `Partitions` 目录（含大量浏览器缓存与子窗体，默认关闭以防体积膨胀与文件锁冲突）。
    pub include_partitions: bool,
    /// 收录当前账号时优先采用 Windows 共享读热备份，不强关正在运行的 Antigravity 桌面端。
    pub hot_capture_without_stopping: bool,
    /// 切换前若当前识别为已录入账号，是否先自动刷新其快照以保留最新 Token。
    pub auto_backup_before_switch: bool,
    /// 切换前检测到 Antigravity 运行中时是否自动尝试关闭进程。
    pub auto_stop_process: bool,
    /// 优雅关闭超时后是否允许执行强制结束进程（适配托盘驻留模式 `runInBackground = true`）。
    pub force_kill_after_timeout: bool,
    /// 切号完成后是否自动重新启动 Antigravity 2.0 桌面端。
    pub auto_restart_after_switch: bool,
    /// 启动 Apsis 时自动开启日志值守监控。
    pub auto_start_monitor: bool,
    /// 自动监听剪贴板中的官方 `/usage` 文本并零接触同步到当前激活账号。
    pub auto_clipboard_quota_sync: bool,
    /// 检测到桌面端存在未收录的有效登录账号时自动热收录入库。
    pub auto_capture_new_login: bool,
    /// 主页是否开启隐私信息模糊马赛克隐藏模式（隐藏邮箱及含邮箱特征的账号名）。
    pub privacy_mask_enabled: bool,
    /// 界面主题偏好（true 为深色，false 为浅色）。
    pub dark_mode: bool,
    /// 一键日志监控与自动切号配置。
    pub monitor: MonitorConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        let appdata_dir = default_appdata_dir();
        let mut monitor = MonitorConfig::default();
        monitor.logs_dir = appdata_dir.join("logs");
        Self {
            config_version: 2,
            appdata_dir,
            exe_path: default_exe_path(),
            vault_dir: default_vault_dir(),
            agy_cli_path: detect_official_agy_cli(),
            sync_windows_credentials: true,
            include_partitions: false,
            hot_capture_without_stopping: true,
            auto_backup_before_switch: true,
            auto_stop_process: true,
            force_kill_after_timeout: true,
            auto_restart_after_switch: true,
            auto_start_monitor: true,
            auto_clipboard_quota_sync: true,
            auto_capture_new_login: true,
            privacy_mask_enabled: false,
            dark_mode: false,
            monitor,
        }
    }
}

impl AppConfig {
    /// 获取配置文件默认保存路径：`%LOCALAPPDATA%\agy-switcher\config.json`。
    pub fn default_config_file() -> PathBuf {
        local_app_data_root().join("agy-switcher").join("config.json")
    }

    /// 从指定路径加载配置；若文件不存在则返回默认配置，若为旧版配置则自动迁移至 v2 自动化策略。
    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let mut cfg: Self = serde_json::from_str(&raw)?;
        if cfg.config_version < 2 {
            cfg.config_version = 2;
            cfg.include_partitions = false;
            cfg.hot_capture_without_stopping = true;
            cfg.force_kill_after_timeout = true;
            cfg.auto_start_monitor = true;
            cfg.auto_clipboard_quota_sync = true;
            cfg.auto_capture_new_login = true;
        }
        if cfg.agy_cli_path.as_ref().map(|p| !p.is_file()).unwrap_or(true) {
            cfg.agy_cli_path = detect_official_agy_cli();
        }
        Ok(cfg)
    }

    /// 原子保存配置到指定 JSON 文件。
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_path = path.with_extension("json.tmp");
        let content = serde_json::to_string_pretty(self)?;
        fs::write(&tmp_path, content)?;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(tmp_path, path)?;
        Ok(())
    }

    /// 判断目录或文件名是否属于黑名单缓存/锁文件，应当无条件跳过。
    pub fn is_excluded_name(name: &str) -> bool {
        EXCLUDED_CACHE_AND_LOCK_NAMES
            .iter()
            .any(|item| item.eq_ignore_ascii_case(name))
    }

    /// 获取当前配置允许同步的白名单顶层目录清单。
    pub fn active_whitelist_dirs(&self) -> Vec<&'static str> {
        let mut dirs = AUTH_WHITELIST_DIRS.to_vec();
        if self.include_partitions {
            dirs.push(OPTIONAL_PARTITIONS_DIR);
        }
        dirs
    }
}

/// 获取当前用户的 `%APPDATA%` 根目录。
fn roaming_app_data_root() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Default\AppData\Roaming"))
}

/// 获取当前用户的 `%LOCALAPPDATA%` 根目录。
fn local_app_data_root() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Default\AppData\Local"))
}

/// 默认 Antigravity 2.0 Roaming 数据目录。
pub fn default_appdata_dir() -> PathBuf {
    roaming_app_data_root().join("Antigravity")
}

/// 默认 Antigravity 2.0 日志目录。
pub fn default_logs_dir() -> PathBuf {
    default_appdata_dir().join("logs")
}

/// 默认 Antigravity 2.0 可执行文件路径。
pub fn default_exe_path() -> PathBuf {
    local_app_data_root()
        .join("Programs")
        .join("Antigravity")
        .join("Antigravity.exe")
}

/// 默认本地仓库目录。
pub fn default_vault_dir() -> PathBuf {
    local_app_data_root().join("agy-switcher").join("vault")
}

/// 自动探测本机是否安装官方 `agy` CLI（优先探测 `%LOCALAPPDATA%\agy\bin` 与 PATH，不执行网络操作）。
pub fn detect_official_agy_cli() -> Option<PathBuf> {
    let exact_names = ["agy.exe", "agy.cmd", "agy.bat", "agy"];

    // 1. 优先检查官方默认安装目录 `%LOCALAPPDATA%\agy\bin`，确保未重启终端更新 PATH 时也能立即命中
    let official_bin = local_app_data_root().join("agy").join("bin");
    for candidate in exact_names {
        let full = official_bin.join(candidate);
        if full.is_file() {
            return Some(full);
        }
    }

    // 2. 检查当前进程 PATH
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for candidate in exact_names {
                let full = dir.join(candidate);
                if full.is_file() {
                    return Some(full);
                }
            }
        }
    }

    // 3. 兜底检查常见便携/全局目录
    let mut extra_dirs = vec![
        local_app_data_root().join("Programs").join("Antigravity").join("bin"),
        local_app_data_root().join("Programs").join("Antigravity").join("resources").join("bin"),
        roaming_app_data_root().join("Antigravity").join("bin"),
        roaming_app_data_root().join("npm"),
    ];
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        extra_dirs.push(PathBuf::from(profile).join(".local").join("bin"));
    }

    for dir in extra_dirs {
        for candidate in exact_names {
            let full = dir.join(candidate);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

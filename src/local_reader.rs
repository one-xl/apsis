//! 零风险本地只读状态识别、官方 `/usage` 文本解析与官方 `agy` CLI 受控刷新模块。
//!
//! 严格红线：
//! - 绝不发送任何 HTTP/HTTPS 请求，绝不连接未公开的内部接口或本地守护端口。
//! - 对 `app_storage.json` 与 `credential-user-scope` 仅执行只读读取，且自动过滤一切敏感 Token 字段。

use crate::config::{detect_official_agy_cli, AppConfig};
use crate::model::{ModelQuotaBucket, PlanTier, QuotaSnapshot, QuotaSource};
use crate::win_process::ProcessController;
use chrono::{DateTime, Duration, Local, NaiveDateTime, TimeZone, Utc};
use serde_json::Value;
use std::collections::hash_map::DefaultHasher;
use std::fs::{self, File};
use std::hash::{Hash, Hasher};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration as StdDuration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 敏感字段名称黑名单（读取 `app_storage.json` 时绝不提取、绝不展示这些字段）。
const SENSITIVE_KEY_WORDS: &[&str] = &["token", "secret", "password", "passwd", "credential", "apikey"];

/// 当前本机 Antigravity 2.0 桌面端只读观测快照。
#[derive(Debug, Clone, Default)]
pub struct CurrentDesktopState {
    /// 读取到的 `credential-user-scope` 作用域字符串。
    pub scope_id: Option<String>,
    /// 从 `app_storage.json` 识别到的当前登录邮箱。
    pub email: Option<String>,
    /// `app_storage.json` 是否存在且可读。
    pub app_storage_found: bool,
    /// `%APPDATA%\Antigravity` 目录是否存在。
    pub appdata_exists: bool,
    /// `Antigravity.exe` 是否存在。
    pub exe_exists: bool,
    /// 当前运行中的 `Antigravity.exe` PID 列表。
    pub running_pids: Vec<u32>,
    /// `lockfile` 是否存在。
    pub lockfile_exists: bool,
}

impl CurrentDesktopState {
    /// 当前是否存在运行中的桌面端进程。
    pub fn is_running(&self) -> bool {
        !self.running_pids.is_empty()
    }
}

/// 只读采集当前 Antigravity 2.0 桌面端登录态与运行状态。
pub fn inspect_current_state<P: ProcessController>(
    config: &AppConfig,
    proc_ctrl: &P,
) -> CurrentDesktopState {
    let appdata_exists = config.appdata_dir.is_dir();
    let exe_exists = config.exe_path.is_file();
    let running_pids = proc_ctrl
        .list_antigravity_pids(&config.exe_path)
        .unwrap_or_default();
    let lockfile_exists = proc_ctrl.is_lockfile_present(&config.appdata_dir);

    let scope_id = read_scope_file(&config.appdata_dir.join("credential-user-scope"));
    let app_storage_path = config.appdata_dir.join("app_storage.json");
    let app_storage_found = app_storage_path.is_file();
    let email = if app_storage_found {
        read_email_from_app_storage(&app_storage_path)
    } else {
        None
    };

    CurrentDesktopState {
        scope_id,
        email,
        app_storage_found,
        appdata_exists,
        exe_exists,
        running_pids,
        lockfile_exists,
    }
}

/// 只读读取 `credential-user-scope`（限最大 512 字节防止异常大文件）。
pub fn read_scope_file(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(512).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf).trim().to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

/// 从 `app_storage.json` 只读提取当前登录邮箱，兼容新版 `agy.onboarding.lastLoginUsername` 与旧版 `jetski.onboarding.lastLoginUsername`。
pub fn read_email_from_app_storage(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(&raw).ok()?;

    // 1. 优先匹配扁平键（Antigravity 2.x 新版使用 agy.*，旧版使用 jetski.*）
    if let Some(obj) = value.as_object() {
        for key in [
            "agy.onboarding.lastLoginUsername",
            "jetski.onboarding.lastLoginUsername",
        ] {
            if let Some(v) = obj.get(key).and_then(|x| x.as_str()) {
                let trimmed = v.trim();
                if looks_like_email(trimmed) {
                    return Some(trimmed.to_string());
                }
            }
        }
    }

    // 2. 兼容嵌套路径 `agy/jetski -> onboarding -> lastLoginUsername`
    for ns in ["agy", "jetski"] {
        if let Some(v) = value
            .get(ns)
            .and_then(|j| j.get("onboarding"))
            .and_then(|o| o.get("lastLoginUsername"))
            .and_then(|x| x.as_str())
        {
            let trimmed = v.trim();
            if looks_like_email(trimmed) {
                return Some(trimmed.to_string());
            }
        }
    }

    // 3. 安全递归搜索符合邮箱格式的用户字段（跳过一切敏感 Token/Secret 键）
    find_email_in_json(&value)
}

/// 在 JSON 值中安全查找邮箱字段，自动屏蔽任何包含敏感词的键。
fn find_email_in_json(value: &Value) -> Option<String> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let lower_k = k.to_ascii_lowercase();
                if SENSITIVE_KEY_WORDS.iter().any(|w| lower_k.contains(w)) {
                    continue;
                }
                if (lower_k.contains("email")
                    || lower_k.contains("username")
                    || lower_k.contains("account"))
                    && v.as_str().map(looks_like_email).unwrap_or(false)
                {
                    return v.as_str().map(|s| s.trim().to_string());
                }
            }
            for (k, v) in map {
                let lower_k = k.to_ascii_lowercase();
                if SENSITIVE_KEY_WORDS.iter().any(|w| lower_k.contains(w)) {
                    continue;
                }
                if let Some(found) = find_email_in_json(v) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(arr) => arr.iter().find_map(find_email_in_json),
        _ => None,
    }
}

/// 轻量邮箱格式校验。
fn looks_like_email(s: &str) -> bool {
    let s = s.trim();
    if s.len() < 5 || s.len() > 160 || s.contains(' ') {
        return false;
    }
    if let Some((local, domain)) = s.split_once('@') {
        !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
    } else {
        false
    }
}

/// 解析用户从 Antigravity 客户端 `Usage` 面板或官方 `agy /usage` 复制的额度文本（纯本地解析，零网络风险）。
///
/// 支持单行写法与 Antigravity 2.0 桌面端原生多行分组面板写法：
/// - `5h: 72% resets in 2h 15m` / `Weekly: 88% (resets in 4d 3h)`
/// - `Gemini Models` -> `Weekly limit` -> `65% left` -> `Resets in 5d 21h` / `5h limit` -> `59% left` -> `Resets in 3h 46m`
/// - `Claude and GPT models` -> `Weekly limit` -> `100% left` / `5h limit` -> `100% left`
pub fn parse_usage_text(raw: &str, now: DateTime<Utc>) -> QuotaSnapshot {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum WindowKind {
        FiveHour,
        Weekly,
    }

    let mut snapshot = QuotaSnapshot {
        source: QuotaSource::ManualCalibrated,
        updated_at: now,
        ..Default::default()
    };

    let normalized_lines: Vec<String> = raw
        .replace('|', "\n")
        .replace('；', "\n")
        .replace(';', "\n")
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    let mut current_group: Option<&'static str> = None;
    let mut active_kind: Option<WindowKind> = None;
    let mut pending_bare_kind: Option<WindowKind> = None;
    let mut last_bucket_idx: Option<usize> = None;

    for line in &normalized_lines {
        let lower = line.to_ascii_lowercase();
        let pct = extract_first_percent(line);
        let reset_dur = extract_reset_duration(line);
        let reset_at = reset_dur.map(|d| now + d);

        // 跳过单纯的标题 `Usage`
        if lower == "usage" || lower == "用量" {
            continue;
        }

        // 识别 Antigravity 2.0 Usage 面板中的分组标题行（无百分比）
        if pct.is_none() && reset_dur.is_none() {
            if lower.contains("claude") && lower.contains("gpt") {
                current_group = Some("Claude & GPT");
                active_kind = None;
                last_bucket_idx = None;
                continue;
            }
            if lower == "gemini models" || lower == "gemini" || (lower.contains("gemini") && lower.contains("model")) {
                current_group = Some("Gemini");
                active_kind = None;
                last_bucket_idx = None;
                continue;
            }
        }

        let is_5h = lower.contains("5h")
            || lower.contains("5-hour")
            || lower.contains("5 hour")
            || line.contains("5小时")
            || line.contains("五小时");
        let is_weekly = lower.contains("week")
            || lower.contains("7d")
            || line.contains("每周")
            || line.contains("周额度")
            || line.contains("周配额")
            || line.contains("本周");

        if is_5h {
            active_kind = Some(WindowKind::FiveHour);
            pending_bare_kind = if pct.is_none() {
                Some(WindowKind::FiveHour)
            } else {
                None
            };
        } else if is_weekly {
            active_kind = Some(WindowKind::Weekly);
            pending_bare_kind = if pct.is_none() {
                Some(WindowKind::Weekly)
            } else {
                None
            };
        }

        // 检查是否为限流提示行
        if lower.contains("429")
            || lower.contains("resource_exhausted")
            || lower.contains("quota reached")
            || lower.contains("quota exceeded")
            || line.contains("额度不足")
            || line.contains("已用尽")
        {
            let cooldown = reset_at.unwrap_or_else(|| now + Duration::hours(5));
            snapshot.rate_limited_until = Some(cooldown);
            if snapshot.window_5h_percent.is_none() {
                snapshot.window_5h_percent = Some(0.0);
            }
        }

        // 若处于明确分组（如 `Gemini Models` / `Claude and GPT models`）中
        if let Some(group) = current_group {
            if let Some(kind) = active_kind {
                let kind_tag = match kind {
                    WindowKind::FiveHour => "5h",
                    WindowKind::Weekly => "周",
                };
                let bucket_name = format!("{} {}", group, kind_tag);

                if let Some(p) = pct {
                    // 写入或更新该分组对应的桶
                    let idx = if let Some(pos) =
                        snapshot.model_buckets.iter().position(|b| b.name == bucket_name)
                    {
                        snapshot.model_buckets[pos].remaining_percent = p;
                        if let Some(ts) = reset_at {
                            snapshot.model_buckets[pos].reset_at = Some(ts);
                        }
                        pos
                    } else {
                        snapshot.model_buckets.push(ModelQuotaBucket {
                            name: bucket_name,
                            remaining_percent: p,
                            reset_at,
                            note: None,
                        });
                        snapshot.model_buckets.len() - 1
                    };
                    last_bucket_idx = Some(idx);

                    // 汇总全局最紧缺（最低可用）的 5h / Weekly 百分比到主卡片槽位
                    match kind {
                        WindowKind::FiveHour => {
                            let replace = snapshot
                                .window_5h_percent
                                .map(|cur| p < cur)
                                .unwrap_or(true);
                            if replace {
                                snapshot.window_5h_percent = Some(p);
                                if let Some(ts) = reset_at {
                                    snapshot.window_5h_reset_at = Some(ts);
                                }
                            }
                        }
                        WindowKind::Weekly => {
                            let replace = snapshot
                                .window_weekly_percent
                                .map(|cur| p < cur)
                                .unwrap_or(true);
                            if replace {
                                snapshot.window_weekly_percent = Some(p);
                                if let Some(ts) = reset_at {
                                    snapshot.window_weekly_reset_at = Some(ts);
                                }
                            }
                        }
                    }
                    continue;
                }

                // 单独一行的 `Resets in ...` 附着到刚刚解析的桶与主窗口
                if let Some(ts) = reset_at {
                    if let Some(idx) = last_bucket_idx {
                        if let Some(b) = snapshot.model_buckets.get_mut(idx) {
                            b.reset_at = Some(ts);
                            let val = b.remaining_percent;
                            match kind {
                                WindowKind::FiveHour => {
                                    if snapshot.window_5h_percent == Some(val)
                                        && snapshot.window_5h_reset_at.is_none()
                                    {
                                        snapshot.window_5h_reset_at = Some(ts);
                                    }
                                }
                                WindowKind::Weekly => {
                                    if snapshot.window_weekly_percent == Some(val)
                                        && snapshot.window_weekly_reset_at.is_none()
                                    {
                                        snapshot.window_weekly_reset_at = Some(ts);
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }

                // 仅出现 `Weekly limit` / `5h limit` 标题行，等待下一行百分比
                if is_5h || is_weekly {
                    continue;
                }
            }
        }

        if is_5h {
            if let Some(p) = pct {
                snapshot.window_5h_percent = Some(p);
            }
            if let Some(ts) = reset_at {
                snapshot.window_5h_reset_at = Some(ts);
            }
            continue;
        }

        if is_weekly {
            if let Some(p) = pct {
                snapshot.window_weekly_percent = Some(p);
            }
            if let Some(ts) = reset_at {
                snapshot.window_weekly_reset_at = Some(ts);
            }
            continue;
        }

        // 单独跟在无百分比 `Weekly limit` / `5h limit` 后的裸百分比或重置时间行（排除分模型命名行）
        if current_group.is_none() && detect_model_bucket_name(line).is_none() {
            if let Some(kind) = pending_bare_kind {
                if let Some(p) = pct {
                    match kind {
                        WindowKind::FiveHour => snapshot.window_5h_percent = Some(p),
                        WindowKind::Weekly => snapshot.window_weekly_percent = Some(p),
                    }
                    if let Some(ts) = reset_at {
                        match kind {
                            WindowKind::FiveHour => snapshot.window_5h_reset_at = Some(ts),
                            WindowKind::Weekly => snapshot.window_weekly_reset_at = Some(ts),
                        }
                    }
                    continue;
                }
                if let Some(ts) = reset_at {
                    match kind {
                        WindowKind::FiveHour if snapshot.window_5h_reset_at.is_none() => {
                            snapshot.window_5h_reset_at = Some(ts);
                            pending_bare_kind = None;
                            continue;
                        }
                        WindowKind::Weekly if snapshot.window_weekly_reset_at.is_none() => {
                            snapshot.window_weekly_reset_at = Some(ts);
                            pending_bare_kind = None;
                            continue;
                        }
                        _ => {}
                    }
                }
            }
        }

        // 检查是否属于分模型组单行额度（如 `Gemini Pro: 65%` / `Claude: 40%`）
        if let Some(model_name) = detect_model_bucket_name(line) {
            if let Some(p) = pct {
                snapshot.model_buckets.push(ModelQuotaBucket {
                    name: model_name,
                    remaining_percent: p,
                    reset_at,
                    note: None,
                });
                continue;
            }
        }

        // 通用行若仅写了一个百分比或重置时长且尚未赋值 5h，则兜底填到 5h
        if snapshot.window_5h_percent.is_none() {
            if let Some(p) = pct {
                snapshot.window_5h_percent = Some(p);
            }
        }
        if snapshot.window_5h_reset_at.is_none() {
            if let Some(ts) = reset_at {
                snapshot.window_5h_reset_at = Some(ts);
            }
        }
    }

    snapshot
}

/// 从文本中提取首个 `0~100` 的百分比数字。
fn extract_first_percent(text: &str) -> Option<f32> {
    let bytes = text.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'%' && idx > 0 {
            let mut start = idx;
            while start > 0 {
                let c = bytes[start - 1];
                if c.is_ascii_digit() || c == b'.' {
                    start -= 1;
                } else {
                    break;
                }
            }
            if start < idx {
                if let Ok(val) = text[start..idx].parse::<f32>() {
                    return Some(val.clamp(0.0, 100.0));
                }
            }
        }
    }
    None
}

/// 从中英文重置提示中提取时间间隔（支持 `2h 15m`、`4d 3h`、`3小时20分钟`、`45m`）。
/// 会自动避开行首窗口标签（如 `5h:`、`5小时额度`、`7d:`），避免与实际重置倒计时叠加。
fn extract_reset_duration(text: &str) -> Option<Duration> {
    let lower = text.to_ascii_lowercase();
    // 1. 优先截取 `reset` 提示词之后的片段（如 "5h: 72% resets in 2h 15m"）
    let candidate = if let Some(idx) = lower.find("reset") {
        &text[idx..]
    } else if let Some(pct_idx) = text.rfind('%') {
        // 2. 若无英文 reset 词但存在百分比，取最后一个 `%` 之后（如 "5小时额度剩余 30%，1小时30分钟后重置"）
        &text[pct_idx + 1..]
    } else {
        // 3. 否则剥离常见的窗口标签前缀
        let trimmed = text.trim();
        let lower_t = trimmed.to_ascii_lowercase();
        if lower_t.starts_with("5h") || lower_t.starts_with("7d") {
            &trimmed[2..]
        } else if trimmed.starts_with("5小时") {
            &trimmed["5小时".len()..]
        } else {
            trimmed
        }
    };

    let normalized = candidate
        .replace("小时", "h ")
        .replace("时", "h ")
        .replace("分钟", "m ")
        .replace("分", "m ")
        .replace("天", "d ")
        .replace("秒", "s ");

    let mut total_secs: i64 = 0;
    let mut matched_any = false;
    let chars: Vec<char> = normalized.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let num: i64 = chars[start..i].iter().collect::<String>().parse().unwrap_or(0);
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            if i < chars.len() {
                let unit = chars[i].to_ascii_lowercase();
                match unit {
                    'd' => {
                        total_secs += num * 86_400;
                        matched_any = true;
                        i += 1;
                        continue;
                    }
                    'h' => {
                        total_secs += num * 3_600;
                        matched_any = true;
                        i += 1;
                        continue;
                    }
                    'm' => {
                        total_secs += num * 60;
                        matched_any = true;
                        i += 1;
                        continue;
                    }
                    's' => {
                        total_secs += num;
                        matched_any = true;
                        i += 1;
                        continue;
                    }
                    _ => {}
                }
            }
        } else {
            i += 1;
        }
    }

    if matched_any && total_secs > 0 {
        Some(Duration::seconds(total_secs))
    } else {
        None
    }
}

/// 识别模型桶名称。
fn detect_model_bucket_name(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("gemini") {
        if lower.contains("pro") {
            Some("Gemini Pro".to_string())
        } else if lower.contains("flash") {
            Some("Gemini Flash".to_string())
        } else {
            Some("Gemini".to_string())
        }
    } else if lower.contains("claude") {
        Some("Claude".to_string())
    } else if lower.contains("gpt") {
        Some("GPT-OSS".to_string())
    } else {
        None
    }
}

/// 官方 `agy` CLI 一键安装与环境自检回执。
#[derive(Debug, Clone)]
pub struct OfficialCliSetupReport {
    /// 检测或新安装后的官方 `agy.exe` 绝对路径。
    pub cli_path: PathBuf,
    /// 解析到的官方 CLI 版本号（如 `1.5.17`）。
    pub version: Option<String>,
    /// 本次是否从 Google 官方源执行了全新下载安装。
    pub freshly_installed: bool,
}

/// 从 `agy --version` 等命令行输出文本中提取规范版本号（优先识别 `x.y.z` 语义版本）。
pub fn extract_cli_version_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first_line = trimmed.lines().next()?.trim();
    for token in first_line.split_whitespace() {
        let cleaned = token
            .trim_start_matches('v')
            .trim_start_matches('V')
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-');
        let parts: Vec<&str> = cleaned.split('.').collect();
        if parts.len() >= 2
            && parts[0].chars().all(|c| c.is_ascii_digit())
            && !parts[0].is_empty()
            && parts[1]
                .chars()
                .take_while(|c| *c != '-')
                .all(|c| c.is_ascii_digit())
        {
            return Some(cleaned.to_string());
        }
    }
    Some(first_line.chars().take(32).collect())
}

/// 探测指定 `agy` CLI 可执行文件版本号（无窗口非交互执行，无法执行或损坏时返回 `None`）。
pub fn probe_official_cli_version(cli_path: &Path) -> Option<String> {
    if !cli_path.is_file() {
        return None;
    }
    let (ok, stdout, stderr) = run_agy_non_interactive(cli_path, &["--version"]).ok()?;
    if !ok {
        return None;
    }
    let combined = if !stdout.is_empty() { stdout } else { stderr };
    extract_cli_version_string(&combined)
}

/// 一键检测或自动从 Google Antigravity 官方源安装 `agy-cli`，并返回可用路径与版本信息。
///
/// - 若本机已安装且可正常执行 `--version`，毫秒级完成核验并直接返回（不重复下载）。
/// - 若本机尚未安装或原可执行文件损坏，无窗口静默调用 Windows 官方安装脚本
///   `https://antigravity.google/cli/install.ps1` 自动完成下载、SHA-512 校验与目录部署，实现打开即用。
pub fn install_or_verify_official_agy_cli(
    configured_path: Option<&Path>,
) -> Result<OfficialCliSetupReport, String> {
    let existing = configured_path
        .filter(|p| p.is_file())
        .map(Path::to_path_buf)
        .or_else(detect_official_agy_cli);

    if let Some(path) = existing {
        if let Some(version) = probe_official_cli_version(&path) {
            return Ok(OfficialCliSetupReport {
                cli_path: path,
                version: Some(version),
                freshly_installed: false,
            });
        }
        // 若 `%LOCALAPPDATA%\agy\bin\agy.exe` 损坏，清理后触发官方安装脚本重新修复安装
        let _ = fs::remove_file(&path);
    }

    run_official_agy_install_script()?;

    let installed_path = detect_official_agy_cli().ok_or_else(|| {
        "官方安装脚本已执行完成，但未检测到 `%LOCALAPPDATA%\\agy\\bin\\agy.exe`，请检查网络连通性后重试。"
            .to_string()
    })?;
    let version = probe_official_cli_version(&installed_path);
    Ok(OfficialCliSetupReport {
        cli_path: installed_path,
        version,
        freshly_installed: true,
    })
}

/// 通过 Windows 系统自带 PowerShell 无窗口非交互执行 Google 官方 `agy-cli` 安装脚本。
fn run_official_agy_install_script() -> Result<(), String> {
    let ps_cmd = "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; \
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; \
        Invoke-RestMethod -Uri 'https://antigravity.google/cli/install.ps1' | Invoke-Expression";

    let mut last_err = String::new();
    for shell in ["powershell.exe", "pwsh.exe"] {
        let mut cmd = Command::new(shell);
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps_cmd,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        match cmd.output() {
            Ok(out) => {
                if out.status.success() {
                    return Ok(());
                }
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let detail = if !stderr.is_empty() {
                    stderr
                } else if !stdout.is_empty() {
                    stdout
                } else {
                    format!("退出码 {:?}", out.status.code())
                };
                return Err(format!("官方 agy-cli 自动安装失败: {}", detail));
            }
            Err(e) => {
                last_err = format!("{}: {}", shell, e);
            }
        }
    }
    Err(format!("未能调用 PowerShell 执行官方安装脚本（{}）", last_err))
}

/// 官方 `agy` CLI 单次额度探测回执（附带从官方日志提取的真实认证账号邮箱，用于防串号校验）。
#[derive(Debug, Clone)]
pub struct OfficialCliQuotaProbe {
    /// 解析得到的双模型池实时配额快照。
    pub quota: QuotaSnapshot,
    /// 若官方返回中携带订阅套餐等级，则一并提取。
    pub plan_tier: Option<PlanTier>,
    /// 从官方 `--log-file` 的 `applyAuthResult: email=...` 提取的本次查询真实认证邮箱。
    pub authenticated_email: Option<String>,
}

/// 从官方 `agy` CLI 运行日志中提取最后一次认证成功的用户邮箱（`applyAuthResult: email=...`）。
pub fn parse_authenticated_email_from_cli_log(log_text: &str) -> Option<String> {
    let mut found = None;
    for line in log_text.lines() {
        if let Some(pos) = line.find("applyAuthResult:") {
            let tail = &line[pos..];
            if let Some(epos) = tail.find("email=") {
                let after = &tail[epos + "email=".len()..];
                let candidate = after
                    .split(|c: char| c == ',' || c.is_whitespace() || c == ';')
                    .next()
                    .unwrap_or("")
                    .trim();
                if looks_like_email(candidate) {
                    found = Some(candidate.to_string());
                }
            }
        }
    }
    found
}

/// 临时日志文件自动清理守卫（离开作用域必删）。
struct TempProbeLogGuard(PathBuf);

impl Drop for TempProbeLogGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// 受控调用本机官方 `agy` CLI 实时查询当前登录账号的官方配额（免再次登录、零消耗额度、无黑窗）。
pub fn try_read_official_cli_quota(cli_path: Option<&Path>) -> Result<QuotaSnapshot, String> {
    try_read_official_cli_quota_verified(cli_path).map(|p| p.quota)
}

/// 受控调用本机官方 `agy` CLI 查询双模型池实时额度，并同时尝试提取订阅套餐信息。
pub fn try_read_official_cli_quota_with_tier(
    cli_path: Option<&Path>,
) -> Result<(QuotaSnapshot, Option<PlanTier>), String> {
    let probe = try_read_official_cli_quota_verified(cli_path)?;
    Ok((probe.quota, probe.plan_tier))
}

/// 受控调用本机官方 `agy` CLI 查询双模型池实时额度，同时借助 `--log-file` 捕获本次实际认证的账号邮箱用于防串号校验。
pub fn try_read_official_cli_quota_verified(
    cli_path: Option<&Path>,
) -> Result<OfficialCliQuotaProbe, String> {
    let discovered = cli_path
        .filter(|p| p.is_file())
        .map(Path::to_path_buf)
        .or_else(detect_official_agy_cli);

    let path = discovered.ok_or_else(|| {
        "本机未检测到官方 `agy` CLI（默认位于 %LOCALAPPDATA%\\agy\\bin\\agy.exe），已保持纯本地只读模式。".to_string()
    })?;

    let unique_nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp_log = std::env::temp_dir().join(format!(
        "apsis_agy_probe_{}_{}.log",
        std::process::id(),
        unique_nanos
    ));
    let _cleanup = TempProbeLogGuard(tmp_log.clone());
    let tmp_log_str = tmp_log.to_string_lossy().into_owned();

    // 1. 优先执行官方结构化 JSON 无交互只读命令，并指定独立临时日志以便核验实际认证身份
    let (ok_json, stdout_json, stderr_json) = run_agy_non_interactive(
        &path,
        &[
            "--log-file",
            &tmp_log_str,
            "-p",
            "/usage",
            "--output-format",
            "json",
        ],
    )?;
    if ok_json && !stdout_json.is_empty() {
        if let Ok((quota, plan_tier)) = parse_official_cli_usage_output(&stdout_json, Utc::now()) {
            let authenticated_email = fs::read_to_string(&tmp_log)
                .ok()
                .and_then(|txt| parse_authenticated_email_from_cli_log(&txt));
            return Ok(OfficialCliQuotaProbe {
                quota,
                plan_tier,
                authenticated_email,
            });
        }
    }

    // 2. 兜底执行轻量纯文本只读命令
    let (ok_txt, stdout_txt, stderr_txt) =
        run_agy_non_interactive(&path, &["--log-file", &tmp_log_str, "-p", "/usage"])?;
    if ok_txt && !stdout_txt.is_empty() {
        let (quota, plan_tier) = parse_official_cli_usage_output(&stdout_txt, Utc::now())?;
        let authenticated_email = fs::read_to_string(&tmp_log)
            .ok()
            .and_then(|txt| parse_authenticated_email_from_cli_log(&txt));
        return Ok(OfficialCliQuotaProbe {
            quota,
            plan_tier,
            authenticated_email,
        });
    }

    let detail = [stderr_json, stdout_json, stderr_txt, stdout_txt]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "CLI 未返回有效数据".to_string());

    if detail.to_ascii_lowercase().contains("authentication required") {
        return Err(
            "官方 `agy` CLI 未检测到有效登录凭据，请先在 Antigravity 桌面端完成账号登录后重试。"
                .to_string(),
        );
    }

    Err(format!("官方 `agy` CLI 读取额度失败: {}", detail))
}

/// 以无窗口静默方式调用官方 `agy` CLI 子命令（带 25 秒超时保护与异步流读取，防止单账号查询挂起）。
fn run_agy_non_interactive(path: &Path, args: &[&str]) -> Result<(bool, String, String), String> {
    let mut cmd = Command::new(path);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("调用官方 `agy` CLI 失败: {}", e))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let timeout = StdDuration::from_secs(25);
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err("调用官方 `agy` CLI 查询超时（>25 秒）".to_string());
                }
                thread::sleep(StdDuration::from_millis(80));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = out_handle.join();
                let _ = err_handle.join();
                return Err(format!("等待官方 `agy` CLI 进程状态失败: {}", e));
            }
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
    Ok((status.success(), stdout, stderr))
}

/// 解析官方 CLI 返回的 RFC3339 重置时间戳，过滤 `1970-01-01T00:00:00Z` 等纪元零值占位符。
fn parse_nonzero_reset_time(raw: &str) -> Option<DateTime<Utc>> {
    let dt = DateTime::parse_from_rfc3339(raw.trim())
        .ok()?
        .with_timezone(&Utc);
    // 946_684_800 = 2000-01-01T00:00:00Z，早于该时间说明窗口满额尚未启用计时器
    if dt.timestamp() > 946_684_800 {
        Some(dt)
    } else {
        None
    }
}

/// 精确解析官方 `agy -p "/usage" --output-format json` 或 TSV 格式输出为双模型池快照。
pub fn parse_official_cli_usage_output(
    stdout: &str,
    now: DateTime<Utc>,
) -> Result<(QuotaSnapshot, Option<PlanTier>), String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("官方 CLI 返回内容为空".to_string());
    }

    // 1. 解析官方 JSON 载荷
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            if let Some(err_msg) = v.get("error").and_then(|e| e.as_str()) {
                if !err_msg.trim().is_empty() {
                    return Err(err_msg.trim().to_string());
                }
            }
            if v.get("status").and_then(|s| s.as_str()) == Some("ERROR") {
                return Err("官方 CLI 返回状态为 ERROR".to_string());
            }

            let tier = v
                .get("plan_tier")
                .or_else(|| v.get("command").and_then(|c| c.get("data")).and_then(|d| d.get("plan_tier")))
                .and_then(|t| t.as_str())
                .map(PlanTier::from_label)
                .filter(|t| *t != PlanTier::Unknown);

            if let Some(groups) = v
                .get("command")
                .and_then(|c| c.get("data"))
                .and_then(|d| d.get("groups"))
                .and_then(|g| g.as_array())
            {
                let mut snap = QuotaSnapshot {
                    source: QuotaSource::OfficialCli,
                    updated_at: now,
                    ..Default::default()
                };
                let mut all_5h_exhausted = true;
                let mut saw_any_5h = false;
                let mut earliest_5h_reset: Option<DateTime<Utc>> = None;

                for group in groups {
                    let raw_group = group.get("name").and_then(|s| s.as_str()).unwrap_or("");
                    let group_label = normalize_cli_group_name(raw_group);
                    let Some(buckets) = group.get("buckets").and_then(|b| b.as_array()) else {
                        continue;
                    };

                    for b in buckets {
                        let win = b.get("window").and_then(|s| s.as_str()).unwrap_or("");
                        let id = b.get("id").and_then(|s| s.as_str()).unwrap_or("");
                        let b_name = b.get("name").and_then(|s| s.as_str()).unwrap_or("");
                        let frac = b
                            .get("remaining_fraction")
                            .and_then(|x| x.as_f64())
                            .unwrap_or(0.0);
                        let pct = ((frac * 100.0) as f32).clamp(0.0, 100.0);
                        let reset_at = b
                            .get("reset_time")
                            .and_then(|s| s.as_str())
                            .and_then(parse_nonzero_reset_time);

                        let is_5h = win.eq_ignore_ascii_case("5h")
                            || id.contains("5h")
                            || b_name.to_ascii_lowercase().contains("five hour");
                        let is_weekly = win.eq_ignore_ascii_case("weekly")
                            || id.contains("weekly")
                            || b_name.to_ascii_lowercase().contains("weekly");

                        let suffix = if is_5h {
                            "5h"
                        } else if is_weekly {
                            "周"
                        } else {
                            win
                        };
                        let bucket_title = format!("{} {}", group_label, suffix);
                        snap.model_buckets.push(ModelQuotaBucket {
                            name: bucket_title,
                            remaining_percent: pct,
                            reset_at,
                            note: None,
                        });

                        if is_5h {
                            saw_any_5h = true;
                            if pct > 0.01 {
                                all_5h_exhausted = false;
                            }
                            if let Some(ts) = reset_at {
                                if ts > now {
                                    earliest_5h_reset = Some(match earliest_5h_reset {
                                        Some(cur) if cur <= ts => cur,
                                        _ => ts,
                                    });
                                }
                            }
                            let replace = snap.window_5h_percent.map(|cur| pct < cur).unwrap_or(true);
                            if replace {
                                snap.window_5h_percent = Some(pct);
                                snap.window_5h_reset_at = reset_at;
                            }
                        } else if is_weekly {
                            let replace = snap
                                .window_weekly_percent
                                .map(|cur| pct < cur)
                                .unwrap_or(true);
                            if replace {
                                snap.window_weekly_percent = Some(pct);
                                snap.window_weekly_reset_at = reset_at;
                            }
                        }
                    }
                }

                if saw_any_5h && all_5h_exhausted {
                    snap.rate_limited_until = earliest_5h_reset.or(snap.window_5h_reset_at);
                }

                if !snap.model_buckets.is_empty()
                    || snap.window_5h_percent.is_some()
                    || snap.window_weekly_percent.is_some()
                {
                    return Ok((snap, tier));
                }
            }

            // 若 JSON 中无 groups 但包含 response 文本，则继续解析 TSV/文本格式
            if let Some(resp_text) = v.get("response").and_then(|r| r.as_str()) {
                let mut inner = parse_cli_tsv_or_text(resp_text, now);
                inner.source = QuotaSource::OfficialCli;
                return Ok((inner, tier));
            }
        }
    }

    // 2. 非 JSON 输出：尝试解析官方 `-p "/usage"` 的制表符 TSV 或文本
    let mut parsed = parse_cli_tsv_or_text(trimmed, now);
    parsed.source = QuotaSource::OfficialCli;
    if parsed.model_buckets.is_empty()
        && parsed.window_5h_percent.is_none()
        && parsed.window_weekly_percent.is_none()
    {
        return Err(format!("未能识别官方 CLI 返回格式: {}", trimmed));
    }
    Ok((parsed, None))
}

/// 将官方 CLI 返回的分组名统一映射为界面简洁标签。
fn normalize_cli_group_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.contains("gemini") {
        "Gemini".to_string()
    } else if lower.contains("claude") || lower.contains("gpt") {
        "Claude & GPT".to_string()
    } else if raw.trim().is_empty() {
        "默认模型".to_string()
    } else {
        raw.trim().to_string()
    }
}

/// 解析官方 CLI `agy -p "/usage"` 的制表符（TSV）输出，或回退通用多行文本解析器。
fn parse_cli_tsv_or_text(raw: &str, now: DateTime<Utc>) -> QuotaSnapshot {
    let mut snap = QuotaSnapshot {
        source: QuotaSource::OfficialCli,
        updated_at: now,
        ..Default::default()
    };
    let mut saw_tsv = false;
    let mut all_5h_exhausted = true;
    let mut saw_any_5h = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').map(str::trim).collect();
        if cols.len() >= 3 {
            if let Some(pct) = extract_first_percent(cols[2]) {
                saw_tsv = true;
                let group_label = normalize_cli_group_name(cols[0]);
                let label_lower = cols[1].to_ascii_lowercase();
                let is_5h = label_lower.contains("five hour") || label_lower.contains("5h");
                let is_weekly = label_lower.contains("weekly");
                let reset_at = cols.get(3).and_then(|ts| parse_nonzero_reset_time(ts));

                let suffix = if is_5h {
                    "5h"
                } else if is_weekly {
                    "周"
                } else {
                    cols[1]
                };
                snap.model_buckets.push(ModelQuotaBucket {
                    name: format!("{} {}", group_label, suffix),
                    remaining_percent: pct,
                    reset_at,
                    note: None,
                });

                if is_5h {
                    saw_any_5h = true;
                    if pct > 0.01 {
                        all_5h_exhausted = false;
                    }
                    let replace = snap.window_5h_percent.map(|cur| pct < cur).unwrap_or(true);
                    if replace {
                        snap.window_5h_percent = Some(pct);
                        snap.window_5h_reset_at = reset_at;
                    }
                } else if is_weekly {
                    let replace = snap
                        .window_weekly_percent
                        .map(|cur| pct < cur)
                        .unwrap_or(true);
                    if replace {
                        snap.window_weekly_percent = Some(pct);
                        snap.window_weekly_reset_at = reset_at;
                    }
                }
            }
        }
    }

    if saw_tsv {
        if saw_any_5h && all_5h_exhausted {
            snap.rate_limited_until = snap.window_5h_reset_at;
        }
        return snap;
    }

    parse_usage_text(raw, now)
}

/// 严格判断一段剪贴板文本是否符合 `/usage` 或桌面端用量展示特征（避免误判日常代码或普通网页复制）。
pub fn looks_like_usage_clipboard_text(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return false;
    }
    if extract_first_percent(trimmed).is_none() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let has_context = [
        "5h",
        "5-hour",
        "5 hour",
        "weekly",
        "resets in",
        "reset in",
        "5小时",
        "五小时",
        "每周",
        "周额度",
        "周配额",
        "gemini models",
        "gemini pro",
        "gemini flash",
        "claude",
        "gpt-oss",
    ]
    .iter()
    .any(|kw| lower.contains(kw) || trimmed.contains(kw));
    has_context
}

/// 零开销 Windows 剪贴板序列号监听器：当用户在客户端或命令行复制过 `/usage` 文本时自动无感同步额度。
#[derive(Debug, Default)]
pub struct ClipboardQuotaWatcher {
    /// 上一次检查到的系统剪贴板变更序号。
    last_seq: u32,
    /// 上一次同步成功的文本哈希，避免同一份文本重复写盘。
    last_hash: u64,
}

impl ClipboardQuotaWatcher {
    /// 创建监听器（初始序列号置零，以便启动后若剪贴板已有用量文本可立即完成首次同步）。
    pub fn new() -> Self {
        Self::default()
    }

    /// 同步当前系统剪贴板序列号基线（在偏好设置重新开启自动同步时跳过关闭期间的旧剪贴板内容）。
    pub fn sync_baseline(&mut self) {
        self.last_seq = get_clipboard_sequence_number().unwrap_or(0);
    }

    /// 检查系统剪贴板变化；仅当序列号更新且文本符合 `/usage` 格式时才返回解析后的 `QuotaSnapshot`。
    pub fn poll_clipboard_quota(&mut self, now: DateTime<Utc>) -> Option<QuotaSnapshot> {
        let seq = get_clipboard_sequence_number()?;
        if seq == self.last_seq {
            return None;
        }
        self.last_seq = seq;

        let text = read_clipboard_unicode_text()?;
        if !looks_like_usage_clipboard_text(&text) {
            return None;
        }

        let mut hasher = DefaultHasher::new();
        text.trim().hash(&mut hasher);
        let h = hasher.finish();
        if h == self.last_hash {
            return None;
        }
        self.last_hash = h;

        let mut snap = parse_usage_text(&text, now);
        if snap.window_5h_percent.is_some()
            || snap.window_weekly_percent.is_some()
            || !snap.model_buckets.is_empty()
        {
            snap.source = QuotaSource::ClipboardSynced;
            Some(snap)
        } else {
            None
        }
    }
}

#[cfg(windows)]
fn get_clipboard_sequence_number() -> Option<u32> {
    use windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber;
    unsafe { Some(GetClipboardSequenceNumber()) }
}

#[cfg(not(windows))]
fn get_clipboard_sequence_number() -> Option<u32> {
    None
}

#[cfg(windows)]
fn read_clipboard_unicode_text() -> Option<String> {
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, OpenClipboard,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};

    /// 标准 Windows Unicode 文本剪贴板格式 (`CF_UNICODETEXT`)。
    const CF_UNICODETEXT: u32 = 13;

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return None;
        }
        let _guard = ClipboardGuard;
        let handle = GetClipboardData(CF_UNICODETEXT);
        if handle.is_null() {
            return None;
        }
        let locked = GlobalLock(handle);
        if locked.is_null() {
            return None;
        }
        let ptr = locked as *const u16;
        // 限制最大读取长度防止异常巨型剪贴板内容消耗内存
        let mut len = 0usize;
        while len < 8192 && *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let text = String::from_utf16_lossy(slice);
        let _ = GlobalUnlock(handle);
        Some(text)
    }
}

#[cfg(not(windows))]
fn read_clipboard_unicode_text() -> Option<String> {
    None
}

/// 纯本地日志额度同步引擎（零网络、零编造数值）：
/// 1. 仅从 `%APPDATA%\Antigravity\logs\*.log` 最近一次 `Starting app` 会话提取真实的限流报错或明确数值；
/// 2. 清理早期版本遗留的虚构 `AutoTracked` 100% 占位与已过期的 `LogDetected` 冷却状态；
/// 3. 绝不在未获取到真实数据时假造 100%。
pub fn auto_probe_local_quota(
    config: &AppConfig,
    existing: Option<&QuotaSnapshot>,
    now: DateTime<Utc>,
) -> Option<QuotaSnapshot> {
    if let Some(log_snap) = scan_logs_for_latest_quota(config, existing, now) {
        return Some(log_snap);
    }

    if let Some(prev) = existing {
        // 自动清除旧版遗留的虚构 100% 占位记录，恢复为实事求是的「未获取」状态
        if prev.source == QuotaSource::AutoTracked {
            return Some(QuotaSnapshot::default());
        }
        // 若此前由日志检测到限流，而当前冷却时间已过，仅解除限流并置空未知的剩余比例
        if prev.source == QuotaSource::LogDetected {
            if let Some(until) = prev.rate_limited_until {
                if now >= until {
                    return Some(QuotaSnapshot {
                        source: QuotaSource::LocalObserved,
                        window_5h_percent: None,
                        window_5h_reset_at: None,
                        window_weekly_percent: prev.window_weekly_percent,
                        window_weekly_reset_at: prev.window_weekly_reset_at,
                        model_buckets: prev.model_buckets.clone(),
                        rate_limited_until: None,
                        updated_at: now,
                    });
                }
            }
        }
    }

    None
}

/// 扫描日志目录中最近一次启动后的尾部日志（最多每文件读最后 256KB），提取限流或可用百分比记录。
fn scan_logs_for_latest_quota(
    config: &AppConfig,
    existing: Option<&QuotaSnapshot>,
    now: DateTime<Utc>,
) -> Option<QuotaSnapshot> {
    let logs_dir = &config.monitor.logs_dir;
    if !logs_dir.is_dir() {
        return None;
    }

    let mut latest_hit_time: Option<DateTime<Utc>> = None;
    let mut latest_usage_snap: Option<QuotaSnapshot> = None;

    for entry in walkdir::WalkDir::new(logs_dir)
        .max_depth(3)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let is_log = entry
            .path()
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| e.eq_ignore_ascii_case("log"))
            .unwrap_or(false);
        if !is_log {
            continue;
        }

        let tail = read_file_tail_utf8(entry.path(), 256 * 1024);
        if tail.is_empty() {
            continue;
        }
        let file_mtime = fs::metadata(entry.path())
            .and_then(|m| m.modified())
            .map(DateTime::<Utc>::from)
            .unwrap_or(now);

        // 只检查最近一次 `Starting app` 之后的最新桌面端会话日志
        let session_slice = match tail.rfind("Starting app") {
            Some(idx) => &tail[idx..],
            None => &tail[..],
        };

        for line in session_slice.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();

            if looks_like_usage_clipboard_text(trimmed) {
                let ts = parse_log_line_timestamp(trimmed).unwrap_or(file_mtime);
                let parsed = parse_usage_text(trimmed, ts);
                if parsed.window_5h_percent.is_some() || parsed.window_weekly_percent.is_some() {
                    latest_usage_snap = Some(QuotaSnapshot {
                        source: QuotaSource::LogDetected,
                        updated_at: now,
                        ..parsed
                    });
                }
            }

            if config
                .monitor
                .quota_keywords
                .iter()
                .map(|k| k.trim())
                .filter(|k| !k.is_empty())
                .any(|k| lower.contains(&k.to_ascii_lowercase()) || trimmed.contains(k))
            {
                let ts = parse_log_line_timestamp(trimmed).unwrap_or(file_mtime);
                if latest_hit_time.map(|prev| ts > prev).unwrap_or(true) {
                    latest_hit_time = Some(ts);
                }
            } else if config
                .monitor
                .recovery_keywords
                .iter()
                .map(|k| k.trim())
                .filter(|k| !k.is_empty())
                .any(|k| lower.contains(&k.to_ascii_lowercase()) || trimmed.contains(k))
            {
                // 若此后出现恢复信号，清空限流状态
                latest_hit_time = None;
            }
        }
    }

    if let Some(hit_ts) = latest_hit_time {
        let reset_at = hit_ts + Duration::hours(config.monitor.mark_rate_limit_hours as i64);
        if now < reset_at {
            return Some(QuotaSnapshot {
                source: QuotaSource::LogDetected,
                window_5h_percent: Some(0.0),
                window_5h_reset_at: Some(reset_at),
                window_weekly_percent: existing.and_then(|q| q.window_weekly_percent),
                window_weekly_reset_at: existing.and_then(|q| q.window_weekly_reset_at),
                model_buckets: existing.map(|q| q.model_buckets.clone()).unwrap_or_default(),
                rate_limited_until: Some(reset_at),
                updated_at: now,
            });
        }
    }

    latest_usage_snap
}

/// 读取文件末尾至多 `max_bytes` 字节，防止大日志文件占用过多内存。
fn read_file_tail_utf8(path: &Path, max_bytes: u64) -> String {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return String::new(),
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// 解析 Antigravity 日志行首的本地时间戳（如 `[2026-11-25 22:47:56.548]`）。
fn parse_log_line_timestamp(line: &str) -> Option<DateTime<Utc>> {
    let trimmed = line.trim_start();
    let body = trimmed.strip_prefix('[')?;
    let end = body.find(']')?;
    let ts_part = body[..end].trim();
    let ts_clean = ts_part.split('.').next().unwrap_or(ts_part);
    let naive = NaiveDateTime::parse_from_str(ts_clean, "%Y-%m-%d %H:%M:%S").ok()?;
    Local
        .from_local_datetime(&naive)
        .single()
        .map(|dt| dt.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_read_email_from_app_storage_supports_agy_and_jetski_and_ignores_secrets() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("app_storage.json");
        fs::write(
            &file,
            r#"{
                "oauth_token": "secret@token.invalid",
                "agy.onboarding.lastLoginUsername": "agy.user@example.com",
                "jetski.onboarding.lastLoginUsername": "old.user@example.com"
            }"#,
        )
        .unwrap();

        let email = read_email_from_app_storage(&file);
        assert_eq!(email.as_deref(), Some("agy.user@example.com"));
    }

    #[test]
    fn test_clipboard_usage_detector_ignores_normal_text() {
        assert!(!looks_like_usage_clipboard_text("let pct = 50%;"));
        assert!(!looks_like_usage_clipboard_text("https://antigravity.google"));
        assert!(looks_like_usage_clipboard_text("5h: 72% resets in 2h 15m | Weekly: 88%"));
        assert!(looks_like_usage_clipboard_text("5小时额度剩余 45%，1小时后重置"));
        assert!(looks_like_usage_clipboard_text("Gemini Models\nWeekly limit\n65% left\nResets in 5d 21h"));
    }

    #[test]
    fn test_parse_desktop_multiline_usage_panel() {
        let now = Utc::now();
        let raw = "Usage\nGemini Models\nWeekly limit\n65% left\nResets in 5d 21h\n5h limit\n59% left\nResets in 3h 46m\nClaude and GPT models\nWeekly limit\n100% left\n5h limit\n100% left";
        let q = parse_usage_text(raw, now);
        assert_eq!(q.window_5h_percent, Some(59.0));
        assert_eq!(q.window_weekly_percent, Some(65.0));
        assert_eq!(q.model_buckets.len(), 4);
        assert_eq!(q.model_buckets[0].name, "Gemini 周");
        assert_eq!(q.model_buckets[0].remaining_percent, 65.0);
        assert_eq!(q.model_buckets[1].name, "Gemini 5h");
        assert_eq!(q.model_buckets[1].remaining_percent, 59.0);
        assert_eq!(q.model_buckets[2].name, "Claude & GPT 周");
        assert_eq!(q.model_buckets[2].remaining_percent, 100.0);
        assert_eq!(q.model_buckets[3].name, "Claude & GPT 5h");
        assert_eq!(q.model_buckets[3].remaining_percent, 100.0);
        assert_eq!(
            (q.window_5h_reset_at.unwrap() - now).num_seconds(),
            3 * 3600 + 46 * 60
        );
        assert_eq!(
            (q.window_weekly_reset_at.unwrap() - now).num_seconds(),
            5 * 86400 + 21 * 3600
        );
    }

    #[test]
    fn test_parse_usage_text_bilingual() {
        let now = Utc::now();
        let text = "5h: 72% resets in 2h 15m\nWeekly: 88% (resets in 4d 3h)\nGemini Pro: 65%\nClaude: 40%";
        let quota = parse_usage_text(text, now);
        assert_eq!(quota.window_5h_percent, Some(72.0));
        assert_eq!(quota.window_weekly_percent, Some(88.0));
        assert_eq!(quota.model_buckets.len(), 2);
        let reset_5h = quota.window_5h_reset_at.unwrap();
        assert_eq!((reset_5h - now).num_seconds(), 2 * 3600 + 15 * 60);

        let zh = "5小时额度剩余 30%，1小时30分钟后重置；本周剩余 91%";
        let quota_zh = parse_usage_text(zh, now);
        assert_eq!(quota_zh.window_5h_percent, Some(30.0));
        assert_eq!(quota_zh.window_weekly_percent, Some(91.0));
        assert_eq!(
            (quota_zh.window_5h_reset_at.unwrap() - now).num_seconds(),
            5400
        );
    }

    #[test]
    fn test_parse_official_agy_cli_json_and_tsv_output() {
        // 固定基准时间，避免随真实系统时钟推移导致 reset_time 过期触发窗口已重置折算
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-25T16:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let json_sample = r#"{"conversation_id":"","status":"SUCCESS","duration_seconds":0,"num_turns":0,"usage":{"input_tokens":0,"output_tokens":0},"command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":0.5863896,"reset_time":"2026-12-01T12:56:37Z"},{"id":"gemini-5h","name":"Five Hour Limit Remaining","window":"5h","remaining_fraction":0.35830286,"reset_time":"2026-11-25T19:00:38Z"}]},{"name":"Claude and GPT models","buckets":[{"id":"3p-weekly","name":"Weekly Limit Remaining","window":"weekly","remaining_fraction":1,"reset_time":"2026-12-02T15:34:53Z"},{"id":"3p-5h","name":"Five Hour Limit Remaining","window":"5h","remaining_fraction":1,"reset_time":"2026-11-25T20:34:53Z"}]}]}}}"#;

        let (snap, _tier) = parse_official_cli_usage_output(json_sample, now).unwrap();
        assert_eq!(snap.source, QuotaSource::OfficialCli);
        assert!(snap.has_dual_pool_buckets());
        assert_eq!(snap.model_buckets.len(), 4);
        assert!((snap.window_weekly_percent.unwrap() - 58.63896).abs() < 0.01);
        assert!((snap.window_5h_percent.unwrap() - 35.830286).abs() < 0.01);

        let g_5h = snap.bucket_effective_status("Gemini 5h", now).unwrap();
        assert!((g_5h.effective_percent.unwrap() - 35.830286).abs() < 0.01);
        let c_wk = snap.bucket_effective_status("Claude & GPT 周", now).unwrap();
        assert_eq!(c_wk.effective_percent, Some(100.0));

        let tsv_sample = "Gemini Models\tWeekly Limit Remaining\t59%\t2026-12-01T12:56:37Z\nGemini Models\tFive Hour Limit Remaining\t36%\t2026-11-25T19:00:38Z\nClaude and GPT models\tWeekly Limit Remaining\t100%\t2026-12-02T15:35:08Z\nClaude and GPT models\tFive Hour Limit Remaining\t100%\t2026-11-25T20:35:08Z";
        let (snap_tsv, _) = parse_official_cli_usage_output(tsv_sample, now).unwrap();
        assert_eq!(snap_tsv.model_buckets.len(), 4);
        assert_eq!(snap_tsv.window_5h_percent, Some(36.0));
        assert_eq!(snap_tsv.window_weekly_percent, Some(59.0));

        // 验证官方 CLI 返回 1970-01-01T00:00:00Z 纪元零值时必须过滤为 None
        let epoch_zero_json = r#"{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[{"name":"Gemini Models","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":1,"reset_time":"1970-01-01T00:00:00Z"}]},{"name":"Claude and GPT models","buckets":[{"id":"3p-5h","window":"5h","remaining_fraction":1,"reset_time":"1970-01-01T00:00:00Z"}]}]}}}"#;
        let (snap_zero, _) = parse_official_cli_usage_output(epoch_zero_json, now).unwrap();
        assert_eq!(snap_zero.window_5h_reset_at, None);
        assert!(snap_zero.model_buckets.iter().all(|b| b.reset_at.is_none()));
    }

    #[test]
    fn test_extract_cli_version_string() {
        assert_eq!(
            extract_cli_version_string("agy version 1.5.17 (windows_amd64)\n").as_deref(),
            Some("1.5.17")
        );
        assert_eq!(
            extract_cli_version_string("v2.0.3-beta").as_deref(),
            Some("2.0.3-beta")
        );
        assert_eq!(extract_cli_version_string("   \n "), None);
    }

    #[test]
    fn test_parse_authenticated_email_from_cli_log() {
        let log = "I1126 22:17:43.814358 285 keyring.go:64] keyringAuth: loaded token\n\
                   I1126 22:17:44.048738 1 server_oauth.go:221] applyAuthResult: email=alice@example.com, authMethod=consumer, quotaProject=\n";
        assert_eq!(
            parse_authenticated_email_from_cli_log(log).as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(parse_authenticated_email_from_cli_log("no auth info"), None);
    }
}

//! 账号档案、额度快照、倒计时计算与仓库索引数据模型。

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;

/// 模型持久化读写错误。
#[derive(Debug, Error)]
pub enum ModelError {
    /// 文件 IO 错误。
    #[error("数据文件读写失败: {0}")]
    Io(#[from] std::io::Error),
    /// JSON 解析或序列化错误。
    #[error("数据 JSON 格式错误: {0}")]
    Json(#[from] serde_json::Error),
}

/// 订阅套餐等级枚举。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum PlanTier {
    /// 免费基础版。
    Free,
    /// Google AI Pro 订阅。
    AiPro,
    /// Google AI Ultra 订阅。
    AiUltra,
    /// Gemini Enterprise 企业版。
    Enterprise,
    /// 尚未标注或未知套餐。
    #[default]
    Unknown,
}

impl PlanTier {
    /// 返回用于界面展示的中文套餐标签。
    pub fn display_name(&self) -> &'static str {
        match self {
            PlanTier::Free => "Free",
            PlanTier::AiPro => "AI Pro",
            PlanTier::AiUltra => "AI Ultra",
            PlanTier::Enterprise => "Enterprise",
            PlanTier::Unknown => "未标注",
        }
    }

    /// 从常见字符串解析套餐类型。
    pub fn from_label(input: &str) -> Self {
        let lower = input.trim().to_ascii_lowercase();
        if lower.contains("ultra") {
            PlanTier::AiUltra
        } else if lower.contains("pro") {
            PlanTier::AiPro
        } else if lower.contains("enterprise") || lower.contains("企业") {
            PlanTier::Enterprise
        } else if lower.contains("free") || lower.contains("免费") {
            PlanTier::Free
        } else {
            PlanTier::Unknown
        }
    }
}

/// 额度数据来源标识（严禁存在任何反代或未公开接口来源）。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum QuotaSource {
    /// 来自本地只读文件状态推算或默认初始值。
    #[default]
    LocalObserved,
    /// 新账号或激活会话自动初始化追踪。
    AutoTracked,
    /// 自动监听剪贴板 `/usage` 文本无感同步。
    ClipboardSynced,
    /// 来自本机官方 `agy` CLI 标准输出解析。
    OfficialCli,
    /// 来自用户手动校准或粘贴官方 `/usage` 文本解析。
    ManualCalibrated,
    /// 来自桌面端本地日志捕获到 429 / 额度不足自动标注。
    LogDetected,
}

impl QuotaSource {
    /// 返回额度来源的中文说明标签。
    pub fn display_name(&self) -> &'static str {
        match self {
            QuotaSource::LocalObserved => "仅监控日志",
            QuotaSource::AutoTracked => "仅监控日志",
            QuotaSource::ClipboardSynced => "面板文本同步",
            QuotaSource::OfficialCli => "官方 CLI",
            QuotaSource::ManualCalibrated => "面板文本导入",
            QuotaSource::LogDetected => "日志捕获限流",
        }
    }
}

/// 单个模型或模型组的细分额度桶。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModelQuotaBucket {
    /// 模型组名称（例如 Gemini Pro、Claude、GPT-OSS）。
    pub name: String,
    /// 剩余百分比（0.0 ~ 100.0）。
    pub remaining_percent: f32,
    /// 可选的独立重置时间。
    pub reset_at: Option<DateTime<Utc>>,
    /// 备注信息。
    pub note: Option<String>,
}

/// 单账号的额度与重置窗口快照。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuotaSnapshot {
    /// 当前快照数据来源。
    pub source: QuotaSource,
    /// 5 小时滚动窗口剩余百分比（0.0 ~ 100.0）。
    pub window_5h_percent: Option<f32>,
    /// 5 小时滚动窗口预计重置时间（UTC）。
    pub window_5h_reset_at: Option<DateTime<Utc>>,
    /// 每周配额窗口剩余百分比（0.0 ~ 100.0）。
    pub window_weekly_percent: Option<f32>,
    /// 每周配额窗口预计重置时间（UTC）。
    pub window_weekly_reset_at: Option<DateTime<Utc>>,
    /// 可选的分模型组额度详情。
    pub model_buckets: Vec<ModelQuotaBucket>,
    /// 若遭遇 HTTP 429 / 额度不足，预计恢复时间（UTC）。
    pub rate_limited_until: Option<DateTime<Utc>>,
    /// 该条额度记录的最后更新时间戳（UTC）。
    pub updated_at: DateTime<Utc>,
}

impl Default for QuotaSnapshot {
    fn default() -> Self {
        Self {
            source: QuotaSource::LocalObserved,
            window_5h_percent: None,
            window_5h_reset_at: None,
            window_weekly_percent: None,
            window_weekly_reset_at: None,
            model_buckets: Vec::new(),
            rate_limited_until: None,
            updated_at: Utc::now(),
        }
    }
}

/// 经过“当前时间与重置时间”折算后的实时窗口展示状态。
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveWindowStatus {
    /// 用于界面进度条与排序的有效百分比（若已过重置时间，自动推算为 100.0）。
    pub effective_percent: Option<f32>,
    /// 是否已经越过预设重置时间。
    pub is_reset_elapsed: bool,
    /// 人类可读的中文倒计时或状态描述。
    pub countdown_label: String,
}

impl QuotaSnapshot {
    /// 实时计算某个额度窗口在 `now` 时刻的有效百分比与倒计时文案（自动过滤零值时间戳，绝不提示“请刷新确认”）。
    pub fn effective_window_status(
        recorded_percent: Option<f32>,
        reset_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> EffectiveWindowStatus {
        let valid_reset = reset_at.filter(|ts| ts.timestamp() > 946_684_800);
        match valid_reset {
            Some(ts) if now >= ts => EffectiveWindowStatus {
                effective_percent: Some(100.0),
                is_reset_elapsed: true,
                countdown_label: "窗口已重置 · 满额就绪".to_string(),
            },
            Some(ts) => {
                let remain = ts - now;
                EffectiveWindowStatus {
                    effective_percent: recorded_percent.map(|v| v.clamp(0.0, 100.0)),
                    is_reset_elapsed: false,
                    countdown_label: format!("距重置 {}", format_duration_zh(remain)),
                }
            }
            None => {
                let countdown_label = match recorded_percent {
                    Some(pct) if pct >= 99.9 => "满额就绪".to_string(),
                    Some(_) => "实时生效".to_string(),
                    None => "自动同步中".to_string(),
                };
                EffectiveWindowStatus {
                    effective_percent: recorded_percent.map(|v| v.clamp(0.0, 100.0)),
                    is_reset_elapsed: false,
                    countdown_label,
                }
            }
        }
    }

    /// 判断该账号是否存在尚未拉取过或窗口刚到点重置、需要后台自动重刷的配额条目。
    pub fn has_unfetched_or_elapsed_window(&self, now: DateTime<Utc>) -> bool {
        if self.window_5h_percent.is_none()
            && self.window_weekly_percent.is_none()
            && self.model_buckets.is_empty()
        {
            return true;
        }
        let check_ts = |ts: DateTime<Utc>| {
            ts.timestamp() > 946_684_800 && now >= ts && self.updated_at < ts
        };
        if self.window_5h_reset_at.map(check_ts).unwrap_or(false)
            || self.window_weekly_reset_at.map(check_ts).unwrap_or(false)
        {
            return true;
        }
        self.model_buckets
            .iter()
            .filter_map(|b| b.reset_at)
            .any(check_ts)
    }

    /// 判断当前账号在 `now` 时刻是否仍处于 429 / 额度不足冷却期。
    pub fn is_rate_limited(&self, now: DateTime<Utc>) -> bool {
        match self.rate_limited_until {
            Some(until) => now < until,
            None => false,
        }
    }

    /// 计算用于自动轮换选号的综合可用分（0.0 ~ 100.0，限流中返回 -1.0）。
    pub fn auto_select_score(&self, now: DateTime<Utc>) -> (f32, f32) {
        if self.is_rate_limited(now) {
            return (-1.0, -1.0);
        }
        let s5 = Self::effective_window_status(self.window_5h_percent, self.window_5h_reset_at, now)
            .effective_percent
            .unwrap_or(80.0);
        let sw = Self::effective_window_status(
            self.window_weekly_percent,
            self.window_weekly_reset_at,
            now,
        )
        .effective_percent
        .unwrap_or(80.0);
        (s5, sw)
    }

    /// 按分组桶名称（例如 `"Gemini 5h"`、`"Gemini 周"`、`"Claude & GPT 5h"`）读取经重置时间实时折算后的窗口状态。
    pub fn bucket_effective_status(
        &self,
        bucket_name: &str,
        now: DateTime<Utc>,
    ) -> Option<EffectiveWindowStatus> {
        self.model_buckets
            .iter()
            .find(|b| b.name == bucket_name)
            .map(|b| Self::effective_window_status(Some(b.remaining_percent), b.reset_at, now))
    }

    /// 判断是否已具备标准化的 Gemini 与 Claude & GPT 双模型池明细。
    pub fn has_dual_pool_buckets(&self) -> bool {
        let has_gemini = self
            .model_buckets
            .iter()
            .any(|b| b.name.starts_with("Gemini "));
        let has_claude_gpt = self
            .model_buckets
            .iter()
            .any(|b| b.name.starts_with("Claude & GPT "));
        has_gemini && has_claude_gpt
    }
}

/// 将时间差格式化为简洁直观的中文倒计时字符串。
pub fn format_duration_zh(dur: Duration) -> String {
    let total_secs = dur.num_seconds().max(0);
    let days = total_secs / 86_400;
    let hours = (total_secs % 86_400) / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    if days > 0 {
        format!("{}天 {:02}时{:02}分", days, hours, mins)
    } else {
        format!("{:02}:{:02}:{:02}", hours, mins, secs)
    }
}

/// 单个已收录的 Antigravity 2.0 账号档案。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AccountProfile {
    /// 档案唯一短 ID（用于快照目录名，避免中文路径或特殊字符问题）。
    pub id: String,
    /// 用户自定义备注名（如 `主力 Pro`、`备用小号 A`）。
    pub alias: String,
    /// 从 `app_storage.json` 读取或手动补充的 Google 账号邮箱。
    pub email: Option<String>,
    /// 从 `credential-user-scope` 读取的唯一作用域 ID（用于精确识别当前登录号）。
    pub scope_id: Option<String>,
    /// 订阅套餐等级。
    pub tier: PlanTier,
    /// 附加备注。
    pub notes: String,
    /// 是否允许该账号参与日志监控触发的自动切号轮换。
    pub auto_rotate_enabled: bool,
    /// 快照目录相对于 `vault_dir` 的相对路径（如 `profiles/p_xxx`）。
    pub snapshot_dir: String,
    /// 是否随快照保存了 DPAPI 加密的 Windows 凭据备份。
    pub has_credential_backup: bool,
    /// 快照包含的文件总数。
    pub file_count: usize,
    /// 快照包含的文件总字节数。
    pub total_bytes: u64,
    /// 账号当前额度与倒计时快照。
    pub quota: QuotaSnapshot,
    /// 创建时间（UTC）。
    pub created_at: DateTime<Utc>,
    /// 最近一次被切换使用时间（UTC）。
    pub last_used_at: Option<DateTime<Utc>>,
    /// 最近一次刷新认证文件快照时间（UTC）。
    pub last_snapshot_at: DateTime<Utc>,
}

impl Default for AccountProfile {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            id: String::new(),
            alias: String::new(),
            email: None,
            scope_id: None,
            tier: PlanTier::Unknown,
            notes: String::new(),
            auto_rotate_enabled: true,
            snapshot_dir: String::new(),
            has_credential_backup: false,
            file_count: 0,
            total_bytes: 0,
            quota: QuotaSnapshot::default(),
            created_at: now,
            last_used_at: None,
            last_snapshot_at: now,
        }
    }
}

impl AccountProfile {
    /// 返回脱敏后的作用域标识符，用于日志与界面安全展示（绝不暴露完整敏感串）。
    pub fn masked_scope(&self) -> String {
        mask_scope_value(self.scope_id.as_deref())
    }

    /// 返回优先展示的账号名称（备注名 + 邮箱）。
    pub fn display_title(&self) -> String {
        match &self.email {
            Some(mail) if !mail.is_empty() => format!("{} ({})", self.alias, mail),
            _ => self.alias.clone(),
        }
    }
}

/// 对任意作用域字符串进行安全脱敏处理。
pub fn mask_scope_value(raw: Option<&str>) -> String {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => "未检测到作用域".to_string(),
        Some(s) if s.chars().count() <= 6 => "***".to_string(),
        Some(s) => {
            let chars: Vec<char> = s.chars().collect();
            let prefix: String = chars.iter().take(4).collect();
            let suffix: String = chars.iter().skip(chars.len() - 3).collect();
            format!("{}...{}", prefix, suffix)
        }
    }
}

/// 快照中单个白名单文件的摘要记录。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileDigestEntry {
    /// 相对于 Antigravity AppData 目录的 POSIX 风格相对路径。
    pub relative_path: String,
    /// 文件字节大小。
    pub size_bytes: u64,
    /// 文件内容的 SHA-256 十六进制摘要。
    pub sha256_hex: String,
}

/// 单个账号快照目录的完整性清单 (`manifest.json`)。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotManifest {
    /// 清单格式版本号。
    pub schema_version: u32,
    /// 所属账号档案 ID。
    pub profile_id: String,
    /// 创建该快照的时间戳（UTC）。
    pub created_at: DateTime<Utc>,
    /// 所有备份文件的校验列表。
    pub files: Vec<FileDigestEntry>,
}

/// 仓库全局索引 (`vault/index.json`)。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct VaultIndex {
    /// 索引格式版本号。
    pub schema_version: u32,
    /// 上一次记录为激活状态的档案 ID。
    pub active_profile_id: Option<String>,
    /// 上一次切号前自动创建的回滚点目录相对路径（如 `.rollback/20261125_220000`）。
    pub last_rollback_dir: Option<String>,
    /// 所有已收录账号档案列表。
    pub profiles: Vec<AccountProfile>,
}

impl Default for VaultIndex {
    fn default() -> Self {
        Self {
            schema_version: 1,
            active_profile_id: None,
            last_rollback_dir: None,
            profiles: Vec::new(),
        }
    }
}

impl VaultIndex {
    /// 从文件加载索引；不存在则返回空索引。
    pub fn load_or_default(path: &Path) -> Result<Self, ModelError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        let index: Self = serde_json::from_str(&raw)?;
        Ok(index)
    }

    /// 原子写入索引到磁盘（先写 `.tmp` 后替换目标文件，防断电或崩溃损坏）。
    pub fn save_atomic(&self, path: &Path) -> Result<(), ModelError> {
        write_json_atomic(path, self)
    }
}

/// 通用的原子 JSON 落盘辅助函数。
pub fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), ModelError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension("json.tmp");
    let content = serde_json::to_string_pretty(value)?;
    fs::write(&tmp_path, content)?;
    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(tmp_path, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_effective_window_flips_to_reset_after_deadline() {
        let now = Utc::now();
        let past = now - Duration::minutes(5);
        let status = QuotaSnapshot::effective_window_status(Some(12.0), Some(past), now);
        assert!(status.is_reset_elapsed);
        assert_eq!(status.effective_percent, Some(100.0));
        assert!(status.countdown_label.contains("窗口已重置"));
        assert!(!status.countdown_label.contains("请刷新"));

        // 验证历史残留的 1970-01-01T00:00:00Z 纪元零值在展示时自动视为满额就绪
        let epoch_zero = DateTime::from_timestamp(0, 0).unwrap();
        let zero_status = QuotaSnapshot::effective_window_status(Some(100.0), Some(epoch_zero), now);
        assert!(!zero_status.is_reset_elapsed);
        assert_eq!(zero_status.countdown_label, "满额就绪");
    }

    #[test]
    fn test_effective_window_formats_countdown_before_deadline() {
        let now = Utc::now();
        let future = now + Duration::seconds(3665);
        let status = QuotaSnapshot::effective_window_status(Some(45.0), Some(future), now);
        assert!(!status.is_reset_elapsed);
        assert_eq!(status.effective_percent, Some(45.0));
        assert!(status.countdown_label.contains("01:01:05"));
    }

    #[test]
    fn test_mask_scope_never_exposes_full_value() {
        let masked = mask_scope_value(Some("user-scope-abcdef12345"));
        assert!(masked.starts_with("user"));
        assert!(masked.ends_with("345"));
        assert!(masked.contains("..."));
        assert!(!masked.contains("abcdef12"));
    }
}

//! 一键日志监控与自动切号重启状态机模块。
//!
//! 工作机制（严格本地只读、零反代、防误切）：
//! 1. 开启时将目标日志目录（默认 `%APPDATA%\Antigravity\logs`）下所有 `.log` 文件指针置于 `EOF`，
//!    绝不会因历史旧日志中的 `429` 或 `RESOURCE_EXHAUSTED` 而误触发。
//! 2. 周期增量读取新增日志行（自动兼容文件轮转截断与新建日志文件）。
//! 3. 命中额度不足关键词后进入 `QuotaHitWaitingIdle` 观察阶段：
//!    - 若期间持续出现普通日志输出，刷新 `last_activity_at` 重置静默计时，防止任务未停时误切；
//!    - 若命中显式停止词且随后确认静默超过 `stop_signal_grace_secs`，或未见停止词但连续静默满 `idle_confirm_secs`，
//!      才正式确认“任务已经停止”；
//!    - 若期间出现恢复关键词（如 `retry succeeded`），自动撤销待切状态回到 `Watching`。
//! 4. 确认后自动给当前账号标记限流窗口、按综合可用率选出最优备选账号、执行文件层原子切号并重启桌面端，
//!    随后进入 `Cooldown` 冷却防抖期。

use crate::config::MonitorConfig;
use crate::model::QuotaSource;
use crate::switcher::AccountManager;
use crate::win_cred::CredentialStore;
use crate::win_process::ProcessController;
use chrono::{DateTime, Duration, Utc};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// 监控器当前所处阶段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorPhase {
    /// 未开启监控。
    Stopped,
    /// 正在安静尾随监听日志文件增量。
    Watching {
        /// 当前跟踪的 `.log` 文件数量。
        tracked_files: usize,
    },
    /// 已捕获到额度不足日志，正在等待任务确认停止（等待显式停止词或静默超时）。
    QuotaHitWaitingIdle {
        /// 首次命中额度不足的时间。
        hit_at: DateTime<Utc>,
        /// 最近一次观测到日志写入活动的时间。
        last_activity_at: DateTime<Utc>,
        /// 若捕获到显式“任务已停止”日志，记录该时间点。
        stop_signal_at: Option<DateTime<Utc>>,
        /// 命中的脱敏日志片段预览。
        matched_line: String,
    },
    /// 正在执行自动切号与重启（瞬态）。
    Switching {
        /// 目标切换账号备注名。
        target_alias: String,
    },
    /// 自动切号刚完成，处于冷却防抖期。
    Cooldown {
        /// 冷却结束时间戳（UTC）。
        until: DateTime<Utc>,
        /// 最近一次切往的账号名。
        last_switched_to: String,
    },
    /// 检测到额度不足且任务已停止，但当前没有可用的备选账号。
    NoCandidateAlert {
        /// 告警原因说明。
        message: String,
    },
}

/// 单次监控轮询产生的高优先级事件（用于界面通知或 CLI 打印）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorEvent {
    /// 首次捕获到额度不足信号，开始观察任务是否停止。
    QuotaHitDetected {
        /// 命中的日志片段。
        matched_line: String,
    },
    /// 检测到恢复关键词，取消待切。
    RecoveredCancelled,
    /// 演练模式下已确认满足切号条件（未实际操作文件）。
    DryRunWouldSwitch {
        /// 选出的目标账号名。
        target_alias: String,
        /// 触发原因。
        reason: String,
    },
    /// 已真实执行自动切号并重启 Antigravity。
    AutoSwitched {
        /// 原受限账号名。
        from_alias: Option<String>,
        /// 切往的新账号名。
        to_alias: String,
        /// 是否成功拉起重启。
        restarted: bool,
    },
    /// 未找到可用备选号或切换失败告警。
    Alert(String),
}

/// 单次 `poll_once` 的返回值。
#[derive(Debug, Clone)]
pub struct MonitorTickResult {
    /// 轮询结束后的监控阶段。
    pub phase: MonitorPhase,
    /// 本次轮询产生的事件列表。
    pub events: Vec<MonitorEvent>,
}

/// 一键日志监控状态机。
#[derive(Debug)]
pub struct LogQuotaMonitor {
    /// 当前阶段。
    pub phase: MonitorPhase,
    /// 各 `.log` 文件已读取到的字节偏移量。
    file_offsets: HashMap<PathBuf, u64>,
    /// 最近保存的监控过程日志（最多保留 80 条）。
    pub recent_logs: VecDeque<String>,
}

impl Default for LogQuotaMonitor {
    fn default() -> Self {
        Self {
            phase: MonitorPhase::Stopped,
            file_offsets: HashMap::new(),
            recent_logs: VecDeque::with_capacity(80),
        }
    }
}

impl LogQuotaMonitor {
    /// 当前是否处于已开启监控状态。
    pub fn is_running(&self) -> bool {
        !matches!(self.phase, MonitorPhase::Stopped)
    }

    /// 开启监控：扫描目录内所有 `.log` 文件并将偏移量定位到当前 `EOF`，不误判历史日志。
    pub fn start(&mut self, logs_dir: &Path, now: DateTime<Utc>) -> usize {
        self.file_offsets.clear();
        let files = collect_log_files(logs_dir);
        for f in &files {
            let len = fs::metadata(f).map(|m| m.len()).unwrap_or(0);
            self.file_offsets.insert(f.clone(), len);
        }
        self.phase = MonitorPhase::Watching {
            tracked_files: files.len(),
        };
        self.push_log(
            now,
            &format!(
                "已开启日志监控（从当前文件末尾开始，跟踪 {} 个日志文件）",
                files.len()
            ),
        );
        files.len()
    }

    /// 停止监控并清空待切状态。
    pub fn stop(&mut self, now: DateTime<Utc>) {
        self.phase = MonitorPhase::Stopped;
        self.file_offsets.clear();
        self.push_log(now, "已停止日志监控");
    }

    /// 执行一次非阻塞增量轮询与状态转移（时间 `now` 由外部传入，便于精准测试）。
    pub fn poll_once<P: ProcessController, C: CredentialStore>(
        &mut self,
        manager: &mut AccountManager<P, C>,
        now: DateTime<Utc>,
    ) -> MonitorTickResult {
        let mut events = Vec::new();
        let cfg = manager.config.monitor.clone();

        match self.phase.clone() {
            MonitorPhase::Stopped => {
                return MonitorTickResult {
                    phase: self.phase.clone(),
                    events,
                };
            }
            MonitorPhase::Cooldown {
                until,
                last_switched_to,
            } => {
                if now < until {
                    return MonitorTickResult {
                        phase: MonitorPhase::Cooldown {
                            until,
                            last_switched_to,
                        },
                        events,
                    };
                }
                // 冷却结束：刷新偏移量到当前最新末尾并恢复监听
                let count = self.sync_offsets_to_eof(&cfg.logs_dir);
                self.phase = MonitorPhase::Watching {
                    tracked_files: count,
                };
                self.push_log(now, "切后冷却期结束，已恢复持续监控");
            }
            _ => {}
        }

        // 读取本次轮询周期内所有日志文件的新增文本
        let (tracked_count, new_lines) = self.read_incremental_lines(&cfg.logs_dir);

        if let MonitorPhase::Watching { .. } = self.phase {
            self.phase = MonitorPhase::Watching {
                tracked_files: tracked_count,
            };
        }

        // 处理新增每一行日志
        for line in &new_lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if matches_any_keyword(trimmed, &cfg.recovery_keywords) {
                if matches!(self.phase, MonitorPhase::QuotaHitWaitingIdle { .. }) {
                    self.phase = MonitorPhase::Watching {
                        tracked_files: tracked_count,
                    };
                    self.push_log(now, "检测到任务重试恢复，已取消自动切号等待");
                    events.push(MonitorEvent::RecoveredCancelled);
                }
                continue;
            }

            if matches_any_keyword(trimmed, &cfg.quota_keywords) {
                let preview = truncate_preview(trimmed, 120);
                match &mut self.phase {
                    MonitorPhase::Watching { .. } | MonitorPhase::NoCandidateAlert { .. } => {
                        self.phase = MonitorPhase::QuotaHitWaitingIdle {
                            hit_at: now,
                            last_activity_at: now,
                            stop_signal_at: None,
                            matched_line: preview.clone(),
                        };
                        self.push_log(
                            now,
                            &format!("捕获额度不足信号: {}（等待确认任务停止）", preview),
                        );
                        events.push(MonitorEvent::QuotaHitDetected {
                            matched_line: preview,
                        });
                    }
                    MonitorPhase::QuotaHitWaitingIdle {
                        last_activity_at, ..
                    } => {
                        *last_activity_at = now;
                    }
                    _ => {}
                }
                continue;
            }

            if matches_any_keyword(trimmed, &cfg.task_stopped_keywords) {
                if let MonitorPhase::QuotaHitWaitingIdle {
                    last_activity_at,
                    stop_signal_at,
                    ..
                } = &mut self.phase
                {
                    *last_activity_at = now;
                    if stop_signal_at.is_none() {
                        *stop_signal_at = Some(now);
                        self.push_log(now, "捕获显式任务停止信号，进入短暂静默复核");
                    }
                }
                continue;
            }

            // 其他普通非空日志：若正处于等待停止阶段，刷新最近活动时间（代表任务仍在跑）
            if let MonitorPhase::QuotaHitWaitingIdle {
                last_activity_at, ..
            } = &mut self.phase
            {
                *last_activity_at = now;
            }
        }

        // 检查是否已达到“确认任务已停止”条件
        if let MonitorPhase::QuotaHitWaitingIdle {
            hit_at: _,
            last_activity_at,
            stop_signal_at,
            matched_line,
        } = self.phase.clone()
        {
            let since_last_activity = (now - last_activity_at).num_seconds();
            let confirmed_by_signal = stop_signal_at
                .map(|sig| {
                    (now - sig).num_seconds() >= cfg.stop_signal_grace_secs as i64
                        && since_last_activity >= cfg.stop_signal_grace_secs as i64
                })
                .unwrap_or(false);
            let confirmed_by_silence = since_last_activity >= cfg.idle_confirm_secs as i64;

            if confirmed_by_signal || confirmed_by_silence {
                let reason = if confirmed_by_signal {
                    format!("命中显式停止词且已静默 {} 秒", since_last_activity)
                } else {
                    format!("日志连续静默 {} 秒，确认任务已停止", since_last_activity)
                };
                self.execute_auto_switch(manager, &cfg, now, &reason, &matched_line, &mut events);
            }
        }

        MonitorTickResult {
            phase: self.phase.clone(),
            events,
        }
    }

    /// 执行确认后的自动标记限流、挑选最优账号、原子切换与重启。
    fn execute_auto_switch<P: ProcessController, C: CredentialStore>(
        &mut self,
        manager: &mut AccountManager<P, C>,
        cfg: &MonitorConfig,
        now: DateTime<Utc>,
        reason: &str,
        matched_line: &str,
        events: &mut Vec<MonitorEvent>,
    ) {
        let cur_state = manager.inspect_desktop();
        let active_profile = manager.match_active_profile(&cur_state).cloned();
        let current_id = active_profile.as_ref().map(|p| p.id.clone());
        let from_alias = active_profile.as_ref().map(|p| p.alias.clone());

        // 若不是演练模式，先把当前账号标注为额度受限，避免稍后又选回它
        if !cfg.dry_run {
            if let Some(cid) = current_id.as_deref() {
                if let Some(item) = manager.index.profiles.iter().find(|p| p.id == cid).cloned() {
                    let mut q = item.quota;
                    q.source = QuotaSource::LogDetected;
                    q.window_5h_percent = Some(0.0);
                    q.rate_limited_until =
                        Some(now + Duration::hours(cfg.mark_rate_limit_hours as i64));
                    q.updated_at = now;
                    let _ = manager.update_quota(cid, q);
                }
            }
        }

        // 挑选最优可用备选账号
        let candidate =
            match manager.select_best_candidate_for_auto_switch(current_id.as_deref(), now) {
                Ok(c) => c,
                Err(err_msg) => {
                    let msg = format!("检测到额度不足并已停止（{}），但无法自动切号: {}", reason, err_msg);
                    self.phase = MonitorPhase::NoCandidateAlert {
                        message: msg.clone(),
                    };
                    self.push_log(now, &msg);
                    events.push(MonitorEvent::Alert(msg));
                    return;
                }
            };

        if cfg.dry_run {
            let msg = format!(
                "[演练模式] 将从 {} 切至 {} 并重启（原因: {} | 命中: {}）",
                from_alias.as_deref().unwrap_or("当前号"),
                candidate.alias,
                reason,
                matched_line
            );
            self.push_log(now, &msg);
            events.push(MonitorEvent::DryRunWouldSwitch {
                target_alias: candidate.alias.clone(),
                reason: reason.to_string(),
            });
            let _ = self.sync_offsets_to_eof(&cfg.logs_dir);
            self.phase = MonitorPhase::Cooldown {
                until: now + Duration::seconds(cfg.cooldown_after_switch_secs.max(5) as i64),
                last_switched_to: format!("{} (演练)", candidate.alias),
            };
            return;
        }

        self.phase = MonitorPhase::Switching {
            target_alias: candidate.alias.clone(),
        };

        // 严格遵守用户在偏好设置中的停机与自动重启开关，不覆盖其策略选择
        let switch_res = manager.switch_to_profile(&candidate.id);

        match switch_res {
            Ok(outcome) => {
                let _ = self.sync_offsets_to_eof(&cfg.logs_dir);
                let msg = format!(
                    "已自动切号至 {}（{}），重启={}，进入 {} 秒冷却防抖",
                    outcome.target_profile.alias,
                    reason,
                    outcome.restarted,
                    cfg.cooldown_after_switch_secs
                );
                self.push_log(now, &msg);
                events.push(MonitorEvent::AutoSwitched {
                    from_alias,
                    to_alias: outcome.target_profile.alias.clone(),
                    restarted: outcome.restarted,
                });
                self.phase = MonitorPhase::Cooldown {
                    until: now + Duration::seconds(cfg.cooldown_after_switch_secs as i64),
                    last_switched_to: outcome.target_profile.alias,
                };
            }
            Err(e) => {
                let msg = format!("自动切号失败: {}", e);
                self.phase = MonitorPhase::NoCandidateAlert {
                    message: msg.clone(),
                };
                self.push_log(now, &msg);
                events.push(MonitorEvent::Alert(msg));
            }
        }
    }

    /// 增量读取目录下所有 `.log` 文件的新增行，自动处理新文件与文件轮转截断。
    fn read_incremental_lines(&mut self, logs_dir: &Path) -> (usize, Vec<String>) {
        let files = collect_log_files(logs_dir);
        let mut lines = Vec::new();

        for path in &files {
            let meta_len = match fs::metadata(path) {
                Ok(m) => m.len(),
                Err(_) => continue,
            };
            let offset = self.file_offsets.entry(path.clone()).or_insert(0);

            // 若日志被清空或轮转，长度小于历史偏移，则从头读取
            if meta_len < *offset {
                *offset = 0;
            }
            if meta_len == *offset {
                continue;
            }

            if let Ok(mut file) = File::open(path) {
                if file.seek(SeekFrom::Start(*offset)).is_ok() {
                    let mut buf = Vec::new();
                    if let Ok(read_n) = file.read_to_end(&mut buf) {
                        *offset += read_n as u64;
                        let text = String::from_utf8_lossy(&buf);
                        for line in text.lines() {
                            lines.push(line.to_string());
                        }
                    }
                }
            }
        }

        (files.len(), lines)
    }

    /// 将当前目录内所有 `.log` 文件的偏移量同步到末尾 `EOF`。
    fn sync_offsets_to_eof(&mut self, logs_dir: &Path) -> usize {
        let files = collect_log_files(logs_dir);
        for path in &files {
            let len = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            self.file_offsets.insert(path.clone(), len);
        }
        files.len()
    }

    /// 记录监控过程事件日志。
    fn push_log(&mut self, now: DateTime<Utc>, msg: &str) {
        if self.recent_logs.len() >= 80 {
            self.recent_logs.pop_front();
        }
        self.recent_logs
            .push_back(format!("[{}] {}", now.format("%H:%M:%S"), msg));
    }
}

/// 递归收集目录下所有扩展名为 `.log` 的文件（最多向下一级子目录，兼容按会话建目录的情况）。
fn collect_log_files(logs_dir: &Path) -> Vec<PathBuf> {
    if !logs_dir.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for entry in walkdir::WalkDir::new(logs_dir)
        .max_depth(3)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            let is_log = entry
                .path()
                .extension()
                .and_then(|s| s.to_str())
                .map(|ext| ext.eq_ignore_ascii_case("log"))
                .unwrap_or(false);
            if is_log {
                out.push(entry.path().to_path_buf());
            }
        }
    }
    out.sort();
    out
}

/// 判断文本是否包含任意预设关键词（忽略大小写）。
fn matches_any_keyword(text: &str, keywords: &[String]) -> bool {
    let lower = text.to_ascii_lowercase();
    keywords
        .iter()
        .map(|k| k.trim())
        .filter(|k| !k.is_empty())
        .any(|k| lower.contains(&k.to_ascii_lowercase()) || text.contains(k))
}

/// 截断过长日志行预览。
fn truncate_preview(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars {
        text.to_string()
    } else {
        let head: String = chars.into_iter().take(max_chars).collect();
        format!("{}...", head)
    }
}

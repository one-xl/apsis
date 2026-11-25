//! Antigravity 2.0 账号快照采集、完整性校验、原子切换与回滚核心引擎。

use crate::config::{AppConfig, AUTH_WHITELIST_FILES};
use crate::local_reader::{auto_probe_local_quota, inspect_current_state, CurrentDesktopState};
use crate::model::{
    mask_scope_value, write_json_atomic, AccountProfile, FileDigestEntry, PlanTier,
    QuotaSnapshot, SnapshotManifest, VaultIndex,
};
use crate::win_cred::{CredError, CredentialStore};
use crate::win_process::{ProcessController, ProcessError};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
use thiserror::Error;
use walkdir::WalkDir;

/// 账号管理与切换核心错误。
#[derive(Debug, Error)]
pub enum SwitcherError {
    /// 文件读写错误。
    #[error("文件系统操作失败: {0}")]
    Io(#[from] std::io::Error),
    /// 数据模型持久化错误。
    #[error("索引或清单读写失败: {0}")]
    Model(#[from] crate::model::ModelError),
    /// JSON 解析失败。
    #[error("清单 JSON 格式错误: {0}")]
    Json(#[from] serde_json::Error),
    /// 进程管理失败。
    #[error("进程控制失败: {0}")]
    Process(#[from] ProcessError),
    /// Windows 凭据与 DPAPI 错误。
    #[error("凭据同步失败: {0}")]
    Credential(#[from] CredError),
    /// Antigravity 数据目录不存在。
    #[error("未找到 Antigravity 数据目录: {0}")]
    AppDataMissing(String),
    /// 未检测到任何有效的认证文件可备份。
    #[error("当前数据目录内没有找到任何白名单认证文件，请先在 Antigravity 中完成登录")]
    NoAuthFilesFound,
    /// Antigravity 仍在运行且策略禁止自动关闭。
    #[error("Antigravity 正在运行中（PID: {0:?}），请先关闭桌面端或在设置中开启自动关闭进程")]
    AntigravityStillRunning(Vec<u32>),
    /// 找不到目标账号档案。
    #[error("未找到目标账号档案: {0}")]
    ProfileNotFound(String),
    /// 快照完整性校验失败。
    #[error("快照完整性校验失败，已中止操作: {0}")]
    SnapshotCorrupted(String),
    /// 切换失败且已自动触发回滚。
    #[error("切换过程失败（已自动回滚原状态）: {0}")]
    SwitchFailedRolledBack(String),
    /// 没有可用的回滚点。
    #[error("当前没有可恢复的历史回滚点")]
    NoRollbackAvailable,
}

/// 快照完整性校验结果报告。
#[derive(Debug, Clone)]
pub struct VerifyReport {
    /// 目标档案 ID。
    pub profile_id: String,
    /// 是否全部校验通过。
    pub ok: bool,
    /// 已校验文件数。
    pub checked_files: usize,
    /// 缺失文件列表。
    pub missing_files: Vec<String>,
    /// 哈希或字节大小不一致的文件列表。
    pub mismatched_files: Vec<String>,
}

/// 切换执行完成后的结构化回执。
#[derive(Debug, Clone)]
pub struct SwitchOutcome {
    /// 切换到的目标档案。
    pub target_profile: AccountProfile,
    /// 是否在切换前自动刷新了原激活账号的快照。
    pub auto_backed_up_previous: Option<String>,
    /// 恢复的凭据条目数量。
    pub restored_credentials: usize,
    /// 是否已按配置自动重启 Antigravity。
    pub restarted: bool,
    /// 回滚备份目录路径。
    pub rollback_dir: PathBuf,
}

/// 账号管理器，整合本地配置、进程控制与 DPAPI 凭据存储。
pub struct AccountManager<P: ProcessController, C: CredentialStore> {
    /// 当前运行配置。
    pub config: AppConfig,
    /// 进程控制实现。
    pub proc_ctrl: P,
    /// 凭据存储实现。
    pub cred_store: C,
    /// 内存缓存的仓库索引。
    pub index: VaultIndex,
}

impl<P: ProcessController, C: CredentialStore> AccountManager<P, C> {
    /// 初始化管理器并加载仓库索引（目录不存在时自动创建）。
    pub fn new(config: AppConfig, proc_ctrl: P, cred_store: C) -> Result<Self, SwitcherError> {
        fs::create_dir_all(config.vault_dir.join("profiles"))?;
        fs::create_dir_all(config.vault_dir.join(".rollback"))?;
        let index_path = config.vault_dir.join("index.json");
        let index = VaultIndex::load_or_default(&index_path)?;
        Ok(Self {
            config,
            proc_ctrl,
            cred_store,
            index,
        })
    }

    /// 重新从磁盘加载最新仓库索引。
    pub fn reload_index(&mut self) -> Result<(), SwitcherError> {
        let index_path = self.config.vault_dir.join("index.json");
        self.index = VaultIndex::load_or_default(&index_path)?;
        Ok(())
    }

    /// 将当前仓库索引原子写盘。
    pub fn save_index(&self) -> Result<(), SwitcherError> {
        let index_path = self.config.vault_dir.join("index.json");
        self.index.save_atomic(&index_path)?;
        Ok(())
    }

    /// 采集当前本机 Antigravity 2.0 桌面端的只读运行与登录态。
    pub fn inspect_desktop(&self) -> CurrentDesktopState {
        inspect_current_state(&self.config, &self.proc_ctrl)
    }

    /// 根据本机当前观测到的 `scope_id` 或 `email` 匹配已录入的档案。
    pub fn match_active_profile<'a>(
        &'a self,
        state: &CurrentDesktopState,
    ) -> Option<&'a AccountProfile> {
        if let Some(scope) = state.scope_id.as_deref() {
            if let Some(p) = self
                .index
                .profiles
                .iter()
                .find(|p| p.scope_id.as_deref() == Some(scope))
            {
                return Some(p);
            }
        }
        if let Some(email) = state.email.as_deref() {
            if let Some(p) = self
                .index
                .profiles
                .iter()
                .find(|p| p.email.as_deref().map(|e| e.eq_ignore_ascii_case(email)).unwrap_or(false))
            {
                return Some(p);
            }
        }
        if let Some(active_id) = self.index.active_profile_id.as_deref() {
            return self.index.profiles.iter().find(|p| p.id == active_id);
        }
        None
    }

    /// 按编号、ID 或备注名查找账号档案。
    pub fn find_profile(&self, query: &str) -> Option<&AccountProfile> {
        let q = query.trim();
        self.index
            .profiles
            .iter()
            .find(|p| p.id == q || p.alias.eq_ignore_ascii_case(q))
            .or_else(|| {
                self.index.profiles.iter().find(|p| {
                    p.email
                        .as_deref()
                        .map(|e| e.eq_ignore_ascii_case(q))
                        .unwrap_or(false)
                })
            })
    }

    /// 收录当前 Antigravity 登录态为一个新账号快照，或更新匹配到的已有档案快照。
    ///
    /// - 当启用 `hot_capture_without_stopping` 时，严格采用 Windows 共享读模式无感热备份，
    ///   绝不关闭或重启正在运行的桌面端；对被桌面端独占锁住的个别文件（如 `Network\Cookies`）
    ///   若更新已有档案则沿用旧快照文件，首次收录则跳过该锁文件以保证其余核心认证状态完整落盘。
    /// - 当关闭 `hot_capture_without_stopping` 时，前置执行停机门禁（受 `auto_stop_process` 与
    ///   `force_kill_after_timeout` 控制），并在停机收录完成后按 `auto_restart_after_switch` 决定是否重启。
    /// - 若未传入 `initial_quota`，将自动调用本地只读额度感知（日志限流识别 / 智能追踪基准）。
    pub fn capture_current_account(
        &mut self,
        alias: &str,
        tier: PlanTier,
        notes: &str,
        initial_quota: Option<QuotaSnapshot>,
        overwrite_profile_id: Option<&str>,
        stop_if_running: bool,
    ) -> Result<AccountProfile, SwitcherError> {
        if !self.config.appdata_dir.is_dir() {
            return Err(SwitcherError::AppDataMissing(
                self.config.appdata_dir.display().to_string(),
            ));
        }

        let state = self.inspect_desktop();
        let was_running = state.is_running();
        let mut stopped_for_capture = false;

        // 仅在关闭无感热收录（冷收录）时按进程门禁停机，热收录绝不中断桌面端
        if !self.config.hot_capture_without_stopping {
            self.ensure_process_stopped(stop_if_running)?;
            stopped_for_capture = was_running;
        }

        let now = Utc::now();

        // 若未显式指定覆盖目标，尝试通过 scope_id 或 email 匹配现有账号
        let existing_id = overwrite_profile_id.map(str::to_string).or_else(|| {
            state.scope_id.as_deref().and_then(|sc| {
                self.index
                    .profiles
                    .iter()
                    .find(|p| p.scope_id.as_deref() == Some(sc))
                    .map(|p| p.id.clone())
            })
        });

        let profile_id = existing_id
            .clone()
            .unwrap_or_else(|| generate_profile_id(alias, now));
        let rel_snapshot_dir = format!("profiles/{}", profile_id);
        let final_snapshot_dir = self.config.vault_dir.join(&rel_snapshot_dir);
        let tmp_snapshot_dir = self
            .config
            .vault_dir
            .join("profiles")
            .join(format!(".tmp_{}", profile_id));

        if tmp_snapshot_dir.exists() {
            fs::remove_dir_all(&tmp_snapshot_dir)?;
        }
        let tmp_files_dir = tmp_snapshot_dir.join("files");
        fs::create_dir_all(&tmp_files_dir)?;

        // 若更新已有账号且处于热收录模式，允许遇到独占锁时沿用旧快照中的同名文件
        let prev_files_dir = final_snapshot_dir.join("files");
        let fallback_prev = if self.config.hot_capture_without_stopping && prev_files_dir.is_dir() {
            Some(prev_files_dir.as_path())
        } else {
            None
        };

        // 1. 按白名单复制文件并计算 SHA-256 清单（热收录绝不触发停机回退）
        let (manifest, locked_skipped) = match copy_whitelist_to_snapshot_with_policy(
            &self.config,
            &self.config.appdata_dir,
            &tmp_files_dir,
            &profile_id,
            now,
            self.config.hot_capture_without_stopping,
            fallback_prev,
        ) {
            Ok(res) => res,
            Err(e) => {
                let _ = fs::remove_dir_all(&tmp_snapshot_dir);
                return Err(e);
            }
        };

        if manifest.files.is_empty() {
            let _ = fs::remove_dir_all(&tmp_snapshot_dir);
            return Err(SwitcherError::NoAuthFilesFound);
        }
        let manifest_path = tmp_snapshot_dir.join("manifest.json");
        write_json_atomic(&manifest_path, &manifest)?;

        // 2. 按设置开关决定是否导出 Windows DPAPI 凭据；关闭时保留旧快照中既有的凭据备份
        let mut has_cred_backup = false;
        let cred_out = tmp_snapshot_dir.join("win_creds.dpapi");
        if self.config.sync_windows_credentials {
            match self
                .cred_store
                .export_scoped_credentials(state.scope_id.as_deref(), &cred_out)
            {
                Ok(cnt) if cnt > 0 => has_cred_backup = true,
                Ok(_) => {
                    let _ = fs::remove_file(&cred_out);
                }
                Err(e) => {
                    let _ = fs::remove_dir_all(&tmp_snapshot_dir);
                    return Err(SwitcherError::Credential(e));
                }
            }
        } else {
            let prev_cred = final_snapshot_dir.join("win_creds.dpapi");
            if prev_cred.is_file() && fs::copy(&prev_cred, &cred_out).is_ok() {
                has_cred_backup = true;
            }
        }

        // 3. 原子替换正式快照目录
        if final_snapshot_dir.exists() {
            fs::remove_dir_all(&final_snapshot_dir)?;
        }
        fs::rename(&tmp_snapshot_dir, &final_snapshot_dir)?;

        // 若因冷收录主动停机，则按设置决定是否自动恢复拉起桌面端
        if stopped_for_capture
            && self.config.auto_restart_after_switch
            && self.config.exe_path.is_file()
        {
            let _ = self.proc_ctrl.launch_antigravity(&self.config.exe_path);
        }

        let file_count = manifest.files.len();
        let total_bytes: u64 = manifest.files.iter().map(|f| f.size_bytes).sum();

        // 4. 自动检查日志限流与过期清理（绝不编造虚假百分比）
        let existing_quota_ref = existing_id.as_deref().and_then(|eid| {
            self.index
                .profiles
                .iter()
                .find(|p| p.id == eid)
                .map(|p| &p.quota)
        });
        let auto_quota = if initial_quota.is_some() {
            initial_quota
        } else {
            auto_probe_local_quota(&self.config, existing_quota_ref, now)
        };

        // 5. 更新或新建索引记录
        let saved_profile = if let Some(eid) = existing_id {
            let existing = self
                .index
                .profiles
                .iter_mut()
                .find(|p| p.id == eid)
                .ok_or_else(|| SwitcherError::ProfileNotFound(eid.clone()))?;
            if !alias.trim().is_empty() {
                existing.alias = alias.trim().to_string();
            }
            if state.email.is_some() {
                existing.email = state.email.clone();
            }
            if state.scope_id.is_some() {
                existing.scope_id = state.scope_id.clone();
            }
            if tier != PlanTier::Unknown {
                existing.tier = tier;
            }
            if !notes.trim().is_empty() {
                existing.notes = notes.trim().to_string();
            }
            if let Some(q) = auto_quota {
                existing.quota = q;
            }
            existing.snapshot_dir = rel_snapshot_dir;
            existing.has_credential_backup = has_cred_backup;
            existing.file_count = file_count;
            existing.total_bytes = total_bytes;
            existing.last_snapshot_at = now;
            existing.clone()
        } else {
            let clean_alias = if alias.trim().is_empty() {
                derive_friendly_alias(state.email.as_deref(), self.index.profiles.len() + 1)
            } else {
                alias.trim().to_string()
            };
            let new_profile = AccountProfile {
                id: profile_id.clone(),
                alias: clean_alias,
                email: state.email.clone(),
                scope_id: state.scope_id.clone(),
                tier: if tier == PlanTier::Unknown {
                    PlanTier::AiPro
                } else {
                    tier
                },
                notes: notes.trim().to_string(),
                auto_rotate_enabled: true,
                snapshot_dir: rel_snapshot_dir,
                has_credential_backup: has_cred_backup,
                file_count,
                total_bytes,
                quota: auto_quota.unwrap_or_default(),
                created_at: now,
                last_used_at: Some(now),
                last_snapshot_at: now,
            };
            self.index.profiles.push(new_profile.clone());
            new_profile
        };

        self.index.active_profile_id = Some(saved_profile.id.clone());
        self.save_index()?;
        self.append_audit_log(&format!(
            "收录/更新快照: alias={} id={} scope={} files={} creds={} hot={} locked_skipped={}",
            saved_profile.alias,
            saved_profile.id,
            saved_profile.masked_scope(),
            saved_profile.file_count,
            saved_profile.has_credential_backup,
            !stopped_for_capture,
            locked_skipped
        ));

        Ok(saved_profile)
    }

    /// 校验指定账号快照的 `manifest.json` 完整性（逐文件核对字节大小与 SHA-256）。
    pub fn verify_profile_snapshot(&self, profile_id: &str) -> Result<VerifyReport, SwitcherError> {
        let profile = self
            .find_profile(profile_id)
            .ok_or_else(|| SwitcherError::ProfileNotFound(profile_id.to_string()))?;

        let snapshot_root = self.config.vault_dir.join(&profile.snapshot_dir);
        let manifest_path = snapshot_root.join("manifest.json");
        if !manifest_path.is_file() {
            return Err(SwitcherError::SnapshotCorrupted(format!(
                "缺少清单文件 {}",
                manifest_path.display()
            )));
        }

        let raw = fs::read_to_string(&manifest_path)?;
        let manifest: SnapshotManifest = serde_json::from_str(&raw)?;
        let files_root = snapshot_root.join("files");

        let mut missing_files = Vec::new();
        let mut mismatched_files = Vec::new();

        for entry in &manifest.files {
            let file_path = files_root.join(Path::new(&entry.relative_path));
            if !file_path.is_file() {
                missing_files.push(entry.relative_path.clone());
                continue;
            }
            let (size, digest) = hash_file_sha256(&file_path)?;
            if size != entry.size_bytes || digest != entry.sha256_hex {
                mismatched_files.push(entry.relative_path.clone());
            }
        }

        let ok = missing_files.is_empty() && mismatched_files.is_empty();
        Ok(VerifyReport {
            profile_id: profile.id.clone(),
            ok,
            checked_files: manifest.files.len(),
            missing_files,
            mismatched_files,
        })
    }

    /// 原子切换到指定账号档案（包含预校验、进程门禁、回存当前号、生成回滚点、事务部署与可选自动重启）。
    pub fn switch_to_profile(&mut self, query: &str) -> Result<SwitchOutcome, SwitcherError> {
        let target = self
            .find_profile(query)
            .ok_or_else(|| SwitcherError::ProfileNotFound(query.to_string()))?
            .clone();

        if !self.config.appdata_dir.is_dir() {
            return Err(SwitcherError::AppDataMissing(
                self.config.appdata_dir.display().to_string(),
            ));
        }

        // 第 1 步：校验目标快照完整性，损坏绝不切
        let verify = self.verify_profile_snapshot(&target.id)?;
        if !verify.ok {
            return Err(SwitcherError::SnapshotCorrupted(format!(
                "缺失: {:?}，校验不匹配: {:?}",
                verify.missing_files, verify.mismatched_files
            )));
        }

        // 第 2 步：进程安全门禁
        self.ensure_process_stopped(true)?;

        // 第 3 步：若当前已登录号在仓库中且不是目标自身，先回存最新快照以保留续期 Token
        let mut auto_backed_up_previous = None;
        if self.config.auto_backup_before_switch {
            let cur_state = self.inspect_desktop();
            if let Some(cur_profile) = self.match_active_profile(&cur_state).cloned() {
                if cur_profile.id != target.id {
                    // 确保不会把未归属状态误写进别人快照：必须 scope_id 一致或 active_profile_id 一致
                    let scope_matches = cur_state.scope_id.is_some()
                        && cur_state.scope_id == cur_profile.scope_id;
                    if scope_matches {
                        let _ = self.refresh_existing_snapshot_only(&cur_profile.id);
                        auto_backed_up_previous = Some(cur_profile.alias);
                    }
                }
            }
        }

        // 第 4 步：创建操作前统一回滚点
        let now = Utc::now();
        let rb_rel = format!(".rollback/{}", now.format("%Y%m%d_%H%M%S_%3f"));
        let rb_dir = self.config.vault_dir.join(&rb_rel);
        let rb_files_dir = rb_dir.join("files");
        fs::create_dir_all(&rb_files_dir)?;
        let _ = copy_whitelist_to_snapshot(
            &self.config,
            &self.config.appdata_dir,
            &rb_files_dir,
            "rollback",
            now,
        )?;
        if self.config.sync_windows_credentials {
            let _ = self
                .cred_store
                .export_scoped_credentials(None, &rb_dir.join("win_creds.dpapi"));
        }
        self.index.last_rollback_dir = Some(rb_rel);
        self.save_index()?;

        // 第 5 步：执行文件层白名单清理与目标快照部署，任何失败立即回滚
        let target_root = self.config.vault_dir.join(&target.snapshot_dir);
        let target_files = target_root.join("files");
        if let Err(err) = self.deploy_snapshot_with_rollback(&target_files, &target_root, &rb_dir) {
            return Err(SwitcherError::SwitchFailedRolledBack(err));
        }

        // 第 6 步：更新档案使用记录与审计日志
        let mut restored_credentials = 0usize;
        let cred_file = target_root.join("win_creds.dpapi");
        if self.config.sync_windows_credentials && cred_file.is_file() {
            // 凭据已在 deploy_snapshot_with_rollback 写入，此处统计或读取仅用于回执，不重复写入
            if let Ok(raw_manifest) = fs::read_to_string(target_root.join("manifest.json")) {
                let _ = raw_manifest;
            }
            restored_credentials = if target.has_credential_backup { 1 } else { 0 };
        }

        if let Some(item) = self.index.profiles.iter_mut().find(|p| p.id == target.id) {
            item.last_used_at = Some(now);
        }
        self.index.active_profile_id = Some(target.id.clone());
        self.save_index()?;

        // 第 7 步：按配置自动重启 Antigravity 2.0 桌面端
        let mut restarted = false;
        if self.config.auto_restart_after_switch {
            if self.config.exe_path.is_file() {
                self.proc_ctrl.launch_antigravity(&self.config.exe_path)?;
                restarted = true;
            }
        }

        self.append_audit_log(&format!(
            "切换账号成功: target={} ({}) scope={} restarted={}",
            target.alias,
            target.id,
            target.masked_scope(),
            restarted
        ));

        Ok(SwitchOutcome {
            target_profile: self
                .find_profile(&target.id)
                .cloned()
                .unwrap_or(target),
            auto_backed_up_previous,
            restored_credentials,
            restarted,
            rollback_dir: rb_dir,
        })
    }

    /// 内部辅助：部署快照文件并在任一步出错时自动还原回滚点。
    fn deploy_snapshot_with_rollback(
        &self,
        target_files: &Path,
        target_root: &Path,
        rb_dir: &Path,
    ) -> Result<(), String> {
        let deploy_res = (|| -> Result<(), String> {
            clear_whitelist_items(&self.config, &self.config.appdata_dir)
                .map_err(|e| format!("清理旧登录文件失败: {}", e))?;
            copy_dir_contents(target_files, &self.config.appdata_dir)
                .map_err(|e| format!("写入目标账号文件失败: {}", e))?;
            if self.config.sync_windows_credentials {
                let cred_file = target_root.join("win_creds.dpapi");
                if cred_file.is_file() {
                    let _ = self.cred_store.clear_scoped_credentials();
                    self.cred_store
                        .import_scoped_credentials(&cred_file)
                        .map_err(|e| format!("恢复 Windows 作用域凭据失败: {}", e))?;
                }
            }
            Ok(())
        })();

        if let Err(err_msg) = deploy_res {
            let rb_files = rb_dir.join("files");
            let _ = clear_whitelist_items(&self.config, &self.config.appdata_dir);
            let _ = copy_dir_contents(&rb_files, &self.config.appdata_dir);
            if self.config.sync_windows_credentials {
                let rb_cred = rb_dir.join("win_creds.dpapi");
                if rb_cred.is_file() {
                    let _ = self.cred_store.clear_scoped_credentials();
                    let _ = self.cred_store.import_scoped_credentials(&rb_cred);
                }
            }
            return Err(err_msg);
        }
        Ok(())
    }

    /// 仅刷新已有档案的磁盘快照文件（不覆盖用户手动修改过的别名、额度与备注）。
    fn refresh_existing_snapshot_only(&mut self, profile_id: &str) -> Result<(), SwitcherError> {
        let now = Utc::now();
        let state = self.inspect_desktop();
        let rel = format!("profiles/{}", profile_id);
        let final_dir = self.config.vault_dir.join(&rel);
        let tmp_dir = self
            .config
            .vault_dir
            .join("profiles")
            .join(format!(".tmp_refresh_{}", profile_id));
        if tmp_dir.exists() {
            fs::remove_dir_all(&tmp_dir)?;
        }
        let tmp_files = tmp_dir.join("files");
        fs::create_dir_all(&tmp_files)?;

        let (manifest, _) = copy_whitelist_to_snapshot_with_policy(
            &self.config,
            &self.config.appdata_dir,
            &tmp_files,
            profile_id,
            now,
            false,
            None,
        )?;
        if manifest.files.is_empty() {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Ok(());
        }
        write_json_atomic(&tmp_dir.join("manifest.json"), &manifest)?;

        let mut has_cred = false;
        let cred_out = tmp_dir.join("win_creds.dpapi");
        if self.config.sync_windows_credentials {
            if let Ok(cnt) = self
                .cred_store
                .export_scoped_credentials(state.scope_id.as_deref(), &cred_out)
            {
                if cnt > 0 {
                    has_cred = true;
                } else {
                    let _ = fs::remove_file(&cred_out);
                }
            }
        } else {
            let prev_cred = final_dir.join("win_creds.dpapi");
            if prev_cred.is_file() && fs::copy(&prev_cred, &cred_out).is_ok() {
                has_cred = true;
            }
        }

        if final_dir.exists() {
            fs::remove_dir_all(&final_dir)?;
        }
        fs::rename(&tmp_dir, &final_dir)?;

        if let Some(p) = self.index.profiles.iter_mut().find(|p| p.id == profile_id) {
            p.has_credential_backup = has_cred;
            p.file_count = manifest.files.len();
            p.total_bytes = manifest.files.iter().map(|f| f.size_bytes).sum();
            p.last_snapshot_at = now;
        }
        self.save_index()?;
        Ok(())
    }

    /// “录入新号模式”：安全备份当前状态（保留回滚点）后，仅清理白名单中的登录认证文件并重启桌面端，
    /// 绝不触碰用户的历史聊天、知识库或规则配置。
    pub fn prepare_fresh_login(&mut self) -> Result<bool, SwitcherError> {
        if !self.config.appdata_dir.is_dir() {
            return Err(SwitcherError::AppDataMissing(
                self.config.appdata_dir.display().to_string(),
            ));
        }

        self.ensure_process_stopped(true)?;

        // 按设置决定是否在清态前自动回存当前已收录账号，同时创建回滚点防止误清
        if self.config.auto_backup_before_switch {
            let cur_state = self.inspect_desktop();
            if let Some(cur) = self.match_active_profile(&cur_state).cloned() {
                if cur_state.scope_id.is_some() && cur_state.scope_id == cur.scope_id {
                    let _ = self.refresh_existing_snapshot_only(&cur.id);
                }
            }
        }

        let now = Utc::now();
        let rb_rel = format!(".rollback/fresh_{}", now.format("%Y%m%d_%H%M%S_%3f"));
        let rb_dir = self.config.vault_dir.join(&rb_rel);
        let rb_files = rb_dir.join("files");
        fs::create_dir_all(&rb_files)?;
        let _ = copy_whitelist_to_snapshot(
            &self.config,
            &self.config.appdata_dir,
            &rb_files,
            "fresh_backup",
            now,
        )?;
        if self.config.sync_windows_credentials {
            let _ = self
                .cred_store
                .export_scoped_credentials(None, &rb_dir.join("win_creds.dpapi"));
        }
        self.index.last_rollback_dir = Some(rb_rel);
        self.index.active_profile_id = None;
        self.save_index()?;

        clear_whitelist_items(&self.config, &self.config.appdata_dir)?;
        if self.config.sync_windows_credentials {
            let _ = self.cred_store.clear_scoped_credentials();
        }

        let mut restarted = false;
        if self.config.auto_restart_after_switch && self.config.exe_path.is_file() {
            self.proc_ctrl.launch_antigravity(&self.config.exe_path)?;
            restarted = true;
        }
        self.append_audit_log(&format!("执行录入新号清态（不动对话与配置），restarted={}", restarted));
        Ok(restarted)
    }

    /// 一键回滚上一次切换或清态前的本地文件与凭据状态。
    pub fn rollback_last_switch(&mut self) -> Result<PathBuf, SwitcherError> {
        let rb_rel = self
            .index
            .last_rollback_dir
            .clone()
            .ok_or(SwitcherError::NoRollbackAvailable)?;
        let rb_dir = self.config.vault_dir.join(&rb_rel);
        let rb_files = rb_dir.join("files");
        if !rb_files.is_dir() {
            return Err(SwitcherError::NoRollbackAvailable);
        }

        self.ensure_process_stopped(true)?;
        clear_whitelist_items(&self.config, &self.config.appdata_dir)?;
        copy_dir_contents(&rb_files, &self.config.appdata_dir)?;
        if self.config.sync_windows_credentials {
            let rb_cred = rb_dir.join("win_creds.dpapi");
            if rb_cred.is_file() {
                let _ = self.cred_store.clear_scoped_credentials();
                let _ = self.cred_store.import_scoped_credentials(&rb_cred);
            }
        }

        // 重新对齐回滚后的当前激活档案指针
        let restored_state = self.inspect_desktop();
        self.index.active_profile_id = self
            .match_active_profile(&restored_state)
            .map(|p| p.id.clone());
        self.save_index()?;

        if self.config.auto_restart_after_switch && self.config.exe_path.is_file() {
            let _ = self.proc_ctrl.launch_antigravity(&self.config.exe_path);
        }

        self.append_audit_log(&format!("已回滚至备份点: {}", rb_rel));
        Ok(rb_dir)
    }

    /// 为日志监控器挑选下一个最优可用备选账号（排除当前激活号、排除限流中、排除未勾选轮换、排除快照损坏号）。
    pub fn select_best_candidate_for_auto_switch(
        &self,
        current_profile_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<AccountProfile, String> {
        let mut candidates: Vec<(f32, f32, i64, AccountProfile)> = Vec::new();
        let mut skipped_reasons: Vec<String> = Vec::new();

        for profile in &self.index.profiles {
            if Some(profile.id.as_str()) == current_profile_id {
                continue;
            }
            if !profile.auto_rotate_enabled {
                skipped_reasons.push(format!("{}(未启用自动轮换)", profile.alias));
                continue;
            }
            if profile.quota.is_rate_limited(now) {
                skipped_reasons.push(format!("{}(限流冷却中)", profile.alias));
                continue;
            }
            match self.verify_profile_snapshot(&profile.id) {
                Ok(rep) if rep.ok => {
                    let (s5, sw) = profile.quota.auto_select_score(now);
                    // 最久未使用的排前面（将时间戳取负以便从大到小排序时靠后变成优先，或升序比较）
                    let last_used_ts = profile
                        .last_used_at
                        .map(|t| t.timestamp())
                        .unwrap_or(0);
                    candidates.push((s5, sw, last_used_ts, profile.clone()));
                }
                _ => {
                    skipped_reasons.push(format!("{}(快照损坏或缺失)", profile.alias));
                }
            }
        }

        if candidates.is_empty() {
            let detail = if skipped_reasons.is_empty() {
                "仓库中尚无其他已收录账号".to_string()
            } else {
                format!("备选号均不可用: {}", skipped_reasons.join("、"))
            };
            return Err(detail);
        }

        candidates.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| a.2.cmp(&b.2))
        });

        Ok(candidates.remove(0).3)
    }

    /// 更新指定账号的额度快照。
    pub fn update_quota(
        &mut self,
        profile_id: &str,
        quota: QuotaSnapshot,
    ) -> Result<AccountProfile, SwitcherError> {
        let updated = {
            let item = self
                .index
                .profiles
                .iter_mut()
                .find(|p| p.id == profile_id)
                .ok_or_else(|| SwitcherError::ProfileNotFound(profile_id.to_string()))?;
            item.quota = quota;
            item.clone()
        };
        self.save_index()?;
        Ok(updated)
    }

    /// 刷新单个已收录账号的实时官方配额（支持非激活备选账号：通过 RAII 凭据守卫临时借用、查完必还原且不干扰运行中的桌面端）。
    pub fn refresh_profile_quota_with_probe<F>(
        &mut self,
        profile_id: &str,
        mut probe_fn: F,
    ) -> Result<AccountProfile, String>
    where
        F: FnMut(Option<&Path>) -> Result<(QuotaSnapshot, Option<PlanTier>), String>,
    {
        let target = self
            .find_profile(profile_id)
            .ok_or_else(|| format!("未找到账号档案: {}", profile_id))?
            .clone();

        let state = self.inspect_desktop();
        let is_active = self
            .match_active_profile(&state)
            .map(|p| p.id.as_str())
            == Some(target.id.as_str());

        let cli_path = self.config.agy_cli_path.clone();
        let (quota, maybe_tier) = if is_active {
            let res = probe_fn(cli_path.as_deref())?;
            if self.config.sync_windows_credentials {
                let cred_file = self
                    .config
                    .vault_dir
                    .join(&target.snapshot_dir)
                    .join("win_creds.dpapi");
                let _ = self
                    .cred_store
                    .export_scoped_credentials(target.scope_id.as_deref(), &cred_file);
            }
            res
        } else {
            let target_cred = self
                .config
                .vault_dir
                .join(&target.snapshot_dir)
                .join("win_creds.dpapi");
            if !target_cred.is_file() {
                return Err(format!(
                    "账号「{}」缺少凭据快照，无法后台独立刷新额度",
                    target.alias
                ));
            }
            let guard_path = self.config.vault_dir.join(".cred_probe_guard.dpapi");
            let _guard = CredentialRestoreGuard::capture(&self.cred_store, guard_path)
                .map_err(|e| format!("备份当前激活凭据失败: {}", e))?;

            let _ = self.cred_store.clear_scoped_credentials();
            self.cred_store
                .import_scoped_credentials(&target_cred)
                .map_err(|e| format!("载入「{}」凭据快照失败: {}", target.alias, e))?;

            let res = probe_fn(cli_path.as_deref())?;
            if self.config.sync_windows_credentials {
                let _ = self
                    .cred_store
                    .export_scoped_credentials(target.scope_id.as_deref(), &target_cred);
            }
            res
        };

        apply_probed_quota_to_index(
            &self.config.vault_dir,
            &mut self.index,
            &target.id,
            quota,
            maybe_tier,
        )
    }

    /// 一次性静默轮询刷新全部已收录账号的实时官方配额（优先直刷激活号，再通过单层 RAII 守卫依次轮询非激活号，结束自动还原原激活凭据）。
    pub fn refresh_all_profiles_quota_with_probe<F, G>(
        &mut self,
        mut probe_fn: F,
        mut on_progress: G,
    ) -> (usize, Vec<String>)
    where
        F: FnMut(Option<&Path>) -> Result<(QuotaSnapshot, Option<PlanTier>), String>,
        G: FnMut(usize, usize, &AccountProfile) -> bool,
    {
        let _ = self.reload_index();
        if self.index.profiles.is_empty() {
            return (0, Vec::new());
        }

        let state = self.inspect_desktop();
        let active_id = self
            .match_active_profile(&state)
            .map(|p| p.id.clone());

        let mut ordered: Vec<AccountProfile> = Vec::with_capacity(self.index.profiles.len());
        if let Some(aid) = active_id.as_deref() {
            if let Some(act) = self.index.profiles.iter().find(|p| p.id == aid) {
                ordered.push(act.clone());
            }
        }
        for p in &self.index.profiles {
            if Some(p.id.as_str()) != active_id.as_deref() {
                ordered.push(p.clone());
            }
        }

        let total = ordered.len();
        let mut updated_count = 0usize;
        let mut errors = Vec::new();
        let mut processed = 0usize;

        // 第 1 阶段：零凭据切换直接查询当前激活账号
        let mut rest_start = 0usize;
        if let Some(aid) = active_id.as_deref() {
            if let Some(first) = ordered.first() {
                if first.id == aid {
                    rest_start = 1;
                    processed += 1;
                    match self.refresh_profile_quota_with_probe(&first.id, &mut probe_fn) {
                        Ok(prof) => {
                            updated_count += 1;
                            if !on_progress(processed, total, &prof) {
                                return (updated_count, errors);
                            }
                        }
                        Err(e) => errors.push(format!("{}: {}", first.alias, e)),
                    }
                }
            }
        }

        // 第 2 阶段：若存在其余非激活账号，使用单层外层 RAII 守卫批量轮询并在退出时一次性还原激活凭据
        let inactive_slice = &ordered[rest_start..];
        if inactive_slice.is_empty() {
            return (updated_count, errors);
        }

        let guard_path = self.config.vault_dir.join(".cred_batch_guard.dpapi");
        let _batch_guard = match CredentialRestoreGuard::capture(&self.cred_store, guard_path) {
            Ok(g) => g,
            Err(e) => {
                errors.push(format!("备份激活凭据守卫失败: {}", e));
                return (updated_count, errors);
            }
        };

        let cli_path = self.config.agy_cli_path.clone();
        for target in inactive_slice {
            processed += 1;
            let target_cred = self
                .config
                .vault_dir
                .join(&target.snapshot_dir)
                .join("win_creds.dpapi");
            if !target_cred.is_file() {
                errors.push(format!("{}（缺少凭据快照，需切换一次并自动回存）", target.alias));
                continue;
            }

            let _ = self.cred_store.clear_scoped_credentials();
            if let Err(e) = self.cred_store.import_scoped_credentials(&target_cred) {
                errors.push(format!("{} 载入凭据失败: {}", target.alias, e));
                continue;
            }

            match probe_fn(cli_path.as_deref()) {
                Ok((quota, maybe_tier)) => {
                    if self.config.sync_windows_credentials {
                        let _ = self
                            .cred_store
                            .export_scoped_credentials(target.scope_id.as_deref(), &target_cred);
                    }
                    match apply_probed_quota_to_index(
                        &self.config.vault_dir,
                        &mut self.index,
                        &target.id,
                        quota,
                        maybe_tier,
                    ) {
                        Ok(prof) => {
                            updated_count += 1;
                            if !on_progress(processed, total, &prof) {
                                break;
                            }
                        }
                        Err(e) => errors.push(format!("{} 保存额度失败: {}", target.alias, e)),
                    }
                }
                Err(e) => {
                    errors.push(format!("{}: {}", target.alias, e));
                }
            }
        }

        (updated_count, errors)
    }

    /// 自动刷新当前激活账号的本地日志限流与过期状态（绝不编造假百分比）。
    pub fn refresh_active_auto_quota(&mut self, now: DateTime<Utc>) -> Option<AccountProfile> {
        let state = self.inspect_desktop();
        let active_id = self.match_active_profile(&state).map(|p| p.id.clone())?;
        let existing_quota = self
            .index
            .profiles
            .iter()
            .find(|p| p.id == active_id)
            .map(|p| p.quota.clone());

        let probed = auto_probe_local_quota(&self.config, existing_quota.as_ref(), now)?;
        // 若与现有关键字段完全一致则免去无谓写盘
        if let Some(prev) = &existing_quota {
            if prev.source == probed.source
                && prev.window_5h_percent == probed.window_5h_percent
                && prev.window_weekly_percent == probed.window_weekly_percent
                && prev.rate_limited_until == probed.rate_limited_until
            {
                return None;
            }
        }
        self.update_quota(&active_id, probed).ok()
    }

    /// 编辑账号的备注名、邮箱、套餐、备注文本及是否参与自动轮换。
    pub fn update_profile_meta(
        &mut self,
        profile_id: &str,
        alias: String,
        email: Option<String>,
        tier: PlanTier,
        notes: String,
        auto_rotate_enabled: bool,
    ) -> Result<AccountProfile, SwitcherError> {
        let updated = {
            let item = self
                .index
                .profiles
                .iter_mut()
                .find(|p| p.id == profile_id)
                .ok_or_else(|| SwitcherError::ProfileNotFound(profile_id.to_string()))?;
            if !alias.trim().is_empty() {
                item.alias = alias.trim().to_string();
            }
            item.email = email.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
            item.tier = tier;
            item.notes = notes.trim().to_string();
            item.auto_rotate_enabled = auto_rotate_enabled;
            item.clone()
        };
        self.save_index()?;
        Ok(updated)
    }

    /// 删除指定账号档案及其快照目录。
    pub fn delete_profile(&mut self, profile_id: &str) -> Result<(), SwitcherError> {
        let pos = self
            .index
            .profiles
            .iter()
            .position(|p| p.id == profile_id)
            .ok_or_else(|| SwitcherError::ProfileNotFound(profile_id.to_string()))?;
        let removed = self.index.profiles.remove(pos);
        let dir = self.config.vault_dir.join(&removed.snapshot_dir);
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        if self.index.active_profile_id.as_deref() == Some(&removed.id) {
            self.index.active_profile_id = None;
        }
        self.save_index()?;
        self.append_audit_log(&format!("删除账号档案: {} ({})", removed.alias, removed.id));
        Ok(())
    }

    /// 进程关闭门禁：若存在运行中进程，根据配置与参数尝试关闭，并清理残留 `lockfile`。
    fn ensure_process_stopped(&self, allow_auto_stop: bool) -> Result<(), SwitcherError> {
        let pids = self.proc_ctrl.list_antigravity_pids(&self.config.exe_path)?;
        if pids.is_empty() {
            return Ok(());
        }
        if allow_auto_stop && self.config.auto_stop_process {
            self.proc_ctrl.stop_antigravity(
                &self.config.exe_path,
                Duration::from_secs(8),
                self.config.force_kill_after_timeout,
            )?;
            let lock_path = self.config.appdata_dir.join("lockfile");
            if lock_path.exists() {
                let _ = fs::remove_file(&lock_path);
            }
            return Ok(());
        }
        Err(SwitcherError::AntigravityStillRunning(pids))
    }

    /// 写入脱敏审计日志到 `vault/audit.log`。
    pub fn append_audit_log(&self, line: &str) {
        let log_path = self.config.vault_dir.join("audit.log");
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
            let ts = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
            let _ = writeln!(file, "[{}] {}", ts, line);
        }
    }

    /// 返回当前配置的脱敏调试摘要。
    pub fn masked_active_summary(&self) -> String {
        let st = self.inspect_desktop();
        format!(
            "scope={} email={}",
            mask_scope_value(st.scope_id.as_deref()),
            st.email.unwrap_or_else(|| "未知".to_string())
        )
    }
}

/// Windows 系统凭据 RAII 自动还原守卫：
/// 在后台临时借用系统凭据管理器查询非激活账号额度期间负责托管当前激活账号的凭据，
/// 无论正常退出、返回错误还是发生异常，离开作用域时必将原始激活凭据 100% 恢复。
struct CredentialRestoreGuard<'a, C: CredentialStore> {
    cred_store: &'a C,
    backup_file: PathBuf,
    had_active_creds: bool,
}

impl<'a, C: CredentialStore> CredentialRestoreGuard<'a, C> {
    fn capture(cred_store: &'a C, backup_file: PathBuf) -> Result<Self, CredError> {
        if backup_file.exists() {
            let _ = fs::remove_file(&backup_file);
        }
        let cnt = cred_store.export_scoped_credentials(None, &backup_file)?;
        Ok(Self {
            cred_store,
            backup_file,
            had_active_creds: cnt > 0,
        })
    }
}

impl<'a, C: CredentialStore> Drop for CredentialRestoreGuard<'a, C> {
    fn drop(&mut self) {
        if self.had_active_creds && self.backup_file.is_file() {
            let _ = self.cred_store.clear_scoped_credentials();
            let _ = self.cred_store.import_scoped_credentials(&self.backup_file);
        } else {
            let _ = self.cred_store.clear_scoped_credentials();
        }
        let _ = fs::remove_file(&self.backup_file);
    }
}

/// 从磁盘重载最新索引并合并写入单个账号的新配额与套餐等级（避免与 RAII 凭据守卫产生可变借用冲突）。
fn apply_probed_quota_to_index(
    vault_dir: &Path,
    index: &mut VaultIndex,
    profile_id: &str,
    quota: QuotaSnapshot,
    maybe_tier: Option<PlanTier>,
) -> Result<AccountProfile, String> {
    let index_path = vault_dir.join("index.json");
    if let Ok(latest) = VaultIndex::load_or_default(&index_path) {
        *index = latest;
    }
    let updated = {
        let item = index
            .profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| format!("未找到账号档案: {}", profile_id))?;
        item.quota = quota;
        if let Some(t) = maybe_tier {
            if item.tier == PlanTier::Unknown {
                item.tier = t;
            }
        }
        item.clone()
    };
    index.save_atomic(&index_path).map_err(|e| e.to_string())?;
    Ok(updated)
}

/// 根据邮箱生成干净易读的默认账号别名（完整邮箱保留在 `email` 字段展示）。
fn derive_friendly_alias(email: Option<&str>, fallback_seq: usize) -> String {
    if let Some(mail) = email.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((local, _domain)) = mail.split_once('@') {
            let trimmed = local.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        return mail.to_string();
    }
    format!("账号 {}", fallback_seq)
}

/// 生成安全且唯一的档案短 ID。
fn generate_profile_id(alias: &str, now: DateTime<Utc>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(alias.as_bytes());
    hasher.update(now.timestamp_nanos_opt().unwrap_or(0).to_le_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("p_{}_{}", now.format("%Y%m%d%H%M%S"), &digest[..6])
}

/// 按白名单从 `src_appdata` 复制认证文件及会话目录到 `dst_files`，并生成 SHA-256 清单（严格全量复制）。
fn copy_whitelist_to_snapshot(
    config: &AppConfig,
    src_appdata: &Path,
    dst_files: &Path,
    profile_id: &str,
    now: DateTime<Utc>,
) -> Result<SnapshotManifest, SwitcherError> {
    copy_whitelist_to_snapshot_with_policy(
        config,
        src_appdata,
        dst_files,
        profile_id,
        now,
        false,
        None,
    )
    .map(|(manifest, _)| manifest)
}

/// 按白名单从 `src_appdata` 复制认证文件及会话目录到 `dst_files`，支持无感热收录下的独占锁容错策略。
fn copy_whitelist_to_snapshot_with_policy(
    config: &AppConfig,
    src_appdata: &Path,
    dst_files: &Path,
    profile_id: &str,
    now: DateTime<Utc>,
    allow_skip_locked: bool,
    fallback_prev_files_dir: Option<&Path>,
) -> Result<(SnapshotManifest, usize), SwitcherError> {
    let mut entries = Vec::new();
    let mut locked_skipped = 0usize;

    // 1. 顶层白名单单文件
    for file_name in AUTH_WHITELIST_FILES {
        if AppConfig::is_excluded_name(file_name) {
            continue;
        }
        let src_file = src_appdata.join(file_name);
        if src_file.is_file() {
            let dst_file = dst_files.join(file_name);
            if copy_single_file_and_record(
                src_appdata,
                &src_file,
                &dst_file,
                &mut entries,
                allow_skip_locked,
                fallback_prev_files_dir,
            )? {
                locked_skipped += 1;
            }
        }
    }

    // 2. 白名单目录（跳过任意深度的缓存目录与 lockfile）
    for dir_name in config.active_whitelist_dirs() {
        let src_dir = src_appdata.join(dir_name);
        if !src_dir.is_dir() {
            continue;
        }
        let walker = WalkDir::new(&src_dir).into_iter().filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !AppConfig::is_excluded_name(&name)
        });

        for item in walker {
            let item = match item {
                Ok(v) => v,
                Err(_) => continue,
            };
            if item.file_type().is_file() {
                let rel = item
                    .path()
                    .strip_prefix(src_appdata)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
                let dst_file = dst_files.join(rel);
                if copy_single_file_and_record(
                    src_appdata,
                    item.path(),
                    &dst_file,
                    &mut entries,
                    allow_skip_locked,
                    fallback_prev_files_dir,
                )? {
                    locked_skipped += 1;
                }
            }
        }
    }

    entries.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok((
        SnapshotManifest {
            schema_version: 1,
            profile_id: profile_id.to_string(),
            created_at: now,
            files: entries,
        },
        locked_skipped,
    ))
}

/// 判断 IO 错误是否为 Windows 文件共享/独占锁冲突（`ERROR_SHARING_VIOLATION = 32` / `ERROR_LOCK_VIOLATION = 33`）。
fn is_windows_sharing_or_lock_violation(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(32 | 33))
}

/// 复制单个文件并记录其相对路径、大小与 SHA-256；当 `allow_skip_locked` 为 true 且源文件被独占锁住时，
/// 优先沿用旧快照同名文件，否则安全跳过，返回 `Ok(true)` 表示遇到独占锁并已容错处理。
fn copy_single_file_and_record(
    base_root: &Path,
    src_file: &Path,
    dst_file: &Path,
    entries: &mut Vec<FileDigestEntry>,
    allow_skip_locked: bool,
    fallback_prev_files_dir: Option<&Path>,
) -> Result<bool, SwitcherError> {
    if let Some(parent) = dst_file.parent() {
        fs::create_dir_all(parent)?;
    }

    let rel = src_file
        .strip_prefix(base_root)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    let rel_posix = rel.to_string_lossy().replace('\\', "/");

    match copy_file_shared_read(src_file, dst_file) {
        Ok(_) => {
            let (size_bytes, sha256_hex) = hash_file_sha256(dst_file)?;
            entries.push(FileDigestEntry {
                relative_path: rel_posix,
                size_bytes,
                sha256_hex,
            });
            Ok(false)
        }
        Err(io_err) if allow_skip_locked && is_windows_sharing_or_lock_violation(&io_err) => {
            let _ = fs::remove_file(dst_file);
            if let Some(prev_root) = fallback_prev_files_dir {
                let prev_file = prev_root.join(rel);
                if prev_file.is_file() {
                    fs::copy(&prev_file, dst_file)?;
                    let (size_bytes, sha256_hex) = hash_file_sha256(dst_file)?;
                    entries.push(FileDigestEntry {
                        relative_path: rel_posix,
                        size_bytes,
                        sha256_hex,
                    });
                }
            }
            Ok(true)
        }
        Err(io_err) => Err(SwitcherError::Io(io_err)),
    }
}

/// 采用 Windows `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` 共享模式读取源文件，
/// 避免正在运行的桌面端轻微持有写句柄时发生共享锁冲突；若遭遇独占锁则原样返回错误码以便上层精确识别。
fn copy_file_shared_read(src: &Path, dst: &Path) -> std::io::Result<u64> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(7);
    }
    let mut src_file = opts.open(src)?;
    let mut dst_file = File::create(dst)?;
    match std::io::copy(&mut src_file, &mut dst_file) {
        Ok(n) => Ok(n),
        Err(err) => {
            drop(dst_file);
            let _ = fs::remove_file(dst);
            Err(err)
        }
    }
}

/// 计算单个文件的字节大小与 SHA-256 十六进制摘要。
fn hash_file_sha256(path: &Path) -> Result<(u64, String), SwitcherError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// 仅删除目标 `AppData` 目录内属于白名单的旧文件与旧目录，绝不动其他目录（如 logs、User 等）。
/// 自带短暂退避重试，兼容刚强杀进程后 Windows 内核句柄释放延迟。
fn clear_whitelist_items(config: &AppConfig, appdata_dir: &Path) -> Result<(), SwitcherError> {
    // 顺手清理可能残留的桌面端进程锁文件
    let lock_path = appdata_dir.join("lockfile");
    if lock_path.exists() {
        let _ = fs::remove_file(&lock_path);
    }

    for file_name in AUTH_WHITELIST_FILES {
        let p = appdata_dir.join(file_name);
        if p.is_file() {
            retry_io(5, Duration::from_millis(120), || fs::remove_file(&p))?;
        }
    }
    for dir_name in config.active_whitelist_dirs() {
        let p = appdata_dir.join(dir_name);
        if p.is_dir() {
            retry_io(5, Duration::from_millis(120), || fs::remove_dir_all(&p))?;
        }
    }
    Ok(())
}

/// 递归复制 `src_dir` 下的所有文件到 `dst_dir`（带瞬时句柄冲突重试）。
fn copy_dir_contents(src_dir: &Path, dst_dir: &Path) -> Result<(), SwitcherError> {
    if !src_dir.is_dir() {
        return Ok(());
    }
    for entry in WalkDir::new(src_dir).into_iter().filter_map(Result::ok) {
        if entry.file_type().is_file() {
            let rel = entry
                .path()
                .strip_prefix(src_dir)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            let target = dst_dir.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            retry_io(5, Duration::from_millis(120), || {
                fs::copy(entry.path(), &target).map(|_| ())
            })?;
        }
    }
    Ok(())
}

/// 对可能遇到短暂占用锁的 IO 操作执行有限次退避重试。
fn retry_io<T, F>(attempts: usize, delay: Duration, mut op: F) -> std::io::Result<T>
where
    F: FnMut() -> std::io::Result<T>,
{
    let tries = attempts.max(1);
    for idx in 0..tries {
        match op() {
            Ok(v) => return Ok(v),
            Err(err) if idx + 1 < tries => {
                let _ = err;
                thread::sleep(delay);
            }
            Err(err) => return Err(err),
        }
    }
    op()
}

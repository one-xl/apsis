//! Antigravity 2.0 账号切换与日志监控命令行薄入口 (`agy-switcher-cli.exe`)。
//!
//! 共享核心库所有原子切换、SHA-256 校验、`/usage` 解析与日志监控逻辑，
//! 同时支持 `--appdata`、`--vault`、`--exe`、`--logs` 覆盖路径以便自动化与沙盒验证。

use agy_switcher::config::AppConfig;
use agy_switcher::local_reader::{
    install_or_verify_official_agy_cli, parse_usage_text, try_read_official_cli_quota_verified,
};
use agy_switcher::model::{mask_scope_value, PlanTier, QuotaSnapshot};
use agy_switcher::monitor::{LogQuotaMonitor, MonitorPhase};
use agy_switcher::switcher::AccountManager;
use agy_switcher::win_cred::{SystemCredentialMutex, WindowsCredentialStore};
use agy_switcher::win_process::WindowsProcessController;
use chrono::Utc;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("错误: {}", msg);
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty() || raw_args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return Ok(());
    }

    let mut cfg = AppConfig::load_or_default(&AppConfig::default_config_file())
        .map_err(|e| format!("读取默认配置失败: {}", e))?;

    let mut positional: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut dry_run = false;
    let mut once = false;
    let mut tier_arg = PlanTier::Unknown;
    let mut quiet_secs_override: Option<u64> = None;
    let mut no_restart = false;

    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--appdata" => {
                i += 1;
                let v = raw_args.get(i).ok_or("--appdata 缺少路径参数")?;
                cfg.appdata_dir = PathBuf::from(v);
                cfg.monitor.logs_dir = cfg.appdata_dir.join("logs");
            }
            "--vault" => {
                i += 1;
                let v = raw_args.get(i).ok_or("--vault 缺少路径参数")?;
                cfg.vault_dir = PathBuf::from(v);
            }
            "--exe" => {
                i += 1;
                let v = raw_args.get(i).ok_or("--exe 缺少路径参数")?;
                cfg.exe_path = PathBuf::from(v);
            }
            "--logs" => {
                i += 1;
                let v = raw_args.get(i).ok_or("--logs 缺少路径参数")?;
                cfg.monitor.logs_dir = PathBuf::from(v);
            }
            "--tier" => {
                i += 1;
                let v = raw_args.get(i).ok_or("--tier 缺少套餐名")?;
                tier_arg = PlanTier::from_label(v);
            }
            "--quiet-secs" => {
                i += 1;
                let v = raw_args.get(i).ok_or("--quiet-secs 缺少数字")?;
                quiet_secs_override = Some(v.parse::<u64>().map_err(|_| "--quiet-secs 必须为正整数")?);
            }
            "--dry-run" => dry_run = true,
            "--once" => once = true,
            "--no-restart" => no_restart = true,
            "--no-cred-sync" => cfg.sync_windows_credentials = false,
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    if dry_run {
        cfg.monitor.dry_run = true;
    }
    if let Some(q) = quiet_secs_override {
        cfg.monitor.idle_confirm_secs = q.max(1);
    }
    if no_restart {
        cfg.auto_restart_after_switch = false;
    }

    let cmd = positional
        .first()
        .map(String::as_str)
        .ok_or("缺少子命令，请使用 --help 查看用法")?;

    if cmd == "parse-quota" {
        let text = positional[1..].join(" ");
        if text.trim().is_empty() {
            return Err("请传入需要解析的额度文本".to_string());
        }
        let q = parse_usage_text(&text, Utc::now());
        println!(
            "{}",
            serde_json::to_string_pretty(&q).map_err(|e| e.to_string())?
        );
        return Ok(());
    }

    let mut manager = AccountManager::new(cfg, WindowsProcessController, WindowsCredentialStore)
        .map_err(|e| e.to_string())?;

    match cmd {
        "status" => {
            let st = manager.inspect_desktop();
            let matched = manager.match_active_profile(&st);
            println!("=== Antigravity 2.0 当前本地状态（零反代只读）===");
            println!("AppData 目录: {} (存在={})", manager.config.appdata_dir.display(), st.appdata_exists);
            println!("桌面端程序:   {} (存在={})", manager.config.exe_path.display(), st.exe_exists);
            println!("运行中进程:   {:?}", st.running_pids);
            println!("当前邮箱:     {}", st.email.as_deref().unwrap_or("未检测到"));
            println!("当前 Scope:   {}", mask_scope_value(st.scope_id.as_deref()));
            println!(
                "匹配档案:     {}",
                matched
                    .map(|p| format!("{} ({})", p.alias, p.id))
                    .unwrap_or_else(|| "尚未收录".to_string())
            );
        }
        "list" => {
            let now = Utc::now();
            let st = manager.inspect_desktop();
            let active_id = manager
                .match_active_profile(&st)
                .map(|p| p.id.clone());
            println!("=== 已收录账号列表 ({}) ===", manager.index.profiles.len());
            for p in &manager.index.profiles {
                let mark = if active_id.as_deref() == Some(p.id.as_str()) {
                    "*"
                } else {
                    " "
                };
                let s5 = QuotaSnapshot::effective_window_status(
                    p.quota.window_5h_percent,
                    p.quota.window_5h_reset_at,
                    now,
                );
                let sw = QuotaSnapshot::effective_window_status(
                    p.quota.window_weekly_percent,
                    p.quota.window_weekly_reset_at,
                    now,
                );
                println!(
                    "[{}] {} ({}) | 套餐: {} | 5h: {:?}% ({}) | 周: {:?}% ({}) | 限流: {}",
                    mark,
                    p.alias,
                    p.id,
                    p.tier.display_name(),
                    s5.effective_percent,
                    s5.countdown_label,
                    sw.effective_percent,
                    sw.countdown_label,
                    p.quota.is_rate_limited(now)
                );
            }
        }
        "snapshot" => {
            let _sys_lock = SystemCredentialMutex::lock_global();
            let alias = positional.get(1).map(String::as_str).unwrap_or("");
            let p = manager
                .capture_current_account(alias, tier_arg, "", None, None, true)
                .map_err(|e| e.to_string())?;
            println!(
                "已保存账号快照: {} (id={}, files={}, scope={})",
                p.alias,
                p.id,
                p.file_count,
                p.masked_scope()
            );
        }
        "verify" => {
            let query = positional.get(1).ok_or("verify 缺少账号名或 ID")?;
            let p = manager
                .find_profile(query)
                .ok_or_else(|| format!("未找到账号: {}", query))?
                .clone();
            let rep = manager
                .verify_profile_snapshot(&p.id)
                .map_err(|e| e.to_string())?;
            println!(
                "校验结果 [{}]: ok={}, checked={}, missing={:?}, mismatched={:?}",
                p.alias, rep.ok, rep.checked_files, rep.missing_files, rep.mismatched_files
            );
            if !rep.ok {
                return Err("快照校验不通过".to_string());
            }
        }
        "switch" => {
            let _sys_lock = SystemCredentialMutex::lock_global();
            let query = positional.get(1).ok_or("switch 缺少目标账号名或 ID")?;
            let out = manager
                .switch_to_profile(query)
                .map_err(|e| e.to_string())?;
            println!(
                "切换成功: {} ({}), restarted={}, rollback={}",
                out.target_profile.alias,
                out.target_profile.id,
                out.restarted,
                out.rollback_dir.display()
            );
        }
        "rollback" => {
            let _sys_lock = SystemCredentialMutex::lock_global();
            let dir = manager.rollback_last_switch().map_err(|e| e.to_string())?;
            println!("已回滚到: {}", dir.display());
        }
        "refresh-quota" => {
            let _sys_lock = SystemCredentialMutex::lock_global();
            if let Some(q) = positional.get(1) {
                let target = manager
                    .find_profile(q)
                    .ok_or_else(|| format!("未找到账号: {}", q))?
                    .clone();
                let updated = manager.refresh_profile_quota_with_probe(
                    &target.id,
                    try_read_official_cli_quota_verified,
                )?;
                println!(
                    "已同步「{}」官方实时额度（来源={}）:",
                    updated.alias,
                    updated.quota.source.display_name()
                );
                for b in &updated.quota.model_buckets {
                    println!(
                        "  - {:<16} {:>3.0}%  (重置 UTC: {:?})",
                        b.name, b.remaining_percent, b.reset_at
                    );
                }
            } else {
                if manager.index.profiles.is_empty() {
                    return Err("当前仓库尚无已收录账号，请先执行 snapshot 收录".to_string());
                }
                let (updated_count, errors) = manager.refresh_all_profiles_quota_with_probe(
                    try_read_official_cli_quota_verified,
                    |cur, tot, updated| {
                        println!(
                            "[{}/{}] 已同步「{}」官方实时额度（来源={}）:",
                            cur,
                            tot,
                            updated.alias,
                            updated.quota.source.display_name()
                        );
                        for b in &updated.quota.model_buckets {
                            println!(
                                "    - {:<16} {:>3.0}%  (重置 UTC: {:?})",
                                b.name, b.remaining_percent, b.reset_at
                            );
                        }
                        true
                    },
                );
                if !errors.is_empty() {
                    eprintln!("部分账号跳过: {}", errors.join("；"));
                }
                println!("全账号配额同步结束：成功 {} 个。", updated_count);
            }
        }
        "setup" => {
            let report =
                install_or_verify_official_agy_cli(manager.config.agy_cli_path.as_deref())?;
            let cfg_file = AppConfig::default_config_file();
            let mut saved_cfg = AppConfig::load_or_default(&cfg_file).unwrap_or_else(|_| {
                manager.config.clone()
            });
            saved_cfg.agy_cli_path = Some(report.cli_path.clone());
            saved_cfg
                .save(&cfg_file)
                .map_err(|e| format!("保存官方 CLI 路径失败: {}", e))?;
            println!(
                "{}: path={} version={}",
                if report.freshly_installed {
                    "已从官方自动安装 agy-cli"
                } else {
                    "官方 agy-cli 自检就绪"
                },
                report.cli_path.display(),
                report.version.as_deref().unwrap_or("未知")
            );
        }
        "monitor" => {
            let mut monitor = LogQuotaMonitor::default();
            let logs_dir = manager.config.monitor.logs_dir.clone();
            let tracked = monitor.start(&logs_dir, Utc::now());
            println!(
                "已开启日志监控: 目录={} | 跟踪文件数={} | dry_run={} | 静默确认={}s",
                logs_dir.display(),
                tracked,
                manager.config.monitor.dry_run,
                manager.config.monitor.idle_confirm_secs
            );

            loop {
                let tick = monitor.poll_once(&mut manager, Utc::now());
                for ev in &tick.events {
                    println!("[事件] {:?}", ev);
                }
                if once {
                    println!("单次轮询结束，当前阶段: {:?}", tick.phase);
                    break;
                }
                if matches!(tick.phase, MonitorPhase::NoCandidateAlert { .. }) {
                    println!("无可用备选号，监控进入等待/退出提示状态");
                }
                thread::sleep(Duration::from_millis(
                    manager.config.monitor.poll_interval_ms.max(250),
                ));
            }
        }
        other => return Err(format!("未知子命令: {}", other)),
    }

    Ok(())
}

fn print_help() {
    println!(
        "apsis-cli (Apsis) - Antigravity 2.0 零反代原生账号切换与监控命令行工具\n\n\
         通用选项:\n  \
           --appdata <DIR>      覆盖 Antigravity AppData 目录\n  \
           --vault <DIR>        覆盖快照仓库目录\n  \
           --exe <FILE>         覆盖 Antigravity.exe 路径\n  \
           --logs <DIR>         覆盖日志监控目录\n  \
           --no-restart         切换或回滚后不重启桌面端\n  \
           --no-cred-sync       禁用 Windows 凭据管理器同步\n\n\
         子命令:\n  \
           status               查看当前本机状态\n  \
           list                 列出已收录账号与实时倒计时\n  \
           snapshot <别名>      收录当前登录态为快照 (--tier free|pro|ultra|enterprise)\n  \
           verify <别名|ID>     校验快照 SHA-256 完整性\n  \
           switch <别名|ID>     一键切换至目标账号\n  \
           rollback             回滚上一次切换\n  \
           setup                自动从官方安装或校验 agy-cli 并写入配置\n  \
           refresh-quota [别名] 免登录刷新全部账号（或指定账号）的官方实时额度\n  \
           parse-quota <文本>   解析官方 /usage 文本\n  \
           monitor              开启日志监控 (--dry-run / --once / --quiet-secs N)"
    );
}

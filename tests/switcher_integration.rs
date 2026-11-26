//! `agy-switcher` 端到端沙盒集成测试：
//! 覆盖零反代依赖红线、双账号原子切换/回存/篡改拦截/回滚，以及一键日志监控全状态机场景。
//! 所有测试均在 `tempfile` 独立沙盒目录与 Mock 控制器中运行，绝不触碰宿主真实 Antigravity 数据与进程。

use agy_switcher::config::AppConfig;
use agy_switcher::local_reader::{CurrentDesktopState, OfficialCliQuotaProbe};
use agy_switcher::model::{PlanTier, QuotaSnapshot, QuotaSource};
use agy_switcher::monitor::{LogQuotaMonitor, MonitorEvent, MonitorPhase};
use agy_switcher::switcher::{AccountManager, SwitcherError};
use agy_switcher::win_cred::mock::MemoryCredentialStore;
use agy_switcher::win_cred::StoredCredentialEntry;
use agy_switcher::win_process::mock::MockProcessController;
use chrono::{Duration, Utc};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use tempfile::tempdir;

/// 构建独立沙盒环境（含模拟 AppData、模拟 exe、日志目录、Mock 进程与 Mock 凭据）。
fn setup_sandbox() -> (
    tempfile::TempDir,
    AppConfig,
    MockProcessController,
    MemoryCredentialStore,
) {
    let root = tempdir().unwrap();
    let appdata = root.path().join("AppData_Antigravity");
    let vault = root.path().join("Vault");
    let logs = appdata.join("logs");
    let exe = root.path().join("Antigravity.exe");

    fs::create_dir_all(&appdata).unwrap();
    fs::create_dir_all(&logs).unwrap();
    fs::write(&exe, b"MZ-MOCK-EXE").unwrap();

    let mut cfg = AppConfig::default();
    cfg.appdata_dir = appdata;
    cfg.vault_dir = vault;
    cfg.exe_path = exe;
    cfg.agy_cli_path = None;
    cfg.monitor.logs_dir = logs;
    cfg.monitor.idle_confirm_secs = 15;
    cfg.monitor.stop_signal_grace_secs = 3;
    cfg.monitor.cooldown_after_switch_secs = 60;
    cfg.auto_stop_process = true;
    cfg.auto_restart_after_switch = true;

    let proc_ctrl = MockProcessController::stopped();
    let cred_store = MemoryCredentialStore::default();
    (root, cfg, proc_ctrl, cred_store)
}

/// 在沙盒 AppData 内写入指定账号的完整模拟文件（含白名单文件、黑名单缓存以及不应触碰的非白名单文件）。
fn write_mock_account_files(appdata: &Path, scope: &str, email: &str, cookie_val: &str) {
    fs::write(appdata.join("credential-user-scope"), scope).unwrap();
    fs::write(
        appdata.join("app_storage.json"),
        format!(r#"{{"jetski.onboarding.lastLoginUsername": "{}"}}"#, email),
    )
    .unwrap();
    fs::write(appdata.join("Local State"), format!(r#"{{"state": "{}"}}"#, scope)).unwrap();
    fs::write(appdata.join("Preferences"), format!(r#"{{"pref": "{}"}}"#, email)).unwrap();

    fs::create_dir_all(appdata.join("Network")).unwrap();
    fs::write(appdata.join("Network").join("Cookies"), cookie_val).unwrap();

    fs::create_dir_all(appdata.join("Local Storage")).unwrap();
    fs::write(appdata.join("Local Storage").join("CURRENT"), scope).unwrap();

    fs::create_dir_all(appdata.join("Session Storage")).unwrap();
    fs::write(appdata.join("Session Storage").join("000003.log"), scope).unwrap();

    fs::create_dir_all(appdata.join("Partitions").join("hub-browser-1")).unwrap();
    fs::write(
        appdata.join("Partitions").join("hub-browser-1").join("session.dat"),
        cookie_val,
    )
    .unwrap();

    // 写入应当被白名单过滤跳过的大缓存与 lockfile
    fs::create_dir_all(appdata.join("Cache")).unwrap();
    fs::write(appdata.join("Cache").join("cache_blob.bin"), b"IGNORE_CACHE").unwrap();
    fs::create_dir_all(appdata.join("GPUCache")).unwrap();
    fs::write(appdata.join("GPUCache").join("gpu.bin"), b"IGNORE_GPU").unwrap();
    fs::write(appdata.join("lockfile"), b"LOCK").unwrap();

    // 写入应当始终保持原封不动的其他用户目录
    fs::create_dir_all(appdata.join("User")).unwrap();
    fs::write(appdata.join("User").join("settings.txt"), b"KEEP_USER_SETTINGS").unwrap();
}

#[test]
fn test_cargo_toml_has_zero_http_or_proxy_dependencies() {
    let cargo_toml = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("读取 Cargo.toml 失败");
    let lower = cargo_toml.to_ascii_lowercase();
    for forbidden in ["reqwest", "ureq", "hyper", "surf", "attohttpc", "isahc", "tokio-tungstenite"] {
        assert!(
            !lower.contains(forbidden),
            "红线违规：Cargo.toml 不得引入网络/反代相关依赖 {}",
            forbidden
        );
    }
}

#[test]
fn test_end_to_end_dual_account_capture_switch_tamper_and_rollback() {
    let (_root, cfg, proc_ctrl, cred_store) = setup_sandbox();

    // 1. 准备账号 A 并收录
    write_mock_account_files(&cfg.appdata_dir, "scope-aaa-1111", "alice@example.com", "cookie_A");
    *cred_store.active_entries.lock().unwrap() = vec![StoredCredentialEntry {
        target_name: "gemini:antigravity".to_string(),
        user_name: Some("alice@example.com".to_string()),
        secret_blob: b"token_A".to_vec(),
    }];

    let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store.clone()).unwrap();
    let prof_a = mgr
        .capture_current_account("主力Alice", PlanTier::AiPro, "测试账号A", None, None, true)
        .unwrap();
    assert_eq!(prof_a.email.as_deref(), Some("alice@example.com"));
    assert!(prof_a.has_credential_backup);

    // 验证快照中不包含 Cache / GPUCache / lockfile
    let snap_a_files = cfg.vault_dir.join(&prof_a.snapshot_dir).join("files");
    assert!(!snap_a_files.join("Cache").exists());
    assert!(!snap_a_files.join("GPUCache").exists());
    assert!(!snap_a_files.join("lockfile").exists());
    assert!(snap_a_files.join("Network").join("Cookies").is_file());

    // 2. 执行“录入新号（安全清态）”并验证非白名单目录完好无损
    mgr.prepare_fresh_login().unwrap();
    assert!(!cfg.appdata_dir.join("credential-user-scope").exists());
    assert_eq!(
        fs::read_to_string(cfg.appdata_dir.join("User").join("settings.txt")).unwrap(),
        "KEEP_USER_SETTINGS"
    );

    // 3. 登录账号 B 并收录
    write_mock_account_files(&cfg.appdata_dir, "scope-bbb-2222", "bob@example.com", "cookie_B");
    *cred_store.active_entries.lock().unwrap() = vec![StoredCredentialEntry {
        target_name: "gemini:antigravity".to_string(),
        user_name: Some("bob@example.com".to_string()),
        secret_blob: b"token_B".to_vec(),
    }];
    let prof_b = mgr
        .capture_current_account("备用Bob", PlanTier::Free, "", None, None, true)
        .unwrap();

    // 4. 校验并切回账号 A（模拟运行中需要关闭再拉起）
    *proc_ctrl.pids.lock().unwrap() = vec![9001];
    let outcome = mgr.switch_to_profile(&prof_a.id).unwrap();
    assert_eq!(outcome.target_profile.id, prof_a.id);
    assert!(outcome.restarted);
    // 收录 B 采用无感热收录不关闭进程，此处切回 A 时停止 1 次
    assert_eq!(proc_ctrl.stop_count(), 1);
    assert_eq!(proc_ctrl.launch_count(), 2); // prepare_fresh_login 启动 1 次 + switch 启动 1 次

    assert_eq!(
        fs::read_to_string(cfg.appdata_dir.join("Network").join("Cookies")).unwrap(),
        "cookie_A"
    );
    assert_eq!(
        cred_store.snapshot_active()[0].secret_blob,
        b"token_A".to_vec()
    );

    // 5. 修改当前账号 A 的 cookie（模拟后台续期），再切往 B，验证自动回存更新了 A 的快照
    fs::write(cfg.appdata_dir.join("Network").join("Cookies"), "cookie_A_refreshed").unwrap();
    mgr.switch_to_profile(&prof_b.id).unwrap();
    assert_eq!(
        fs::read_to_string(snap_a_files.join("Network").join("Cookies")).unwrap(),
        "cookie_A_refreshed"
    );
    assert_eq!(
        fs::read_to_string(cfg.appdata_dir.join("Network").join("Cookies")).unwrap(),
        "cookie_B"
    );

    // 6. 验证一键回滚恢复到切 B 之前的 A 状态
    mgr.rollback_last_switch().unwrap();
    assert_eq!(
        fs::read_to_string(cfg.appdata_dir.join("Network").join("Cookies")).unwrap(),
        "cookie_A_refreshed"
    );

    // 7. 篡改 B 快照的一个字节，校验与切换必须拒绝拦截
    let snap_b_cookie = cfg
        .vault_dir
        .join(&prof_b.snapshot_dir)
        .join("files")
        .join("Network")
        .join("Cookies");
    fs::write(&snap_b_cookie, "CORRUPTED_BYTES").unwrap();
    let rep_b = mgr.verify_profile_snapshot(&prof_b.id).unwrap();
    assert!(!rep_b.ok);
    let err = mgr.switch_to_profile(&prof_b.id).unwrap_err();
    assert!(matches!(err, SwitcherError::SnapshotCorrupted(_)));
}

#[test]
fn test_monitor_ignores_history_waits_for_activity_and_switches_when_stopped() {
    let (_root, cfg, proc_ctrl, cred_store) = setup_sandbox();
    let log_file = cfg.monitor.logs_dir.join("language_server.log");

    // 预先存在一条历史额度不足日志（开启监控前写入，绝不能误触发）
    fs::write(&log_file, "[OLD] HTTP 429 RESOURCE_EXHAUSTED\n").unwrap();

    // 准备账号 A（当前激活）与账号 B（高额度备选）
    write_mock_account_files(&cfg.appdata_dir, "scope-aaa-1111", "alice@example.com", "cookie_A");
    let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store.clone()).unwrap();
    let prof_a = mgr
        .capture_current_account("账号A", PlanTier::AiPro, "", None, None, true)
        .unwrap();

    mgr.prepare_fresh_login().unwrap();
    write_mock_account_files(&cfg.appdata_dir, "scope-bbb-2222", "bob@example.com", "cookie_B");
    let prof_b = mgr
        .capture_current_account(
            "账号B",
            PlanTier::AiPro,
            "",
            Some(QuotaSnapshot {
                source: QuotaSource::ManualCalibrated,
                window_5h_percent: Some(95.0),
                ..Default::default()
            }),
            None,
            true,
        )
        .unwrap();

    // 切回 A 作为当前运行账号
    mgr.switch_to_profile(&prof_a.id).unwrap();
    let launch_before = proc_ctrl.launch_count();

    let t0 = Utc::now();
    let mut monitor = LogQuotaMonitor::default();
    let tracked = monitor.start(&cfg.monitor.logs_dir, t0);
    assert_eq!(tracked, 1);

    // t0 + 1s 轮询：历史旧日志不得触发
    let tick1 = monitor.poll_once(&mut mgr, t0 + Duration::seconds(1));
    assert!(tick1.events.is_empty());
    assert!(matches!(tick1.phase, MonitorPhase::Watching { .. }));

    // t0 + 2s：追加新的额度不足日志
    {
        let mut f = OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, "[NEW] rpc error: code = RESOURCE_EXHAUSTED").unwrap();
    }
    let tick2 = monitor.poll_once(&mut mgr, t0 + Duration::seconds(2));
    assert!(matches!(
        tick2.events.as_slice(),
        [MonitorEvent::QuotaHitDetected { .. }]
    ));
    assert!(matches!(
        tick2.phase,
        MonitorPhase::QuotaHitWaitingIdle { .. }
    ));

    // t0 + 10s：期间仍在写入普通日志，静默计时必须重置，绝不能误切
    {
        let mut f = OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, "[NEW] retrying tool output stream...").unwrap();
    }
    let tick3 = monitor.poll_once(&mut mgr, t0 + Duration::seconds(10));
    assert!(tick3.events.is_empty());
    assert!(matches!(
        tick3.phase,
        MonitorPhase::QuotaHitWaitingIdle { .. }
    ));
    assert_eq!(
        fs::read_to_string(cfg.appdata_dir.join("Network").join("Cookies")).unwrap(),
        "cookie_A"
    );

    // t0 + 20s（距 t0+10s 仅过去 10 秒 < 15 秒阈值）：仍不切，但写入显式停止日志
    {
        let mut f = OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, "[NEW] agent task stopped due to quota").unwrap();
    }
    let tick4 = monitor.poll_once(&mut mgr, t0 + Duration::seconds(20));
    assert!(tick4.events.is_empty());

    // t0 + 24s（命中显式停止词后已静默 4 秒 >= 3 秒 grace）：正式确认停止并自动切到 B + 重启！
    let tick5 = monitor.poll_once(&mut mgr, t0 + Duration::seconds(24));
    assert!(matches!(
        tick5.events.as_slice(),
        [MonitorEvent::AutoSwitched { restarted: true, .. }]
    ));
    assert!(matches!(tick5.phase, MonitorPhase::Cooldown { .. }));
    assert_eq!(
        fs::read_to_string(cfg.appdata_dir.join("Network").join("Cookies")).unwrap(),
        "cookie_B"
    );
    assert_eq!(proc_ctrl.launch_count(), launch_before + 1);

    // 验证账号 A 已被自动标注为限流中
    let updated_a = mgr.find_profile(&prof_a.id).unwrap();
    assert!(updated_a.quota.is_rate_limited(t0 + Duration::seconds(24)));
    assert_eq!(mgr.index.active_profile_id.as_deref(), Some(prof_b.id.as_str()));
}

#[test]
fn test_monitor_recovery_cancels_switch_and_dry_run_and_rotation_and_no_candidate() {
    let (_root, mut cfg, proc_ctrl, cred_store) = setup_sandbox();
    cfg.monitor.idle_confirm_secs = 5;
    let log_file = cfg.monitor.logs_dir.join("main.log");
    fs::write(&log_file, "").unwrap();

    write_mock_account_files(&cfg.appdata_dir, "scope-aaa-1111", "alice@example.com", "cookie_A");
    let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store.clone()).unwrap();
    let prof_a = mgr
        .capture_current_account("账号A", PlanTier::AiPro, "", None, None, true)
        .unwrap();

    mgr.prepare_fresh_login().unwrap();
    write_mock_account_files(&cfg.appdata_dir, "scope-bbb-2222", "bob@example.com", "cookie_B");
    let prof_b = mgr
        .capture_current_account("账号B", PlanTier::AiPro, "", None, None, true)
        .unwrap();
    mgr.switch_to_profile(&prof_a.id).unwrap();

    let t0 = Utc::now();
    let mut monitor = LogQuotaMonitor::default();
    monitor.start(&cfg.monitor.logs_dir, t0);

    // 场景 1：命中 429 后出现 retry succeeded 应取消待切
    {
        let mut f = OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, "HTTP 429 Too Many Requests").unwrap();
    }
    monitor.poll_once(&mut mgr, t0 + Duration::seconds(1));
    {
        let mut f = OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, "retry succeeded, continuing stream").unwrap();
    }
    let rec = monitor.poll_once(&mut mgr, t0 + Duration::seconds(2));
    assert!(matches!(rec.events.as_slice(), [MonitorEvent::RecoveredCancelled]));
    assert!(matches!(rec.phase, MonitorPhase::Watching { .. }));

    // 场景 2：日志轮转截断后仍可继续读取，且演练模式仅告警不改文件
    mgr.config.monitor.dry_run = true;
    fs::write(&log_file, "quota exceeded!\n").unwrap(); // 文件长度比先前更短，触发截断重置
    monitor.poll_once(&mut mgr, t0 + Duration::seconds(3));
    let dry_tick = monitor.poll_once(&mut mgr, t0 + Duration::seconds(10));
    assert!(matches!(
        dry_tick.events.as_slice(),
        [MonitorEvent::DryRunWouldSwitch { .. }]
    ));
    assert_eq!(
        fs::read_to_string(cfg.appdata_dir.join("Network").join("Cookies")).unwrap(),
        "cookie_A"
    );

    // 场景 3：冷却期结束后，把备选号 B 禁用轮换，再次静默超时应给出 NoCandidateAlert
    mgr.config.monitor.dry_run = false;
    mgr.update_profile_meta(&prof_b.id, prof_b.alias, prof_b.email, prof_b.tier, String::new(), false)
        .unwrap();
    let after_cd = t0 + Duration::seconds(100);
    monitor.poll_once(&mut mgr, after_cd);
    {
        let mut f = OpenOptions::new().append(true).open(&log_file).unwrap();
        writeln!(f, "额度不足，无法继续").unwrap();
    }
    monitor.poll_once(&mut mgr, after_cd + Duration::seconds(1));
    let alert_tick = monitor.poll_once(&mut mgr, after_cd + Duration::seconds(8));
    assert!(matches!(alert_tick.events.as_slice(), [MonitorEvent::Alert(_)]));
    assert!(matches!(alert_tick.phase, MonitorPhase::NoCandidateAlert { .. }));
}

#[test]
fn test_hot_capture_does_not_stop_running_process_and_auto_quota_tracks() {
    let (_root, cfg, _stopped, cred_store) = setup_sandbox();
    let proc_ctrl = MockProcessController::running(vec![7777, 7778]);

    // 写入新版 agy.onboarding.lastLoginUsername
    fs::write(cfg.appdata_dir.join("credential-user-scope"), "scope-hot-9999").unwrap();
    fs::write(
        cfg.appdata_dir.join("app_storage.json"),
        r#"{"agy.onboarding.lastLoginUsername": "pro.user@example.com"}"#,
    )
    .unwrap();
    fs::create_dir_all(cfg.appdata_dir.join("Network")).unwrap();
    fs::write(cfg.appdata_dir.join("Network").join("Cookies"), "cookie_hot").unwrap();

    let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store).unwrap();
    let captured = mgr
        .capture_current_account("", PlanTier::Unknown, "", None, None, true)
        .unwrap();

    // 热收录不得中断运行中的桌面端进程，且在未获取到真实额度前保持 None（绝不虚构 100%）
    assert_eq!(proc_ctrl.stop_count(), 0);
    assert_eq!(captured.alias, "pro.user");
    assert_eq!(captured.email.as_deref(), Some("pro.user@example.com"));
    assert_eq!(captured.quota.source, QuotaSource::LocalObserved);
    assert_eq!(captured.quota.window_5h_percent, None);
    assert_eq!(captured.quota.window_weekly_percent, None);

    // 向日志写入当前会话内的 429 / RESOURCE_EXHAUSTED 限流信号后，自动探测必须感知限流
    let now_local = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
    let log_content = format!(
        "[2026-01-01 00:00:00] [info] Starting app (v2.35.1)\n\
         [{now}] [info] Starting app (v2.35.1)\n\
         [{now}] [error] rpc error: RESOURCE_EXHAUSTED\n",
        now = now_local
    );
    fs::write(cfg.monitor.logs_dir.join("main.log"), log_content).unwrap();

    let refreshed = mgr.refresh_active_auto_quota(Utc::now()).unwrap();
    assert_eq!(refreshed.quota.source, QuotaSource::LogDetected);
    assert_eq!(refreshed.quota.window_5h_percent, Some(0.0));
    assert!(refreshed.quota.is_rate_limited(Utc::now()));
}

#[test]
fn test_hot_capture_with_exclusively_locked_cookies_never_stops_process() {
    let (_root, cfg, _stopped, cred_store) = setup_sandbox();
    let proc_ctrl = MockProcessController::running(vec![8888, 8889]);
    write_mock_account_files(&cfg.appdata_dir, "scope-lock-1001", "lock1@example.com", "cookie_v1");
    *cred_store.active_entries.lock().unwrap() = vec![StoredCredentialEntry {
        target_name: "gemini:antigravity".to_string(),
        user_name: Some("lock1@example.com".to_string()),
        secret_blob: b"secret_lock_1".to_vec(),
    }];

    let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store.clone()).unwrap();

    // 场景 A：使用 Windows 独占共享模式 (share_mode = 0) 锁死 Network\Cookies，模拟运行中 Antigravity
    let cookies_path = cfg.appdata_dir.join("Network").join("Cookies");
    #[cfg(windows)]
    let locked_handle = {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&cookies_path)
            .unwrap()
    };

    let prof_first = mgr
        .capture_current_account("", PlanTier::AiPro, "", None, None, true)
        .unwrap();
    assert_eq!(proc_ctrl.stop_count(), 0);
    assert_eq!(proc_ctrl.launch_count(), 0);
    let snap_first = cfg.vault_dir.join(&prof_first.snapshot_dir).join("files");
    assert!(snap_first.join("credential-user-scope").is_file());
    assert!(snap_first.join("app_storage.json").is_file());
    assert!(snap_first.join("Local Storage").join("CURRENT").is_file());
    assert!(cfg.vault_dir.join(&prof_first.snapshot_dir).join("win_creds.dpapi").is_file());
    assert!(mgr.verify_profile_snapshot(&prof_first.id).unwrap().ok);

    #[cfg(windows)]
    drop(locked_handle);

    // 场景 B：先在未锁定 Cookies 的状态补全一次快照，再锁定 Cookies 并修改其他文件后执行热更新，应完好沿用旧 Cookies 且零停机
    let prof_full = mgr
        .capture_current_account("", PlanTier::AiPro, "", None, Some(&prof_first.id), true)
        .unwrap();
    let snap_full = cfg.vault_dir.join(&prof_full.snapshot_dir).join("files");
    assert_eq!(
        fs::read_to_string(snap_full.join("Network").join("Cookies")).unwrap(),
        "cookie_v1"
    );

    #[cfg(windows)]
    let locked_handle_2 = {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&cookies_path)
            .unwrap()
    };
    fs::write(
        cfg.appdata_dir.join("Preferences"),
        r#"{"pref": "lock1@example.com", "rev": 2}"#,
    )
    .unwrap();

    let prof_updated = mgr
        .capture_current_account("", PlanTier::AiPro, "", None, Some(&prof_full.id), true)
        .unwrap();
    assert_eq!(proc_ctrl.stop_count(), 0);
    assert_eq!(proc_ctrl.launch_count(), 0);
    assert_eq!(
        fs::read_to_string(snap_full.join("Network").join("Cookies")).unwrap(),
        "cookie_v1"
    );
    assert!(fs::read_to_string(snap_full.join("Preferences"))
        .unwrap()
        .contains("\"rev\": 2"));
    assert!(mgr.verify_profile_snapshot(&prof_updated.id).unwrap().ok);

    #[cfg(windows)]
    drop(locked_handle_2);
}

#[test]
fn test_all_settings_switches_strictly_honored() {
    // 1. hot_capture_without_stopping = false + auto_stop_process = false：进程运行时禁止停机并报错
    {
        let (_root, mut cfg, _stopped, cred_store) = setup_sandbox();
        cfg.hot_capture_without_stopping = false;
        cfg.auto_stop_process = false;
        let proc_ctrl = MockProcessController::running(vec![4321]);
        write_mock_account_files(&cfg.appdata_dir, "scope-sw-1", "sw1@example.com", "cookie_sw1");

        let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store).unwrap();
        let err = mgr
            .capture_current_account("sw1", PlanTier::AiPro, "", None, None, true)
            .unwrap_err();
        assert!(matches!(err, SwitcherError::AntigravityStillRunning(_)));
        assert_eq!(proc_ctrl.stop_count(), 0);
    }

    // 2. hot_capture_without_stopping = false + auto_stop_process = true + auto_restart_after_switch = false：
    //    停机 1 次但不重启，且自动清理残留 lockfile
    {
        let (_root, mut cfg, _stopped, cred_store) = setup_sandbox();
        cfg.hot_capture_without_stopping = false;
        cfg.auto_stop_process = true;
        cfg.auto_restart_after_switch = false;
        let proc_ctrl = MockProcessController::running(vec![4322]);
        write_mock_account_files(&cfg.appdata_dir, "scope-sw-2", "sw2@example.com", "cookie_sw2");
        assert!(cfg.appdata_dir.join("lockfile").exists());

        let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store).unwrap();
        mgr.capture_current_account("sw2", PlanTier::AiPro, "", None, None, true)
            .unwrap();
        assert_eq!(proc_ctrl.stop_count(), 1);
        assert_eq!(proc_ctrl.launch_count(), 0);
        assert!(!cfg.appdata_dir.join("lockfile").exists());
    }

    // 3. auto_backup_before_switch = false：切走或清态时不覆盖回存原账号快照
    {
        let (_root, cfg, proc_ctrl, cred_store) = setup_sandbox();
        write_mock_account_files(&cfg.appdata_dir, "scope-bk-a", "bka@example.com", "cookie_bk_a_v1");
        let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store).unwrap();
        let prof_a = mgr
            .capture_current_account("bka", PlanTier::AiPro, "", None, None, true)
            .unwrap();
        mgr.prepare_fresh_login().unwrap();
        write_mock_account_files(&cfg.appdata_dir, "scope-bk-b", "bkb@example.com", "cookie_bk_b_v1");
        let prof_b = mgr
            .capture_current_account("bkb", PlanTier::AiPro, "", None, None, true)
            .unwrap();

        mgr.switch_to_profile(&prof_a.id).unwrap();
        mgr.config.auto_backup_before_switch = false;
        fs::write(cfg.appdata_dir.join("Network").join("Cookies"), "cookie_bk_a_dirty").unwrap();
        mgr.switch_to_profile(&prof_b.id).unwrap();

        let snap_a_cookie = cfg
            .vault_dir
            .join(&prof_a.snapshot_dir)
            .join("files")
            .join("Network")
            .join("Cookies");
        assert_eq!(fs::read_to_string(snap_a_cookie).unwrap(), "cookie_bk_a_v1");

        // 在 B 状态修改后执行 prepare_fresh_login，同样不得回存覆盖 B 快照
        fs::write(cfg.appdata_dir.join("Network").join("Cookies"), "cookie_bk_b_dirty").unwrap();
        mgr.prepare_fresh_login().unwrap();
        let snap_b_cookie = cfg
            .vault_dir
            .join(&prof_b.snapshot_dir)
            .join("files")
            .join("Network")
            .join("Cookies");
        assert_eq!(fs::read_to_string(snap_b_cookie).unwrap(), "cookie_bk_b_v1");
    }

    // 4. sync_windows_credentials = false：更新快照不丢失已有凭据文件，切号/清态/回滚均不改动系统凭据库
    {
        let (_root, cfg, proc_ctrl, cred_store) = setup_sandbox();
        write_mock_account_files(&cfg.appdata_dir, "scope-cr-a", "cra@example.com", "cookie_cra");
        *cred_store.active_entries.lock().unwrap() = vec![StoredCredentialEntry {
            target_name: "gemini:antigravity".to_string(),
            user_name: Some("cra@example.com".to_string()),
            secret_blob: b"cred_A".to_vec(),
        }];
        let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store.clone()).unwrap();
        let prof_a = mgr
            .capture_current_account("cra", PlanTier::AiPro, "", None, None, true)
            .unwrap();
        assert!(cfg.vault_dir.join(&prof_a.snapshot_dir).join("win_creds.dpapi").is_file());

        mgr.prepare_fresh_login().unwrap();
        write_mock_account_files(&cfg.appdata_dir, "scope-cr-b", "crb@example.com", "cookie_crb");
        *cred_store.active_entries.lock().unwrap() = vec![StoredCredentialEntry {
            target_name: "gemini:antigravity".to_string(),
            user_name: Some("crb@example.com".to_string()),
            secret_blob: b"cred_B".to_vec(),
        }];
        let _prof_b = mgr
            .capture_current_account("crb", PlanTier::AiPro, "", None, None, true)
            .unwrap();

        // 关闭凭据同步后再切换回 A，应当保留外部 cred_B 不被覆盖；同时先回存更新 A 也不丢 A 的 win_creds.dpapi
        mgr.config.sync_windows_credentials = false;
        mgr.switch_to_profile(&prof_a.id).unwrap();
        assert_eq!(cred_store.snapshot_active()[0].secret_blob, b"cred_B".to_vec());
        // 关闭凭据同步时更新 A，A 原本的 win_creds.dpapi 依然保留完好
        let prof_a_re = mgr
            .capture_current_account("", PlanTier::AiPro, "", None, Some(&prof_a.id), true)
            .unwrap();
        assert!(prof_a_re.has_credential_backup);
        assert!(cfg.vault_dir.join(&prof_a_re.snapshot_dir).join("win_creds.dpapi").is_file());
        // 清态与回滚亦不改动 cred_B
        mgr.prepare_fresh_login().unwrap();
        assert_eq!(cred_store.snapshot_active()[0].secret_blob, b"cred_B".to_vec());
        mgr.rollback_last_switch().unwrap();
        assert_eq!(cred_store.snapshot_active()[0].secret_blob, b"cred_B".to_vec());
    }

    // 5. include_partitions 开关控制：false 排除 Partitions，true 包含 Partitions
    {
        let (_root, mut cfg, proc_ctrl, cred_store) = setup_sandbox();
        write_mock_account_files(&cfg.appdata_dir, "scope-pt-1", "pt@example.com", "cookie_pt");
        cfg.include_partitions = false;
        let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl, cred_store).unwrap();
        let prof_no_pt = mgr
            .capture_current_account("nopt", PlanTier::AiPro, "", None, None, true)
            .unwrap();
        assert!(!cfg
            .vault_dir
            .join(&prof_no_pt.snapshot_dir)
            .join("files")
            .join("Partitions")
            .exists());

        mgr.config.include_partitions = true;
        let prof_with_pt = mgr
            .capture_current_account("", PlanTier::AiPro, "", None, Some(&prof_no_pt.id), true)
            .unwrap();
        assert!(cfg
            .vault_dir
            .join(&prof_with_pt.snapshot_dir)
            .join("files")
            .join("Partitions")
            .join("hub-browser-1")
            .join("session.dat")
            .is_file());
    }

    // 6. LogQuotaMonitor 必须严格遵守 auto_stop_process 与 auto_restart_after_switch
    {
        let (_root, mut cfg, _stopped, cred_store) = setup_sandbox();
        cfg.monitor.idle_confirm_secs = 3;
        cfg.monitor.cooldown_after_switch_secs = 5;
        let log_file = cfg.monitor.logs_dir.join("agent.log");
        fs::write(&log_file, "").unwrap();

        let proc_ctrl = MockProcessController::stopped();
        write_mock_account_files(&cfg.appdata_dir, "scope-m-a", "ma@example.com", "cookie_ma");
        let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store).unwrap();
        let prof_a = mgr
            .capture_current_account("ma", PlanTier::AiPro, "", None, None, true)
            .unwrap();
        mgr.prepare_fresh_login().unwrap();
        write_mock_account_files(&cfg.appdata_dir, "scope-m-b", "mb@example.com", "cookie_mb");
        mgr.capture_current_account("mb", PlanTier::AiPro, "", None, None, true)
            .unwrap();
        mgr.switch_to_profile(&prof_a.id).unwrap();

        // 先测 auto_stop_process = false 且进程正在运行：自动值守不能强制关闭进程，必须告警
        *proc_ctrl.pids.lock().unwrap() = vec![6666];
        mgr.config.auto_stop_process = false;
        let launches_before = proc_ctrl.launch_count();

        let t0 = Utc::now();
        let mut mon = LogQuotaMonitor::default();
        mon.start(&cfg.monitor.logs_dir, t0);
        {
            let mut f = OpenOptions::new().append(true).open(&log_file).unwrap();
            writeln!(f, "HTTP 429 RESOURCE_EXHAUSTED").unwrap();
        }
        mon.poll_once(&mut mgr, t0 + Duration::seconds(1));
        let alert_tick = mon.poll_once(&mut mgr, t0 + Duration::seconds(6));
        assert!(matches!(alert_tick.events.as_slice(), [MonitorEvent::Alert(_)]));
        assert_eq!(proc_ctrl.stop_count(), 1); // 仅之前切回 A 时停过 1 次

        // 再测进程已退 & auto_restart_after_switch = false：切号成功但 restarted == false
        *proc_ctrl.pids.lock().unwrap() = vec![];
        mgr.config.auto_restart_after_switch = false;
        {
            let mut f = OpenOptions::new().append(true).open(&log_file).unwrap();
            writeln!(f, "quota exceeded").unwrap();
        }
        mon.poll_once(&mut mgr, t0 + Duration::seconds(7));
        let sw_tick = mon.poll_once(&mut mgr, t0 + Duration::seconds(12));
        assert!(matches!(
            sw_tick.events.as_slice(),
            [MonitorEvent::AutoSwitched { restarted: false, .. }]
        ));
        assert_eq!(proc_ctrl.launch_count(), launches_before);
        assert_eq!(
            fs::read_to_string(cfg.appdata_dir.join("Network").join("Cookies")).unwrap(),
            "cookie_mb"
        );
    }
}

#[test]
fn test_multi_account_quota_refresh_updates_all_and_restores_active_credentials() {
    let (_root, cfg, proc_ctrl, cred_store) = setup_sandbox();
    let mut mgr = AccountManager::new(cfg.clone(), proc_ctrl.clone(), cred_store.clone()).unwrap();

    // 收录 3 个独立账号，每个账号携带各自的 Windows 凭据条目，最终桌面端停留在 Charlie
    write_mock_account_files(&cfg.appdata_dir, "scope-q-1", "alice@example.com", "cookie_a");
    *cred_store.active_entries.lock().unwrap() = vec![StoredCredentialEntry {
        target_name: "gemini:antigravity".to_string(),
        user_name: Some("alice@example.com".to_string()),
        secret_blob: b"tok_alice".to_vec(),
    }];
    let prof_a = mgr
        .capture_current_account("Alice", PlanTier::AiPro, "", None, None, true)
        .unwrap();

    mgr.prepare_fresh_login().unwrap();
    write_mock_account_files(&cfg.appdata_dir, "scope-q-2", "bob@example.com", "cookie_b");
    *cred_store.active_entries.lock().unwrap() = vec![StoredCredentialEntry {
        target_name: "gemini:antigravity".to_string(),
        user_name: Some("bob@example.com".to_string()),
        secret_blob: b"tok_bob".to_vec(),
    }];
    let prof_b = mgr
        .capture_current_account("Bob", PlanTier::AiPro, "", None, None, true)
        .unwrap();

    mgr.prepare_fresh_login().unwrap();
    write_mock_account_files(&cfg.appdata_dir, "scope-q-3", "charlie@example.com", "cookie_c");
    *cred_store.active_entries.lock().unwrap() = vec![StoredCredentialEntry {
        target_name: "gemini:antigravity".to_string(),
        user_name: Some("charlie@example.com".to_string()),
        secret_blob: b"tok_charlie".to_vec(),
    }];
    let prof_c = mgr
        .capture_current_account("Charlie", PlanTier::AiUltra, "", None, None, true)
        .unwrap();

    // 确认初始激活凭据为 Charlie
    assert_eq!(cred_store.snapshot_active()[0].secret_blob, b"tok_charlie".to_vec());

    // 模拟官方 CLI 探针按当前系统凭据对应的账号返回不同额度
    let probe_store = cred_store.clone();
    let mut visited = Vec::new();
    let (updated_cnt, errors) = mgr.refresh_all_profiles_quota_with_probe(
        |_cli_path| {
            let active = probe_store.snapshot_active();
            let user = active
                .first()
                .and_then(|e| e.user_name.clone())
                .unwrap_or_default();
            let pct = match user.as_str() {
                "alice@example.com" => 25.0,
                "bob@example.com" => 60.0,
                "charlie@example.com" => 95.0,
                _ => return Err("未知凭据".to_string()),
            };
            Ok(OfficialCliQuotaProbe {
                quota: QuotaSnapshot {
                    source: QuotaSource::OfficialCli,
                    window_5h_percent: Some(pct),
                    window_weekly_percent: Some(pct),
                    updated_at: Utc::now(),
                    ..Default::default()
                },
                plan_tier: None,
                authenticated_email: Some(user),
            })
        },
        |_cur, _tot, prof| {
            visited.push(prof.alias.clone());
            true
        },
    );

    assert!(errors.is_empty(), "预期零错误，实际: {:?}", errors);
    assert_eq!(updated_cnt, 3);
    assert_eq!(visited.len(), 3);
    // 验证第 1 个直刷当前激活号 Charlie，再依次刷新未激活号 Alice 与 Bob
    assert_eq!(visited[0], "Charlie");

    assert_eq!(
        mgr.find_profile(&prof_a.id).unwrap().quota.window_5h_percent,
        Some(25.0)
    );
    assert_eq!(
        mgr.find_profile(&prof_b.id).unwrap().quota.window_5h_percent,
        Some(60.0)
    );
    assert_eq!(
        mgr.find_profile(&prof_c.id).unwrap().quota.window_5h_percent,
        Some(95.0)
    );

    // 批量轮询结束后，系统当前激活凭据必须 100% 还原为 Charlie，且不得对进程发过关闭请求（除前序 prepare_fresh_login）
    let restored = cred_store.snapshot_active();
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].user_name.as_deref(), Some("charlie@example.com"));
    assert_eq!(restored[0].secret_blob, b"tok_charlie".to_vec());

    // 防串号硬校验 1：模拟刷新 Alice 时官方 CLI 返回了 Charlie 的认证邮箱，必须拦截报错并保留 Alice 原有 25.0% 不被污染
    let mismatch_err = mgr
        .refresh_profile_quota_with_probe(&prof_a.id, |_| {
            Ok(OfficialCliQuotaProbe {
                quota: QuotaSnapshot {
                    source: QuotaSource::OfficialCli,
                    window_5h_percent: Some(99.0),
                    window_weekly_percent: Some(99.0),
                    updated_at: Utc::now(),
                    ..Default::default()
                },
                plan_tier: None,
                authenticated_email: Some("charlie@example.com".to_string()),
            })
        })
        .unwrap_err();
    assert!(mismatch_err.contains("凭据归属不匹配"));
    assert_eq!(
        mgr.find_profile(&prof_a.id).unwrap().quota.window_5h_percent,
        Some(25.0)
    );
    assert_eq!(cred_store.snapshot_active()[0].secret_blob, b"tok_charlie".to_vec());

    // 防串号硬校验 2：当桌面端切换为未收录新号时，match_active_profile 必须返回 None，不得回退为 Charlie
    let untracked_state = CurrentDesktopState {
        scope_id: Some("scope-brand-new-unknown".to_string()),
        email: Some("newbie@example.com".to_string()),
        ..Default::default()
    };
    assert!(mgr.match_active_profile(&untracked_state).is_none());

    // 再测试单号探测非激活号 Alice 即使失败报错，RAII 凭据守卫也必须还原为 Charlie
    let err = mgr
        .refresh_profile_quota_with_probe(&prof_a.id, |_| Err("模拟 CLI 查询超时".to_string()))
        .unwrap_err();
    assert!(err.contains("模拟 CLI 查询超时"));
    let after_err = cred_store.snapshot_active();
    assert_eq!(after_err.len(), 1);
    assert_eq!(after_err[0].user_name.as_deref(), Some("charlie@example.com"));
    assert_eq!(after_err[0].secret_blob, b"tok_charlie".to_vec());
}

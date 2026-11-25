//! Windows 原生 Antigravity 2.0 进程检测、安全关闭与独立拉起模块。
//!
//! 通过 `ProcessController` trait 抽象系统进程操作，确保自动化测试可在完全不触碰
//! 宿主真实 `Antigravity.exe` 的前提下验证所有切换与监控逻辑。

use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

/// Windows 创建独立后台/分离进程标志：使重启的桌面端不依附当前终端生命周期。
#[cfg(windows)]
const CREATE_DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// 进程管理错误类型。
#[derive(Debug, Error)]
pub enum ProcessError {
    /// 底层系统调用或命令执行失败。
    #[error("进程操作失败: {0}")]
    CommandFailed(String),
    /// 可执行文件不存在。
    #[error("找不到 Antigravity 可执行文件: {0}")]
    ExecutableNotFound(String),
    /// 关闭进程超时。
    #[error("等待 Antigravity 进程退出超时（剩余 PID: {0:?}）")]
    StopTimeout(Vec<u32>),
}

/// 进程控制抽象接口（真实环境与测试沙盒共用）。
pub trait ProcessController: Send + Sync {
    /// 列举当前正在运行的 Antigravity 主程序进程 PID 列表。
    fn list_antigravity_pids(&self, exe_path: &Path) -> Result<Vec<u32>, ProcessError>;

    /// 检查 `lockfile` 是否存在。
    fn is_lockfile_present(&self, appdata_dir: &Path) -> bool {
        appdata_dir.join("lockfile").exists()
    }

    /// 关闭 Antigravity 进程：优先请求优雅退出，超时后再按配置决定是否强制结束。
    fn stop_antigravity(
        &self,
        exe_path: &Path,
        timeout: Duration,
        force_after_timeout: bool,
    ) -> Result<(), ProcessError>;

    /// 独立启动 Antigravity 2.0 桌面端。
    fn launch_antigravity(&self, exe_path: &Path) -> Result<(), ProcessError>;
}

/// 基于 Windows Toolhelp32 API 的真实进程控制器。
#[derive(Debug, Default, Clone)]
pub struct WindowsProcessController;

impl WindowsProcessController {
    /// 提取目标可执行文件名（默认回退为 `Antigravity.exe`）。
    fn target_image_name(exe_path: &Path) -> String {
        exe_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("Antigravity.exe")
            .to_string()
    }
}

impl ProcessController for WindowsProcessController {
    fn list_antigravity_pids(&self, exe_path: &Path) -> Result<Vec<u32>, ProcessError> {
        let image_name = Self::target_image_name(exe_path);
        enumerate_pids_by_image_name(&image_name)
    }

    fn stop_antigravity(
        &self,
        exe_path: &Path,
        timeout: Duration,
        force_after_timeout: bool,
    ) -> Result<(), ProcessError> {
        let pids = self.list_antigravity_pids(exe_path)?;
        if pids.is_empty() {
            return Ok(());
        }

        let image_name = Self::target_image_name(exe_path);
        // 托盘后台驻留模式下常规关闭往往不退出，开启强杀兜底时缩短优雅等待至 1.2 秒
        let grace_wait = if force_after_timeout {
            timeout.min(Duration::from_millis(1200))
        } else {
            timeout
        };

        // 第一步：不带 /F 参数执行 taskkill，发送优雅关闭请求
        let mut cmd = Command::new("taskkill");
        cmd.args(["/IM", &image_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.status();

        let deadline = Instant::now() + grace_wait;
        loop {
            let remaining = self.list_antigravity_pids(exe_path)?;
            if remaining.is_empty() {
                thread::sleep(Duration::from_millis(150));
                return Ok(());
            }
            if Instant::now() >= deadline {
                if force_after_timeout {
                    // 先使用 Win32 TerminateProcess 终止残留桌面端进程，以及同安装目录下的子进程（不误杀其他工具同名进程）
                    #[cfg(windows)]
                    {
                        terminate_pids_win32(&remaining);
                        if let Some(install_root) = exe_path.parent() {
                            terminate_processes_under_dir_win32(install_root);
                        }
                    }

                    // 再通过 taskkill /F /T 确保整个子进程树彻底退出
                    let mut force_cmd = Command::new("taskkill");
                    force_cmd
                        .args(["/F", "/T", "/IM", &image_name])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null());
                    #[cfg(windows)]
                    force_cmd.creation_flags(CREATE_NO_WINDOW);
                    let _ = force_cmd.status();

                    let kill_deadline = Instant::now() + Duration::from_millis(2500);
                    loop {
                        let left = self.list_antigravity_pids(exe_path)?;
                        if left.is_empty() {
                            // 预留短暂窗口等待 Windows 内核彻底释放 SQLite/LevelDB 文件句柄
                            thread::sleep(Duration::from_millis(150));
                            return Ok(());
                        }
                        if Instant::now() >= kill_deadline {
                            return Err(ProcessError::StopTimeout(left));
                        }
                        #[cfg(windows)]
                        terminate_pids_win32(&left);
                        thread::sleep(Duration::from_millis(100));
                    }
                }
                return Err(ProcessError::StopTimeout(remaining));
            }
            thread::sleep(Duration::from_millis(120));
        }
    }

    fn launch_antigravity(&self, exe_path: &Path) -> Result<(), ProcessError> {
        if !exe_path.is_file() {
            return Err(ProcessError::ExecutableNotFound(
                exe_path.display().to_string(),
            ));
        }

        let mut cmd = Command::new(exe_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);

        cmd.spawn()
            .map_err(|e| ProcessError::CommandFailed(format!("启动失败: {}", e)))?;
        Ok(())
    }
}

/// 使用 Win32 Toolhelp32 快照按进程映像名枚举 PID（不依赖外部命令行工具，零子进程闪烁）。
#[cfg(windows)]
fn enumerate_pids_by_image_name(image_name: &str) -> Result<Vec<u32>, ProcessError> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(ProcessError::CommandFailed(
                "CreateToolhelp32Snapshot 创建进程快照失败".to_string(),
            ));
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut pids = Vec::new();

        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_str = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if exe_str.eq_ignore_ascii_case(image_name) {
                    pids.push(entry.th32ProcessID);
                }
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snapshot);
        Ok(pids)
    }
}

/// 通过 Win32 `TerminateProcess` 强制结束指定 PID 集合，避免托盘后台驻留阻止退出。
#[cfg(windows)]
fn terminate_pids_win32(pids: &[u32]) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    for &pid in pids {
        if pid == 0 {
            continue;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !handle.is_null() {
                let _ = TerminateProcess(handle, 1);
                CloseHandle(handle);
            }
        }
    }
}

/// 按安装根目录精确筛选并强制终止位于 `install_root` 下的所有子进程（如专属 `language_server`），
/// 避免按映像名无差别误杀其他工具的同名后台进程。
#[cfg(windows)]
fn terminate_processes_under_dir_win32(install_root: &Path) {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
    };

    let Ok(canonical_root) = fs_canonical_or_clean(install_root) else {
        return;
    };
    let current_pid = std::process::id();

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                if pid != 0 && pid != current_pid {
                    let handle = OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                        0,
                        pid,
                    );
                    if !handle.is_null() {
                        let mut buf = [0u16; 1024];
                        let mut len = buf.len() as u32;
                        if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) != 0 {
                            let img_path = String::from_utf16_lossy(&buf[..len as usize]);
                            if let Ok(canon_img) = fs_canonical_or_clean(Path::new(&img_path)) {
                                if canon_img.starts_with(&canonical_root) {
                                    let _ = TerminateProcess(handle, 1);
                                }
                            }
                        }
                        CloseHandle(handle);
                    }
                }
                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }
}

/// 规范化 Windows 路径并统一转为小写，用于精确前缀比对。
#[cfg(windows)]
fn fs_canonical_or_clean(path: &Path) -> Result<String, ()> {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = resolved.to_string_lossy().to_ascii_lowercase();
    let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s).trim_end_matches('\\');
    if trimmed.is_empty() {
        Err(())
    } else {
        Ok(format!("{}\\", trimmed))
    }
}

#[cfg(not(windows))]
fn enumerate_pids_by_image_name(_image_name: &str) -> Result<Vec<u32>, ProcessError> {
    Ok(Vec::new())
}

/// 供单元测试与集成测试使用的内存 Mock 进程控制器。
pub mod mock {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// 模拟 Antigravity 进程运行状态与调用计数。
    #[derive(Debug, Default, Clone)]
    pub struct MockProcessController {
        /// 当前模拟 PID 列表。
        pub pids: Arc<Mutex<Vec<u32>>>,
        /// 记录调用 `stop_antigravity` 的次数。
        pub stop_calls: Arc<Mutex<usize>>,
        /// 记录调用 `launch_antigravity` 的次数。
        pub launch_calls: Arc<Mutex<usize>>,
        /// 是否强制模拟关闭失败。
        pub fail_stop: Arc<Mutex<bool>>,
    }

    impl MockProcessController {
        /// 创建一个初始处于已停止状态的 Mock 控制器。
        pub fn stopped() -> Self {
            Self::default()
        }

        /// 创建一个初始处于运行状态的 Mock 控制器。
        pub fn running(pids: Vec<u32>) -> Self {
            Self {
                pids: Arc::new(Mutex::new(pids)),
                ..Default::default()
            }
        }

        /// 读取累计启动次数。
        pub fn launch_count(&self) -> usize {
            *self.launch_calls.lock().unwrap()
        }

        /// 读取累计停止次数。
        pub fn stop_count(&self) -> usize {
            *self.stop_calls.lock().unwrap()
        }
    }

    impl ProcessController for MockProcessController {
        fn list_antigravity_pids(&self, _exe_path: &Path) -> Result<Vec<u32>, ProcessError> {
            Ok(self.pids.lock().unwrap().clone())
        }

        fn stop_antigravity(
            &self,
            _exe_path: &Path,
            _timeout: Duration,
            _force_after_timeout: bool,
        ) -> Result<(), ProcessError> {
            *self.stop_calls.lock().unwrap() += 1;
            if *self.fail_stop.lock().unwrap() {
                return Err(ProcessError::StopTimeout(
                    self.pids.lock().unwrap().clone(),
                ));
            }
            self.pids.lock().unwrap().clear();
            Ok(())
        }

        fn launch_antigravity(&self, _exe_path: &Path) -> Result<(), ProcessError> {
            *self.launch_calls.lock().unwrap() += 1;
            *self.pids.lock().unwrap() = vec![4242];
            Ok(())
        }
    }
}

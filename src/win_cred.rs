//! Windows Credential Manager 作用域凭据同步与 DPAPI 加密模块。
//!
//! 安全保障：
//! 1. 严格通过目标名称前缀白名单过滤，仅读写 Antigravity / Gemini 作用域通用凭据，绝不触碰系统其他凭据。
//! 2. 导出到账号快照目录的凭据一律使用当前用户的 Windows DPAPI (`CryptProtectData`) 加密，绝不明文落盘。

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;

/// 允许同步的 Windows 通用凭据目标名称前缀白名单（忽略大小写）。
const CRED_TARGET_PREFIX_WHITELIST: &[&str] = &[
    "gemini:antigravity",
    "antigravity-",
    "antigravity:",
    "antigravity/",
    "Antigravity",
];

/// 凭据同步与加解密错误类型。
#[derive(Debug, Error)]
pub enum CredError {
    /// 文件系统读写失败。
    #[error("凭据备份文件读写失败: {0}")]
    Io(#[from] std::io::Error),
    /// JSON 解析或序列化失败。
    #[error("凭据载荷解析失败: {0}")]
    Json(#[from] serde_json::Error),
    /// Win32 API 或 DPAPI 调用失败。
    #[error("Windows 凭据/加密接口错误: {0}")]
    Win32(String),
}

/// 单条受白名单保护的 Windows 通用凭据记录。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredCredentialEntry {
    /// 凭据目标名（如 `gemini:antigravity` 或 `antigravity-<scope>`）。
    pub target_name: String,
    /// 可选用户名字段。
    pub user_name: Option<String>,
    /// 原始凭据字节内容（仅在内存与 DPAPI 密文内流转，绝不明文落盘）。
    pub secret_blob: Vec<u8>,
}

/// DPAPI 加密前后的凭据包容器。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct EncryptedCredentialBundle {
    /// 格式版本。
    schema_version: u32,
    /// 关联的账号作用域提示。
    scope_hint: Option<String>,
    /// 匹配到的凭据条目集合。
    entries: Vec<StoredCredentialEntry>,
}

/// 判断某个 Windows 凭据目标名是否属于 Antigravity 白名单范围。
pub fn is_antigravity_credential_target(target_name: &str) -> bool {
    let lower = target_name.trim().to_ascii_lowercase();
    CRED_TARGET_PREFIX_WHITELIST
        .iter()
        .any(|prefix| lower.starts_with(&prefix.to_ascii_lowercase()))
}

/// 凭据存储抽象接口，支持真实 Windows 凭据库与沙盒内存 Mock。
pub trait CredentialStore: Send + Sync {
    /// 导出与 Antigravity 相关的当前用户凭据，经 DPAPI 加密后写入 `out_file`。
    /// 返回导出的凭据条目数量。
    fn export_scoped_credentials(
        &self,
        scope_hint: Option<&str>,
        out_file: &Path,
    ) -> Result<usize, CredError>;

    /// 从 DPAPI 加密文件解密并还原写回 Windows 凭据库。
    /// 返回恢复的凭据条目数量。
    fn import_scoped_credentials(&self, in_file: &Path) -> Result<usize, CredError>;

    /// 清理当前用户凭据库中属于 Antigravity 白名单的登录凭据（用于“录入新号”清态）。
    fn clear_scoped_credentials(&self) -> Result<usize, CredError>;
}

/// 真实的 Windows 凭据管理器 + DPAPI 加密实现。
#[derive(Debug, Default, Clone)]
pub struct WindowsCredentialStore;

impl CredentialStore for WindowsCredentialStore {
    fn export_scoped_credentials(
        &self,
        scope_hint: Option<&str>,
        out_file: &Path,
    ) -> Result<usize, CredError> {
        let entries = enumerate_antigravity_credentials()?;
        let count = entries.len();
        let bundle = EncryptedCredentialBundle {
            schema_version: 1,
            scope_hint: scope_hint.map(str::to_string),
            entries,
        };
        let plain = serde_json::to_vec(&bundle)?;
        let cipher = dpapi_protect(&plain)?;
        if let Some(parent) = out_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = out_file.with_extension("dpapi.tmp");
        fs::write(&tmp, cipher)?;
        if out_file.exists() {
            let _ = fs::remove_file(out_file);
        }
        fs::rename(tmp, out_file)?;
        Ok(count)
    }

    fn import_scoped_credentials(&self, in_file: &Path) -> Result<usize, CredError> {
        if !in_file.exists() {
            return Ok(0);
        }
        let cipher = fs::read(in_file)?;
        let plain = dpapi_unprotect(&cipher)?;
        let bundle: EncryptedCredentialBundle = serde_json::from_slice(&plain)?;
        let mut written = 0usize;
        for entry in &bundle.entries {
            if is_antigravity_credential_target(&entry.target_name) {
                write_generic_credential(entry)?;
                written += 1;
            }
        }
        Ok(written)
    }

    fn clear_scoped_credentials(&self) -> Result<usize, CredError> {
        let entries = enumerate_antigravity_credentials()?;
        let mut removed = 0usize;
        for entry in entries {
            if is_antigravity_credential_target(&entry.target_name)
                && delete_generic_credential(&entry.target_name)?
            {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// 将字符串转换为以空字符结尾的 UTF-16 宽字符缓冲区。
#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// 从以空字符结尾的 UTF-16 指针安全读取 Rust 字符串。
#[cfg(windows)]
unsafe fn from_pwstr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice)
}

/// 枚举当前 Windows 登录用户下符合 Antigravity 白名单的通用凭据。
#[cfg(windows)]
fn enumerate_antigravity_credentials() -> Result<Vec<StoredCredentialEntry>, CredError> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{
        CredEnumerateW, CredFree, CREDENTIALW, CRED_TYPE_GENERIC,
    };

    unsafe {
        let mut count: u32 = 0;
        let mut creds_ptr: *mut *mut CREDENTIALW = std::ptr::null_mut();
        // 使用 null 枚举当前用户通用凭据，并在 Rust 侧严格按前缀白名单过滤
        let ok = CredEnumerateW(std::ptr::null(), 0, &mut count, &mut creds_ptr);
        if ok == 0 {
            let err = GetLastError();
            if err == ERROR_NOT_FOUND {
                return Ok(Vec::new());
            }
            return Err(CredError::Win32(format!("CredEnumerateW 失败 (错误码: {})", err)));
        }

        let mut results = Vec::new();
        if !creds_ptr.is_null() && count > 0 {
            let slice = std::slice::from_raw_parts(creds_ptr, count as usize);
            for &cred_ptr in slice {
                if cred_ptr.is_null() {
                    continue;
                }
                let cred = &*cred_ptr;
                if cred.Type != CRED_TYPE_GENERIC {
                    continue;
                }
                let target_name = from_pwstr(cred.TargetName);
                if !is_antigravity_credential_target(&target_name) {
                    continue;
                }
                let user_name_raw = from_pwstr(cred.UserName);
                let user_name = if user_name_raw.is_empty() {
                    None
                } else {
                    Some(user_name_raw)
                };
                let secret_blob =
                    if !cred.CredentialBlob.is_null() && cred.CredentialBlobSize > 0 {
                        std::slice::from_raw_parts(
                            cred.CredentialBlob,
                            cred.CredentialBlobSize as usize,
                        )
                        .to_vec()
                    } else {
                        Vec::new()
                    };
                results.push(StoredCredentialEntry {
                    target_name,
                    user_name,
                    secret_blob,
                });
            }
        }

        if !creds_ptr.is_null() {
            CredFree(creds_ptr as *const core::ffi::c_void);
        }
        Ok(results)
    }
}

#[cfg(not(windows))]
fn enumerate_antigravity_credentials() -> Result<Vec<StoredCredentialEntry>, CredError> {
    Ok(Vec::new())
}

/// 写入或覆盖一条 Windows 通用凭据（当前登录用户作用域）。
#[cfg(windows)]
fn write_generic_credential(entry: &StoredCredentialEntry) -> Result<(), CredError> {
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Security::Credentials::{
        CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
    };

    let mut target_wide = to_wide_null(&entry.target_name);
    let mut user_wide = entry.user_name.as_deref().map(to_wide_null);
    let mut blob = entry.secret_blob.clone();

    unsafe {
        let mut cred: CREDENTIALW = std::mem::zeroed();
        cred.Type = CRED_TYPE_GENERIC;
        cred.TargetName = target_wide.as_mut_ptr();
        cred.CredentialBlobSize = blob.len() as u32;
        cred.CredentialBlob = if blob.is_empty() {
            std::ptr::null_mut()
        } else {
            blob.as_mut_ptr()
        };
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
        cred.UserName = match user_wide.as_mut() {
            Some(v) => v.as_mut_ptr(),
            None => std::ptr::null_mut(),
        };

        if CredWriteW(&cred, 0) == 0 {
            let err = GetLastError();
            return Err(CredError::Win32(format!(
                "CredWriteW 写入 {} 失败 (错误码: {})",
                entry.target_name, err
            )));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn write_generic_credential(_entry: &StoredCredentialEntry) -> Result<(), CredError> {
    Ok(())
}

/// 删除一条指定的 Windows 通用凭据。
#[cfg(windows)]
fn delete_generic_credential(target_name: &str) -> Result<bool, CredError> {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_NOT_FOUND};
    use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};

    let target_wide = to_wide_null(target_name);
    unsafe {
        if CredDeleteW(target_wide.as_ptr(), CRED_TYPE_GENERIC, 0) == 0 {
            let err = GetLastError();
            if err == ERROR_NOT_FOUND {
                return Ok(false);
            }
            return Err(CredError::Win32(format!(
                "CredDeleteW 删除 {} 失败 (错误码: {})",
                target_name, err
            )));
        }
    }
    Ok(true)
}

#[cfg(not(windows))]
fn delete_generic_credential(_target_name: &str) -> Result<bool, CredError> {
    Ok(false)
}

/// 使用当前 Windows 用户的 DPAPI (`CryptProtectData`) 加密敏感字节数据。
#[cfg(windows)]
pub fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, CredError> {
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut in_buf = plain.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: in_buf.len() as u32,
        pbData: if in_buf.is_empty() {
            std::ptr::null_mut()
        } else {
            in_buf.as_mut_ptr()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let desc = to_wide_null("agy-switcher-vault-credential");

    unsafe {
        let ok = CryptProtectData(
            &in_blob,
            desc.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        if ok == 0 {
            let err = GetLastError();
            return Err(CredError::Win32(format!(
                "DPAPI CryptProtectData 加密失败 (错误码: {})",
                err
            )));
        }

        let result = if !out_blob.pbData.is_null() && out_blob.cbData > 0 {
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
        } else {
            Vec::new()
        };

        if !out_blob.pbData.is_null() {
            LocalFree(out_blob.pbData as *mut core::ffi::c_void);
        }
        Ok(result)
    }
}

/// 使用当前 Windows 用户的 DPAPI (`CryptUnprotectData`) 解密敏感字节数据。
#[cfg(windows)]
pub fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>, CredError> {
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut in_buf = cipher.to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: in_buf.len() as u32,
        pbData: if in_buf.is_empty() {
            std::ptr::null_mut()
        } else {
            in_buf.as_mut_ptr()
        },
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    unsafe {
        let ok = CryptUnprotectData(
            &in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        );
        if ok == 0 {
            let err = GetLastError();
            return Err(CredError::Win32(format!(
                "DPAPI CryptUnprotectData 解密失败 (错误码: {})",
                err
            )));
        }

        let result = if !out_blob.pbData.is_null() && out_blob.cbData > 0 {
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
        } else {
            Vec::new()
        };

        if !out_blob.pbData.is_null() {
            LocalFree(out_blob.pbData as *mut core::ffi::c_void);
        }
        Ok(result)
    }
}

#[cfg(not(windows))]
pub fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, CredError> {
    Ok(plain.to_vec())
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>, CredError> {
    Ok(cipher.to_vec())
}

/// 供单元测试与沙盒演练使用的内存级 Mock 凭据存储（不读写真实 Windows 凭据库）。
pub mod mock {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// 内存 Mock 凭据仓库。
    #[derive(Debug, Default, Clone)]
    pub struct MemoryCredentialStore {
        /// 模拟当前系统内激活的凭据列表。
        pub active_entries: Arc<Mutex<Vec<StoredCredentialEntry>>>,
    }

    impl MemoryCredentialStore {
        /// 用预设凭据条目创建内存仓库。
        pub fn with_entries(entries: Vec<StoredCredentialEntry>) -> Self {
            Self {
                active_entries: Arc::new(Mutex::new(entries)),
            }
        }

        /// 读取当前模拟系统内的凭据条目。
        pub fn snapshot_active(&self) -> Vec<StoredCredentialEntry> {
            self.active_entries.lock().unwrap().clone()
        }
    }

    impl CredentialStore for MemoryCredentialStore {
        fn export_scoped_credentials(
            &self,
            scope_hint: Option<&str>,
            out_file: &Path,
        ) -> Result<usize, CredError> {
            let entries: Vec<StoredCredentialEntry> = self
                .active_entries
                .lock()
                .unwrap()
                .iter()
                .filter(|e| is_antigravity_credential_target(&e.target_name))
                .cloned()
                .collect();
            let count = entries.len();
            let bundle = EncryptedCredentialBundle {
                schema_version: 1,
                scope_hint: scope_hint.map(str::to_string),
                entries,
            };
            let plain = serde_json::to_vec(&bundle)?;
            let cipher = dpapi_protect(&plain)?;
            if let Some(parent) = out_file.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(out_file, cipher)?;
            Ok(count)
        }

        fn import_scoped_credentials(&self, in_file: &Path) -> Result<usize, CredError> {
            if !in_file.exists() {
                return Ok(0);
            }
            let cipher = fs::read(in_file)?;
            let plain = dpapi_unprotect(&cipher)?;
            let bundle: EncryptedCredentialBundle = serde_json::from_slice(&plain)?;
            let mut guard = self.active_entries.lock().unwrap();
            let mut count = 0usize;
            for entry in bundle.entries {
                if !is_antigravity_credential_target(&entry.target_name) {
                    continue;
                }
                if let Some(existing) = guard
                    .iter_mut()
                    .find(|item| item.target_name == entry.target_name)
                {
                    *existing = entry;
                } else {
                    guard.push(entry);
                }
                count += 1;
            }
            Ok(count)
        }

        fn clear_scoped_credentials(&self) -> Result<usize, CredError> {
            let mut guard = self.active_entries.lock().unwrap();
            let before = guard.len();
            guard.retain(|e| !is_antigravity_credential_target(&e.target_name));
            Ok(before - guard.len())
        }
    }
}

/// 跨进程 Windows 命名互斥锁 RAII 封装，防止多开界面或 CLI 并发操作 Windows 凭据管理器导致账号凭据踩踏串号。
#[cfg(windows)]
pub struct SystemCredentialMutex {
    handle: windows_sys::Win32::Foundation::HANDLE,
    acquired: bool,
}

#[cfg(windows)]
impl SystemCredentialMutex {
    /// 获取全局跨进程凭据操作锁（作用域结束自动释放）。
    pub fn lock_global() -> Self {
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::{
            CreateMutexW, WaitForSingleObject, INFINITE,
        };
        // Win32 WAIT_ABANDONED (0x00000080)：前一个持有进程异常退出但当前进程已安全接管锁。
        const WAIT_ABANDONED_STATUS: u32 = 0x0000_0080;

        let name_wide = to_wide_null("Local\\Apsis_Credential_Sync_Mutex");
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 0, name_wide.as_ptr());
            if handle.is_null() {
                return Self {
                    handle: std::ptr::null_mut(),
                    acquired: false,
                };
            }
            let wait_res = WaitForSingleObject(handle, INFINITE);
            let acquired = wait_res == WAIT_OBJECT_0 || wait_res == WAIT_ABANDONED_STATUS;
            Self { handle, acquired }
        }
    }
}

#[cfg(windows)]
impl Drop for SystemCredentialMutex {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::ReleaseMutex;

        unsafe {
            if !self.handle.is_null() {
                if self.acquired {
                    let _ = ReleaseMutex(self.handle);
                }
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// 非 Windows 平台占位跨进程互斥锁。
#[cfg(not(windows))]
pub struct SystemCredentialMutex;

#[cfg(not(windows))]
impl SystemCredentialMutex {
    /// 获取全局凭据锁（非 Windows 平台空实现）。
    pub fn lock_global() -> Self {
        Self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credential_target_whitelist_rejects_unrelated_apps() {
        assert!(is_antigravity_credential_target("gemini:antigravity"));
        assert!(is_antigravity_credential_target("antigravity-user123"));
        assert!(is_antigravity_credential_target("Antigravity/OAuth"));
        assert!(!is_antigravity_credential_target("github:token"));
        assert!(!is_antigravity_credential_target("WindowsLive:target=virtualapp/didlogical"));
    }

    #[test]
    fn test_dpapi_roundtrip_encrypts_and_restores_bytes() {
        let plain = b"{\"secret\":\"antigravity-test-payload\"}";
        let cipher = dpapi_protect(plain).expect("本机 DPAPI 加密应当成功");
        assert_ne!(cipher.as_slice(), plain);
        let recovered = dpapi_unprotect(&cipher).expect("本机 DPAPI 解密应当成功");
        assert_eq!(recovered.as_slice(), plain);
    }
}

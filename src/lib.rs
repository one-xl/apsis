//! Antigravity 2.0 原生账号切换、零风险额度查询与日志监控自动切号核心库。
//!
//! 设计原则：
//! 1. 严格零反代、零流量劫持、零未公开接口网络请求。
//! 2. 仅通过本地认证文件白名单与 Windows 作用域凭据实现原子切换。
//! 3. 所有本地凭据备份均经过当前用户的 Windows DPAPI 加密，绝不明文落盘。

pub mod config;
pub mod local_reader;
pub mod model;
pub mod monitor;
pub mod switcher;
pub mod ui;
pub mod win_cred;
pub mod win_process;

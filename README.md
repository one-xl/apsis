# Apsis — Google Antigravity 2.0 原生桌面端账号切换与自动值守工具

**Apsis** 是专为 **Google Antigravity 2.0 独立桌面端** 打造的纯 Rust 原生 Windows 工具（零反代、零外部 DLL 依赖、单文件便携开箱即用）。

---

## 核心特性

1. **单文件绿色便携 · 打开即用**
   - 直接在 [GitHub Releases](https://github.com/one-xl/apsis/releases) 下载 `Apsis.exe`（仅调用 Windows 10/11 系统原生 DLL，零外部运行库依赖）。
   - 首页集成 **「一键配置」**：若本机尚未安装官方 `agy-cli`，启动或点击按钮即从 Google 官方源（`antigravity.google/cli/install.ps1`）无窗口静默安装、校验 SHA-512 并完成绑定。
2. **无感热收录 & 毫秒级文件层原子切号**
   - 收录账号优先采用 Windows 共享读模式（`FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`）与独占锁智能容错，不关闭正在运行的 Antigravity 桌面端即可备份快照。
   - **严格隔离保护**：仅操作 `%APPDATA%\Antigravity\` 下的白名单认证项与作用域凭据，绝不触碰聊天记录、知识库或编辑器个人配置。
3. **全账号后台无感实时配额看板**
   - 基于 RAII 凭据守卫（`CredentialRestoreGuard`）与官方无交互查询命令（`agy -p "/usage" --output-format json`），无需切换当前桌面端登录态即可自动轮询所有已收录账号，实时展示 `Gemini Models` 与 `Claude & GPT` 两个模型池的 5 小时/周配额百分比与重置倒计时，并在轮询结束或异常时 100% 自动还原桌面端原有激活凭据。
   - 同时支持系统剪贴板 `/usage` 文本自动同步与本地 429 日志限流感知。
4. **单开关全自动日志值守**
   - 一键开启后持续尾随本地 Antigravity 日志增量；确认命中额度不足且当前任务已停止后，自动清理托盘驻留进程及残留 `lockfile`，按综合可用率切换至最优备选账号并重启桌面端。

---

## 安全与零反代承诺

- **零第三方网络/代理依赖**：`Cargo.toml` 严禁引入任何 HTTP 客户端或本地反代依赖（集成测试 `test_cargo_toml_has_zero_http_or_proxy_dependencies` 自动门禁校验）。
- **Windows DPAPI 本地用户绑定加密**：导出的 Windows 凭据管理器条目使用当前用户的 Windows DPAPI（`CryptProtectData`）加密为 `win_creds.dpapi`，绝不明文落盘。
- **SHA-256 快照完整性与一键回滚**：每次切号前逐文件核对快照 SHA-256，并在操作前自动创建 `.rollback/<timestamp>/` 回滚点，任何一步异常自动回滚恢复。
- **隐私脱敏**：所有用户配置、账号快照均存放于运行机器本地 `%LOCALAPPDATA%\agy-switcher\` 目录，不会上传或写入代码仓库。

---

## 快速开始

### 方式一：直接下载开箱即用（推荐）
1. 前往本仓库 **Releases** 页面下载 `Apsis.exe`（图形界面主程序）及可选的 `apsis-cli.exe`。
2. 双击 `Apsis.exe` 启动（若首次使用，Apsis 会自动后台安装官方 `agy-cli` 并收录桌面端当前登录账号，如 `alice@example.com`）。
3. 点击 **「登录新账号」**，在新重启的 Antigravity 窗口登录第 2 个账号，Apsis 会自动感知并录入快照，随后即可在所有账号间无感实时监控与一键切换。

### 方式二：从源码编译构建（Windows）
```powershell
git clone https://github.com/one-xl/apsis.git
cd apsis
cargo test
cargo build --release
```

---

## CLI 命令行参考 (`apsis-cli.exe`)

```powershell
# 自动从官方安装或校验 agy-cli 并写入本地配置
apsis-cli.exe setup

# 查看当前本机桌面端登录与进程状态
apsis-cli.exe status

# 免登录实时刷新全部已收录账号的官方配额（或传入别名刷新单个账号）
apsis-cli.exe refresh-quota
apsis-cli.exe refresh-quota "主力账号"

# 列出已收录账号与实时倒计时
apsis-cli.exe list

# 无感收录当前已登录账号
apsis-cli.exe snapshot "主力账号" --tier pro

# 校验快照 SHA-256 完整性 / 一键切号 / 一键回滚
apsis-cli.exe verify "主力账号"
apsis-cli.exe switch "备用账号"
apsis-cli.exe rollback

# 启动只读日志自动值守（支持 --once 单次轮询 / --dry-run 演练模式 / --quiet-secs N）
apsis-cli.exe monitor
```

---

## 开源协议

基于 [MIT License](LICENSE) 开源发布。

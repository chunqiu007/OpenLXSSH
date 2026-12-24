# OpenLXSSH — 工程状态

更新于 2026-12-24（Asia/Shanghai）。本文件记录 `main` 分支当前工程基线、验证结果与已知限制。**2.0.4 及以前的历史阶段工程日志与报告已完整归档于 Git 标签 `v2.0.4`（`ac8b967`）及提交 `084b043`**。

## 2026-12-24　2.6.0 发布验证与 SSH 断线恢复

- `223b54e` 加入原连接短时等待、同标签自动重连和可选远端 tmux 续接。数据库 v7 将已有主机设为普通自动重连，保留保活参数及凭据授权。2.5.x 不能读取 v7 数据库。参见[用户指南](docs/user-guide.md#断线与恢复)和[技术决策](docs/adr/20261224-ssh-recovery.md)。
- 本机为 macOS 27.3（26C62）和 Apple Silicon。应用使用 Xcode 26.3 与 macOS 26.2 SDK，最低部署目标 26.0。`5552bea` 调整本地静态库构建路径，重新核对锁定源码、编译器和 SDK 哈希，145 个头文件和 7 份许可证及声明与原构建一致。
- 应用测试 477 项通过，无失败或跳过。12 项重连和手动模式专项各连续 3 次通过。包测试 462 项通过（Core 84、Trust 59、Security 51、Transport 14、Files 254）。Files 另以 Release 和警告视为错误的配置通过，排除依赖外部环境的 `ScopedTrialLiveTests`。独立 C 短写测试在默认工具链下通过 UBSan，在 Command Line Tools 的 Clang 21 下通过 ASan 和 UBSan。Xcode 26.3 自带的 ASan 运行时在该系统上卡在进程初始化，未用它报告通过。
- 隔离回环 SSH 服务和真实 libssh2 握手下，旧版可复现瞬时错误导致 `-43` / `-7` 和 13 秒暂停读取时的写入超时。新版 23 种场景通过，含临时不可达、短写、主动取消、超时、TCP FIN/RST 和带尾部数据的服务器退出。检查到 23 次原生会话释放成功，桥接层分配清单清空。正常与快速退出等 5 种路径另各重复 12 次通过。
- 用应用层会话控制器、临时 SQLite 和信任库、合成认证材料以及本地 SSH 服务验证普通重连、tmux 续接、缺少 tmux、拒绝执行和原会话消失。强制重置 TCP 后暂停监听 2.25 秒，首次重连失败，第二次重连在原标签接回同一个 tmux 进程，PID、工作目录和内存变量保持一致。服务端使用隔离 PTY 和 tmux 3.8a，未连接用户 VPN、生产主机、JumpServer 或实际容器。没有在第二台 Mac 上测试升级。
- 精简 DMG 已只读挂载并验证签名、架构、系统依赖、版本与文件一致性。未包含调试符号、开发者主目录路径、测试服务或本地 tmux。验证记录保存在 `DerivedData/VPNRecoveryQA/` 与 `DerivedData/Publish-2.6.0/`。

## 2026-12-16　2.5.4 发布验证与 macOS 27.3 窗口适配

- 本机为 macOS 27.3（26C62）、Apple Silicon，使用 Xcode 26.3 / macOS 26.2 SDK，最低部署目标仍为 26.0。普通标题栏的系统按钮中心距顶部 16 点，旧实现异步改成 24 点，容易和系统重排冲突。现在由 AppKit 统一工具栏布局按钮，内容只读几何信息，三个窗口尺寸同时检查即时位置与稳定后位置。
- 拖动 SSH 标签、分屏窗格标题和自有面板手柄分别执行排序、交换窗格、单独移动面板。面板仍是原生 Sheet，保留嵌套提示与关闭审查。保险箱改用原生双击操作，SFTP 改为逐行拖放、整批校验。启动只由主视图发起首次读取，关闭窗口时取消配置订阅。
- 应用层 466 项全量测试通过。隔离窗口测试覆盖标题栏、标签顺序与边缘滚动、面板移动/复位/屏幕边界和两种分屏方向；生成密钥后的资源释放、跨窗关闭、订阅重建和分屏重挂载共 5 项各重复 3 次通过。包测试共 456 项通过（Core 83、Trust 59、Security 51、Transport 13、Files 离线 250，排除 `ScopedTrialLiveTests`）。本机日志和合成数据截图在 `DerivedData/WindowQA27/`。
- 本版包含提交 `a0058cf`。升级版本号至 2.5.4（build 12）后，重新执行应用测试 466 项全部通过。精简 Release 构建已关闭调试信息生成和测试支持，启用死代码剥离，签名前再次剥离符号。
- DMG 已只读挂载核验版本、架构、最低系统、应用及镜像签名、依赖与文件一致性。包内只有一个可执行文件，不含 dSYM、DWARF 调试段、测试包或性能分析数据。打包记录在 `DerivedData/Publish-2.5.4/`。
- 尚未实测 macOS 26 设备、跨显示器与全屏切换、触控板手势或真实远端 SSH/SFTP。

## 2026-12-02　2.5.3 发布验证

- 本版包含提交 `4528b3f`，修复拖动终端标签时可能移动窗口的问题，改进标签插入位置提示和拖动时的边缘滚动。
- 复核本次已有的应用测试记录，共 465 项通过、无失败或跳过。打包沿用该次结果。
- 已完成 arm64 Release 构建，挂载核验 DMG 的版本、签名、调试符号剥离情况与文件一致性。

## 2026-11-29　2.5.2 发布验证

- 本版包含提交 `12d13d0`，改进 SFTP 路径输入与浏览、标题栏拖动和输入焦点，移除鼠标中键关闭标签。
- 复核 11 月 29 日最后一份应用测试结果，共 464 项通过、无失败或跳过。本轮打包沿用该次结果。
- 已构建 arm64 Release 并挂载核验 DMG。核验包括版本、签名、调试符号剥离和文件一致性。

## 2026-11-23　2.5.1 发布验证

- 本版包含提交 `deb1cfd`，修复多窗口设置合并、钥匙串凭据清理、SFTP 速率显示与新建主机后的保存流程，并修正跨窗口诊断统计。
- 按用户要求沿用此前已执行的测试。本轮执行 arm64 Release 构建，并挂载精简 DMG 核验应用版本、签名、架构、调试符号和文件一致性。

## 2026-11-22　2.5 发布验证

- 以 `a4ebf81` 的产品源码构建 arm64 Release，关闭调试信息生成并剥离符号。最终 LZMA 只读镜像已挂载核验主程序、版本、签名、架构、依赖和许可证。
- 已复核最终视觉 51 项和操作流程 57 项均通过；重跑钥匙串专项 11 项均通过。较宽的应用回归记录有 249 项通过、2 项失败。一项在无宿主测试环境中访问尚未初始化的 NSApp，另一项依赖旧版主机表单控件及关闭预期，独立重跑仍失败。本轮未连接真实 SSH/SFTP 服务器，也未验证第二台 Mac 上的安装或升级。

## 2026-11-22 原生界面视觉更新

- 保险箱、工作区标签、主机编辑器、新连接面板和 SFTP 使用统一的深青、雾绿与中性色。主机列表和卡片突出名称、端点和选中位置，连接面板按已保存主机数设置合适高度。
- 在隔离窗口使用三台虚构主机核对浅色列表、深色卡片、主机详情、编辑器、连接面板与紧凑窗口。一次截图发现 SFTP 本地类型列被截断；调整默认列宽并在 1120 点窗口确认修改时间、大小和类型完整可读。用户保存的布局仍优先。截图位于 `DerivedData/VisualFinishQA/`。
- `Scripts/build-app.sh Debug build-for-testing`、`Scripts/build-app.sh Release` 完成。`xcodebuild test-without-building` 执行保险箱、主机草稿、双栏、列宽偏好和窗口标题栏相关 51 项，全部通过。结果位于 `DerivedData/VisualFinishQA/final.xcresult`。本轮验收覆盖本机界面与交互，未进行真实服务器互通或分发验证。

## 2026-11-22 桌面操作体验验收

- 在 `1d14b11` 的多窗口基线上完成本轮界面改进。主机编辑器优先显示连接信息与认证，保留真实草稿的关闭确认。新连接面板按当前主机能否复用会话显示操作。SFTP 首次建主机后返回文件页并预选目标，本地文件夹可直接选择。
- 工作分工与复核：UI-01 主机表单由 host_editor 起草、主会话接手完成；UI-02 新连接面板和 SFTP 接线由主会话完成。QA-01 由 ui_smoke 在临时 HOME、独立 bundle 的原生窗口执行。主会话复核 Swift 差异、窗口截图和测试结果。
- `Scripts/build-app.sh Debug build-for-testing`、`Scripts/build-app.sh Release` 通过。`xcodebuild test-without-building` 运行本轮涉及的草稿、关闭、保险箱、双栏和会话路由用例，57 项通过。结果保留在 `DerivedData/UIIntuitionQA/flows.xcresult`。
- 常规窗口与紧凑窗口已实测。覆盖粘贴 SSH 命令并填表、空表单取消、有修改时保留草稿、SFTP 保存返回、路径输入、⌘T 零个／一个／多个匹配与 Esc。截图保留在 `DerivedData/UIIntuitionQA/`。SSH 入口只用回环拒绝连接验证路由；真实远端认证和文件传输不在本轮复测范围。
- 该阶段交付为本地 Release App，2.5 发布验证见上方记录。

## 当前目标与交付基线

- **产品定位**：Apple Silicon（arm64）/ macOS 26+ 原生轻量 SSH + SFTP 桌面客户端（Swift 6、SwiftUI + AppKit、静态 `libssh2 + OpenSSL`、SwiftTerm、GRDB/SQLite、现代本机 Keychain v2）。
- **最新已发布包**为 **2.6.0（build 13）**，标签 `v2.6.0`，`OpenLXSSH-2.6.0-arm64.dmg`（6,420,539 B，SHA-256 `ee48b7021a5dbdc89d511b21df0ef232f87ddf65c09a8f545dcd8775d9802430`）。使用 Developer ID 离线签名，未经 Apple 公证。
- **活文档索引**：[需求说明](docs/requirements.md) · [架构说明](docs/architecture.md) · [用户指南](docs/user-guide.md) · [ADR-20261122](docs/adr/20261122-streamline-and-modern-keychain.md)。

## `main` 分支里程碑（M1–M6，位于 `v2.0.4` 之上）

| 里程碑 | 提交 | 摘要 |
| --- | --- | --- |
| **M1** | `46557f3` | `COpenLXSSHFiles` O(1) 双向链表与 `TCP_NODELAY`；`NativeShellSession` 改用 kqueue 事件源；`AsyncGate` 改为 FIFO `CheckedContinuation` 队列；SFTP 默认块大小升至 256 KiB |
| **M2** | `f097943` | 移除旧 OpenSSH/Askpass 后端、`openlxssh-askpass` helper、8 个内嵌探针文件、`Experiments/` 与历史验收桩（净删 83,455 行）；`OpenLXSSHTransport` 精简为纯 Swift 6 终端层 |
| **M3A** | `1ea1f4b` | 核心状态全面迁移至 macOS 26 `@Observable`；拆分 `FilesController`、`DualPaneFilesView` 与 `VaultWorkspacePage` |
| **M3B** | `084b043` | 新增原生终端分屏（`⌘D` 左右、`⇧⌘D` 上下、`⌥⌘]` 切换焦点、`⇧⌥⌘D` 取消分屏、标签右键分屏）及 `TerminalAttachmentRegistry` 无损重挂载 |
| **M4** | `db5c035` | 升级 `CredentialStore` 至现代 `LAContext` / Data Protection Keychain v2（`org.openlxssh.credentials.v2`），零写入探测并优雅回退标准本机 Keychain，移除 `SecurityPOSIX` 旧 shim |
| **M5** | `b8a5449` | `AppDelegate` 支持多窗口工作区（`⌘N` 独立 `ManagedWorkspaceWindow` / `AppModel`，共享 `AppRepository` / `SecurityCoordinator` / `SessionEnvironment`，逐窗关闭与退出审查）并清理 `NativeControls` |
| **M6** | 本轮提交 | 清理历史阶段报告、废弃规划与退役 ADR；新增 `ADR-20261122` 并同步架构/用户指南/README/本状态；重写 `Scripts/package-release-candidate.py`（1,241 行 → 261 行） |

## 验证结果（macOS 26.7.1 / Xcode 26.3 / arm64，Swift 6 严格并发）

- **构建与产物校验**：
  - `Scripts/verify-app.sh build`：Debug + Release 双配置 0 警告、0 错误通过，核验 `arm64`、`minos 26.0`、零非系统动态库、零 `Contents/Helpers`、依赖锁与全部第三方许可证哈希。
  - `Scripts/package-release-candidate.py`：`py_compile`、`--help` 及对 Release App 的无签名端到端打包冒烟通过（`strip -x`、Mach-O/dylib/许可证校验、生成 `OpenLXSSH-2.0.4-arm64.dmg` 含 `/Applications` 链接、`hdiutil verify` 与 `shasum -a 256 -c` 均通过，临时目录已清理）。
- **核心自动化测试（M1–M5 阶段记录，M6 未改动任何 Swift/C 代码）**：
  - Swift Packages：`OpenLXSSHCore` 82/82、`OpenLXSSHTrust` 59/59、`OpenLXSSHSecurity` 45/45（含 Keychain v2 隔离测试）、`OpenLXSSHTransport` 13/13、`OpenLXSSHFiles` 离线核心组（含 `IOPerformanceTests`）77/77 通过。
  - App 测试：`SessionControllerTests` 44/44（含分屏与隔离 `NSWindow` 重挂载）、`NativeSessionAdapterTests` 104/104、`DualPaneFilesTests` 20/20、`FilesControllerTests` 37/37、`FilesTransferTests` 19/19、`FilesAuthenticationTests` 21/21、`VaultDesktopTests` 9/9、`OpenLXSSHAppTests`（含多窗口测试，排除已知无宿主 `NSApp.currentEvent` 单测）通过。
- **文档链接检查**：`README.md`、`README.en.md`、`docs/architecture.md`、`docs/user-guide.md`、`docs/adr/20261122-streamline-and-modern-keychain.md` 与本文件内部 Markdown 文件链接零断链。

## 已知限制与测试记录

- **未覆盖范围**：M1–M6 尚未连接真实远端 SSH/SFTP 服务器复测，也未在第二台 Mac 上做安装/升级人工回归；为保护本机真实 `Application Support` 数据，未直接启动未隔离的 `OpenLXSSH.app`。
- **Keychain v2 升级说明**：从 2.0.4（v1 命名空间）升级至 2.5 的 v2（`org.openlxssh.credentials.v2`）时，旧凭据不静默迁移，且 SSH 连接弹窗为「仅本次使用，不保存」；升级后如需重新记住密码，在「保险箱」编辑对应主机并勾选「记住密码」；如需重新记住加密私钥口令，在「密钥与凭据」选择对应私钥并点击「记住口令…」/「重新记住口令…」。
- **应用回归**：移除了鼠标中键关闭标签及其测试。四项 SFTP 回归现已覆盖实际传输中心的最小窗口布局、原始路径字节与扫描取消、切换主机时拦截尚未提交的旧重命名。
- **历史包测试已修正**：`InitialDirectoryTests.testNativeOwnerWithoutSFTPDoesNotResolveOrSendAnyBytes` 分阶段验证：调用前取消时套接字无数据且仍开放（`EAGAIN`）；进入操作后遇到 `sftp-not-ready` 时应由原生所有者关闭，零字节后直接收到 EOF。未改动传输层行为。

## 下一步

- 在实际 VPN、允许使用 tmux 的远端主机和第二台 Mac 上复核 2.6.0 的网络切换、容器工作现场与安装升级。

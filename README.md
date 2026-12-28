# SpaceMaster

**面向电脑维修技师的 Windows 便携式磁盘诊断与安全清理工具**

[English](#english) ｜ [快速开始](#快速开始) ｜ [v2.5.1 更新](#v251-更新了什么) ｜ [安全模型](#安全模型) ｜ [版本历史](#版本历史)

![version](https://img.shields.io/badge/version-2.5.1-2563eb)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0ea5e9)
![dotnet](https://img.shields.io/badge/.NET-8%20WPF-512bd4)
![tests](https://img.shields.io/badge/tests-511%20passing-16a34a)
![portable](https://img.shields.io/badge/portable-no%20install-64748b)

解压即用，无需安装 .NET 运行库。内置扫描引擎可独立工作，同时支持调用 SpaceSniffer 做矩形树图交叉验证。

---

## 这个工具解决什么问题

客户把一台"满了"的电脑交给你，你在十分钟内要回答四个问题：

| 问题 | SpaceMaster 的做法 |
| --- | --- |
| 谁占了空间？ | 三档扫描（快速 / 深度 / 穷举）+ 应用归组 + 硬链接去重 + 诚实空间核算（覆盖率、稀疏节省、统计冲突全部明示） |
| 最近为什么变大？ | 卷快照基线差分，严格校验卷标识与扫描覆盖范围，不把"少扫了目录"误报成"已清理" |
| 哪些真的能删？ | 清理资格与只读定位分两条通路，逐文件清单 + 冻结计划 + 保护目录剪枝 |
| 处理后能马上腾出多少？ | 逻辑量 / 磁盘分配量 / 拟回收量 / 立即释放量分开统计，不合并口径 |

---

## 快速开始

1. 到 [Releases](https://github.com/Highlook/SpaceMaster/releases/latest) 下载 `SpaceMaster-v2.5.1-win-x64.zip`（约 70 MB）。
2. 解压到 U 盘或本机任意目录，双击 `SpaceSnifferCleaner.exe`（普通用户权限即可启动）。
3. 选择磁盘卡片 → 快速扫描或深度分析 → 核对计划（只读）→ 独立执行确认 → 查看执行报告。

需要管理员权限的系统维护（Windows 更新缓存、传递优化、还原点、DISM 组件清理）在界面中单独成组，默认不勾选，且必须与普通文件回收分批执行。

---

## v2.5.1 更新了什么

这一版是**内部可靠性与架构整改**，来自第三方独立验收暴露的 21 个内部包失败场景 + 4 个只读包失败场景，全部按根因闭环。

**1. 只读形态底层硬隔离（P0）**
`SpecialCleanupHandlers`、`DismComponentStoreAnalyzer`、`HandleBoundFileDeleter`、`RecycleBinService` 等全部写入入口接入 `ProductBuildPolicy.IsReadOnlyDiagnosticBuild` 硬闸门：只读构建下零系统命令、零 Shell 启动、零删除/移动，统一返回 `BlockedReadOnlyDiagnosticBuild`；只读查询仍可用。

**2. 报告结构化脱敏（P0）**
`DiagnosticReportExporter` 与 CLI 在序列化前做结构化脱敏（`RedactScanReport` / `RedactAuditReport` / `RedactPlan` / `RedactSnapshotDiff` + JSON 感知文本脱敏），覆盖客户版、技术版、CLI 三条通道；保留系统核心 DLL 名与 `redactPersonalInfo: false` 显式能力。

**3. 审计写入预检与中途故障事实保全（P0）**
新增 `ValidateDestinationWritable`，不再把权限/路径错误误报为"文件名多次碰撞"；非 Dry-Run 在第 0 项前预检落盘路径，失败返回 `BlockedAuditDestinationUnavailable` 且不残留上一次报告；落盘前冻结内存报告，失败标记 `AuditPersistenceFailed=true`；中途异常保留已完成记录、未执行项标 `NotStarted` 后原样抛出。界面顶部琥珀色告警 + **「补存审计报告」** 命令。

**4. 预览 / 批准 / 执行 / 审计强一致（P0）**
`PreviewPolicyOnFrozenPlan` 只读预览（`AuthorizationStage = ReadOnlyPreview`）；非 Dry-Run 执行必须持有 `FinalApproved` 计划且请求模式与批准计划一致，否则零命令拒绝（`BlockedNoApprovedPlan` / `BlockedPlanNotApproved` / `BlockedPlanPolicyMismatch`）。

**5. `wuauserv` 状态机与取消恢复（P0）**
`ParseServiceState` 对冲突多状态行与未知状态一律 fail-closed 返回 `Unknown`；停止服务退出或取消时，先在 `finally` 用有界 `sc query` 确认真实状态，已在运行或状态不明时绝不盲发 `sc start`，并在审计中输出人工恢复指引。

**6. 可重建缓存正向证据（P0）**
移除全部通用/媒体/脚本扩展名白名单（`.bin`/`.tmp`/`.cache`/`.dat`/`.jpg`/`.png` 等），改为按引擎原生命名结构（`f_[0-9a-f]{6}`、`data_[0-9]+`、`index`、`the-real-index`、`thumbcache_*.db` 等）与专用编译缓存后缀（`.v8cache`/`.dxbc`/`.cso`/`.whl` 等）判定；未知文件默认保持可恢复或阻断。

**7. 容量解析、中文状态与双包说明（P1）**
严格校验欧美数字格式（`0,5 GB` → 512 MiB、`1,024 KB` → 1 MiB、`0 blocks` → 未知/拒绝）；补全中文状态映射（`FailedServiceQuery` → "服务查询失败，未执行"）；内部版与只读候选版 `PORTABLE_README.txt` 彻底拆分，只读包不含任何清理执行指引。

新增 27 项边界与异常回归用例（`V251ReadOnlyAndRedactionTests` 8 + `V251AuditFaultPreservationTests` 5 + `V251ConsistencyServiceEvidenceAndParsingTests` 14）。

---

## 核心能力

**扫描与诊断**
- 单次流式元数据遍历，`MoveNext` 级异常隔离，三态重解析点检测，跳过云端占位文件且不触发下载，不做 50 / 300 项截断。
- 数据盘自定义/迁移民间缓存结构归属（拒绝仅凭 `Cache` 目录名误报）、海量小文件聚簇（占用与文件数双阈值，父子不重复计费）、下载分片与活跃写入识别。
- 应用归组、已安装软件清单、DISM 组件存储分析、虚拟盘（VHDX / WSL2 / Docker / 模拟器）与本地 AI 模型权重只读识别（硬链接去重）。
- 疑似重复目录聚合（完全相同 vs 部分重叠），重复组执行前校验保留副本存在性、非重解析点、大小、时间戳、`PhysicalFileId`、头尾哈希与完整 SHA-256。

**清理执行**
- 卷身份绑定（`GUID` + 序列号）与扫描代次：切盘、取消扫描、同盘符换移动盘后旧结果与旧计划立即失效（`BlockedDriveMismatch`）。
- 未归类大目录强制只读定位；可清理目录展开为逐文件清单，遇受保护子树、个人目录、重解析点立即剪枝。
- 句柄绑定删除：`VerifyAndDeletePermanentlyByHandle` 先按文件句柄复核身份再删除，规避路径替换（TOCTOU）风险。
- 默认移入回收站（可恢复）；永久删除仅限已核实可重建缓存；回收与清空回收站双向拒绝同批混排。
- 保留期内置（临时文件 7 天 / 日志与转储 30 天），中途取消或异常生成含"未开始项"的部分审计报告。

**报告与交付**
- 客户版 Markdown 脱敏报告（隐藏用户名、个人目录、私人文件名）+ 技术版 JSON，可选 `--include-full-paths`。
- 按 `客户 + 卷` 隔离排除规则与技师阈值；卷快照基线差分。
- 审计结果表支持筛选（全部 / 已处理 / 跳过失败 / 安全拦截 / 未开始 / 需人工恢复），并保留本次会话历史报告。

---

## 安全模型

三道闸门叠加：**定位阶段剪枝 → 计划阶段冻结与授权 → 执行阶段句柄复核**。任何一步不满足即零命令拒绝，不是"提示后继续"。

| 层级 | 内容 |
| --- | --- |
| 系统关键目录 | `System32`、`SysWOW64`、`WinSxS`（直接修改）、`Windows\Installer`、`Windows\Boot`、`Program Files*`、`ProgramData\Package Cache`、`System Volume Information`、`Recovery`、`pagefile.sys` / `hiberfil.sys` / `swapfile.sys` |
| 已安装软件 | 自动读取 32/64 位 `HKLM`/`HKCU` 卸载项的 `InstallLocation` / `FallbackInstallDir`，并保护安全软件、驱动与运行库目录 |
| 个人数据 | `Desktop`、`Documents`、`Downloads`、`Pictures`、`Videos`、`Music`、`Favorites`、`OneDrive`、`WeChat Files`、`xwechat_files`、`Tencent Files`、浏览器凭据/历史/书签/Cookie/扩展/IndexedDB、`kingsoft\office6\backup`、`pnpm\store`、`AndroidStudio*\caches`、`JetBrains\*\caches` |
| 只读资产 | `.vhdx`/`.vhd`/`.vmdk`/`.vdi`/`.qcow2`、AI 模型权重（`.safetensors`/`.gguf`/`.ckpt`/`.pt`/`.pth`/`.onnx` 等）、未完成下载、稀疏文件、云占位符 |
| 硬不变量 | 绝不跟随符号链接/联接点；绝不向 DISM 传 `/ResetBase`、向 `vssadmin` 传 `/all`；绝不修改注册表、绝不强制卸载正常软件 |

**关于只读诊断形态**：源码保留 `-p:ReadOnlyDiagnosticBuild=true` 编译开关，可自行构建"零写入能力"的只读候选包（`READONLY_DIAGNOSTIC_CANDIDATE`）。本仓库 Release 只提供标准便携版。

---

## 验证状态（请按此判断可信度）

| 验证项 | 结果 |
| --- | --- |
| 源码构建（Release 全量非增量） | 0 错误 / 1 警告（冻结原件 `WorkflowAcceptance.cs` 的既有 `xUnit2031`） |
| 源码测试 | **511 / 511 通过**（Core 207 + App 304，0 失败 0 跳过） |
| 内部发布包 DLL 复验 | **511 / 511 通过** |
| 只读候选包 DLL 复验 | 20 / 20 通过（底层维护组件零命令调用，三条脱敏通道生效） |
| 真实 Windows 主机 / 桌面交互 | **未验证**：真实 `wuauserv` SCM 启停边界、回收站还原、`vssadmin`/`DISM`/传递优化实际效果、WPF 渲染与 DPI、大规模真实磁盘性能 |

自动化测试全绿只证明**隔离夹具 + 模拟接口**通过，不等同于放行无人值守清理。客户机清理权限应以实机或可回滚虚拟机验证结果为准。这是项目当前的明确交付边界，不是措辞上的保守。

---

## 项目结构

```text
SpaceMaster/
├── Directory.Build.props                 # 统一版本号（2.5.1）与只读构建开关
├── SpaceSnifferCleaner.sln
├── build/publish-portable.ps1            # 便携版发布脚本（支持 -ReadOnlyCandidate）
├── src/
│   ├── SpaceSnifferCleaner.Core/         # 核心引擎（零第三方 NuGet 依赖）
│   │   ├── Models/                       # 模型、扫描档位、卷身份、清理计划
│   │   ├── Safety/                       # PathGuard、保护目录、原生文件身份与句柄删除
│   │   ├── Rules/                        # 内置规则与扩展规则包
│   │   ├── SpaceSniffer/                 # 定位、导出解析与进程调用
│   │   ├── Analyzers/                    # 内置索引、应用归属、DISM、重复/旧文件、AI/虚拟盘、快照差分
│   │   └── Execution/                    # 选择与计划引擎、回收站、执行器、审计与脱敏报告
│   ├── SpaceSnifferCleaner.App/          # WPF 桌面端（SpaceSnifferCleaner.exe）
│   └── SpaceSnifferCleaner.Cli/          # 只读命令行诊断（SpaceSnifferCleaner.Cli.exe）
└── tests/
    ├── SpaceSnifferCleaner.Tests/        # Core 与 CLI（207 项非集成全过）
    └── SpaceSnifferCleaner.App.Tests/    # ViewModel、执行边界、验收与回归（304 项全过）
```

---

## 构建、测试与发布

```powershell
# 编译（Release）
dotnet build .\SpaceSnifferCleaner.sln -c Release

# 运行非集成测试（排除依赖真实磁盘与外部工具的用例）
dotnet test .\SpaceSnifferCleaner.sln -c Release --no-build --filter "FullyQualifiedName!~RealDriveDryRunTests&FullyQualifiedName!~SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable"

# 打包标准便携版
powershell -ExecutionPolicy Bypass -File .\build\publish-portable.ps1 -Configuration Release -Runtime win-x64 -OutputDir ".\dist\SpaceSnifferCleaner-v2.5.1-win-x64"

# 打包只读诊断候选版（零写入能力，本地自用）
powershell -ExecutionPolicy Bypass -File .\build\publish-portable.ps1 -Configuration Release -Runtime win-x64 -OutputDir ".\dist\SpaceSnifferCleaner-v2.5.1-readonly-win-x64" -ReadOnlyCandidate
```

环境要求：.NET 8 SDK、Windows 10/11 x64。发布包自包含运行时，目标机无需安装 .NET。

---

## 版本备份自动化

版本备份由 `build/backup-release.ps1` 完成，并已注册为 Windows 计划任务 `SpaceMaster-AutoBackup`（每 30 分钟检查一次，登录时也检查）。脚本自动读取 `Directory.Build.props` 的版本号，按三档判定，不会重复上传、不会强推、不改写历史：

| 判定 | 触发条件 | 动作 |
|---|---|---|
| 新版本 | 远端还没有 `v<版本>` 标签 | 过构建门禁 → 提交 → 打标签 → 建 Release（标为 Latest）→ 上传标准便携包 |
| 修订版本 | 版本号未变但 `src/` 有变化 | 用 `v<版本>-r<n>` 独立发布，原版本保持不动（Pre-release） |
| 仅备份源码 | 只动了构建脚本、测试或文档 | 只提交并推送源码，不制造新版本 |

手动用法：

```powershell
# 只检测，不写任何东西
powershell -ExecutionPolicy Bypass -File .\build\backup-release.ps1 -Check

# 立即执行一次（可加 -RunTests 追加测试门禁）
powershell -ExecutionPolicy Bypass -File .\build\backup-release.ps1

# 临时停用 / 恢复自动备份
schtasks /Change /TN "SpaceMaster-AutoBackup" /DISABLE
schtasks /Change /TN "SpaceMaster-AutoBackup" /ENABLE
```

日志写在 `%LOCALAPPDATA%\SpaceMasterBackup\logs\backup-yyyyMMdd.log`，保留 30 天。构建门禁未通过的改动不会被自动提交，避免把半成品状态推上仓库。

---

## 命令行（严格只读）

```powershell
SpaceSnifferCleaner.Cli.exe --scan --drive C --profile deep --dry-run --report C:\Users\Public\ss_dryrun.json --client-report C:\Users\Public\client.md
```

| 参数 | 说明 |
|---|---|
| `--scan` | 对目标盘执行非破坏性诊断扫描 |
| `--drive <盘符或根路径>` | 默认 `C` |
| `--profile <quick\|deep\|exhaustive>` | 扫描档位 |
| `--large-file-mib <数值>` | 大文件提示阈值（≥ 8） |
| `--duplicate-min-kib <数值>` | 重复文件检测下限（≥ 64） |
| `--age-days <天数>` | 陈旧文件年龄阈值（≥ 1） |
| `--dry-run` | 仅模拟计划并校验护栏 |
| `--filter <表达式>` | SpaceSniffer 过滤表达式，如 `"*.log;>50mb"` |
| `--report <json>` | 技术版 JSON 报告（默认脱敏） |
| `--include-full-paths` | 技术版 JSON 保留完整路径与文件名 |
| `--client-report <md>` | 客户版 Markdown 摘要 |
| `--baseline-in` / `--baseline-out` | 读取 / 保存卷快照基线 |
| `--no-spacesniffer` / `--no-duplicates` / `--no-dead-files` / `--no-dism` | 显式跳过对应分析 |
| `--require-elevation` | 非管理员时退出码 `3` |
| `--version`, `-v` / `--help`, `-h` | 版本 / 帮助 |

退出码：`0` 成功 ｜ `1` 运行或 I/O 错误 ｜ `2` 参数错误 ｜ `3` 需要管理员权限。

---

## 技师操作流程

1. 解压 → 双击 `SpaceSnifferCleaner.exe`（需要系统维护时在「诊断与保护」页点击 **以管理员身份重启**）。
2. 选盘 → **快速扫描** / **深度分析**（可加勾 **技师穷举模式**）。
3. 在 7 个工作流页（推荐清理 / 需核实 / 占用分析 / 重复组 / 旧文件 / 已选 / 诊断与保护）逐项核对，可排除目录或指定保留副本。
4. **核对计划**：查看只读分桶统计（可执行量、待确认、需权限、安全拦截、剪枝与跳过计数），确认后进入独立执行确认。
5. 执行完成查看审计报告；若报告落盘失败，顶部告警会保留本批内存结果并提供 **补存审计报告**。

---

## 版本历史

| 版本 | 日期 | 备份内容 |
| --- | --- | --- |
| [v2.5.1](https://github.com/Highlook/SpaceMaster/releases/tag/v2.5.1) | 2026-12-28 | 源码快照 + 软件包 + 更新日志（当前最新） |
| [v2.5.0](https://github.com/Highlook/SpaceMaster/releases/tag/v2.5.0) | 2026-12-28 | 源码快照 + 软件包 + 更新日志 |
| [v2.4.0-bin](https://github.com/Highlook/SpaceMaster/releases/tag/v2.4.0-bin) | 2026-12-28 | 仅软件包（该版本开发期未单独提交源码） |
| [v2.3.0-bin](https://github.com/Highlook/SpaceMaster/releases/tag/v2.3.0-bin) | 2026-12-28 | 仅软件包（同上） |
| [v2.2.0-bin](https://github.com/Highlook/SpaceMaster/releases/tag/v2.2.0-bin) | 2026-12-28 | 仅软件包（同上） |
| [v2.1.0](https://github.com/Highlook/SpaceMaster/releases/tag/v2.1.0) | 2026-12-26 | 源码快照 + 软件包 |
| [v2.0.0](https://github.com/Highlook/SpaceMaster/releases/tag/v2.0.0) | 2026-12-26 | 源码快照 + 软件包 |

带 `-bin` 后缀的标签只承载构件包，不代表该版本的源码快照；可用 `git checkout v2.5.1` 恢复任意已提交版本（v2.1.0 及以后）的完整源码。

---

## 已知限制与下一步

- 真实 Windows 实机与桌面交互未做验收，客户交付前需在可回滚环境实测服务启停、回收站还原、还原点与 DISM 路径。
- 扫描性能只在小规模合成夹具与个人磁盘上测过，未做 TB 级冷热盘基准。
- 不代执行软件卸载、不改注册表、不强制结束进程；残留模块分析计划在下一版本以只读形式起步。
- 版本路线与阶段计划见 [SPACEMASTER_ROADMAP.md](SPACEMASTER_ROADMAP.md) 与 [SPACEMASTER_FIRST_90_DAYS.md](SPACEMASTER_FIRST_90_DAYS.md)。

---

## English

**SpaceMaster** is a self-contained portable **Windows (x64) disk diagnostics and safe cleanup toolkit** for computer repair technicians (.NET 8 / WPF). Extract and run — no .NET runtime installation required.

It answers four questions a technician has ten minutes to resolve: **what takes up space, why it grew, what is actually safe to act on, and how much space will be freed immediately** — with logical size, allocated size, planned recycle bytes and immediate release kept as separate figures.

### Highlights in v2.5.1

- **Read-only build hard isolation (P0)**: every write entry point (`SpecialCleanupHandlers`, `DismComponentStoreAnalyzer`, `HandleBoundFileDeleter`, `RecycleBinService`) gates on `ProductBuildPolicy.IsReadOnlyDiagnosticBuild`; zero commands, zero shell launches, zero deletes under that build.
- **Structured report redaction (P0)**: serialization-level redaction for scan, audit, plan and snapshot-diff payloads across client, technical and CLI channels, with `redactPersonalInfo: false` as explicit opt-in.
- **Audit pre-flight and fault preservation (P0)**: `ValidateDestinationWritable`, `BlockedAuditDestinationUnavailable`, frozen in-memory report with `AuditPersistenceFailed`, `NotStarted` marking on mid-run failure, and a "Re-save audit report" command in the UI.
- **Preview / approval / execution / audit consistency (P0)**: `PreviewPolicyOnFrozenPlan` (`ReadOnlyPreview`); execution requires a `FinalApproved` plan with matching mode (`BlockedNoApprovedPlan` / `BlockedPlanNotApproved` / `BlockedPlanPolicyMismatch`).
- **`wuauserv` state machine (P0)**: fail-closed `Unknown` on conflicting states, bounded `sc query` re-check in `finally`, never a blind `sc start`, with manual recovery guidance in the audit.
- **Positive-evidence-only cache deletion (P0)**: generic/media/script extension allow-lists removed; deletion requires engine-native naming structures or compiler-cache extensions.
- **Parsing and reporting polish (P1)**: strict European/US number and unit validation (`0,5 GB` → 512 MiB), complete Chinese status mappings, and separate README for the standard and read-only packages.

27 new boundary/regression tests were added (`V251ReadOnlyAndRedactionTests`, `V251AuditFaultPreservationTests`, `V251ConsistencyServiceEvidenceAndParsingTests`).

### Verification status

| Check | Result |
| --- | --- |
| Release build (`--no-incremental`) | 0 errors / 1 pre-existing warning |
| Source tests | **511 / 511 passed** (Core 207 + App 304) |
| Published internal package DLL suite | **511 / 511 passed** |
| Published read-only package DLL suite | 20 / 20 passed |
| Real Windows host / desktop interaction | **Not verified** |

Green automated tests prove the isolated fixtures and simulated interfaces pass; they do **not** authorize unattended cleanup on customer machines.

### Quick start

1. Download `SpaceMaster-v2.5.1-win-x64.zip` from [Releases](https://github.com/Highlook/SpaceMaster/releases/latest).
2. Extract anywhere (USB drive works) and run `SpaceSnifferCleaner.exe`.
3. Pick a drive → Quick Scan or Deep Analysis → Review Plan (read-only) → separate execution confirmation → Execution Report.

### CLI (strictly read-only)

```powershell
SpaceSnifferCleaner.Cli.exe --scan --drive C --profile deep --dry-run --report C:\Users\Public\ss_dryrun.json --client-report C:\Users\Public\client.md
```

Flags: `--scan`, `--drive`, `--profile quick|deep|exhaustive`, `--large-file-mib`, `--duplicate-min-kib`, `--age-days`, `--dry-run`, `--filter`, `--report`, `--include-full-paths`, `--client-report`, `--baseline-in`, `--baseline-out`, `--no-spacesniffer`, `--no-duplicates`, `--no-dead-files`, `--no-dism`, `--require-elevation`, `--version`, `--help`.

Exit codes: `0` success ｜ `1` runtime/I/O failure ｜ `2` invalid arguments ｜ `3` elevation required.

### Safety invariants

Never traverses symlinks/junctions; never passes `/ResetBase` to DISM or `/all` to `vssadmin`; never mutates the registry; never force-uninstalls software. Default action is move-to-recycle-bin, and recycle and empty-recycle-bin are mutually exclusive within one batch.

### Automated version backup

`build/backup-release.ps1` (scheduled as `SpaceMaster-AutoBackup`, every 30 minutes) reads the version from `Directory.Build.props`, gates on a Release build, then commits the source, tags the version and publishes a Release with the standard portable package. Changes that do not touch `src/` are pushed as source-only commits, so the release list stays limited to real versions. Run with `-Check` to preview without writing anything.


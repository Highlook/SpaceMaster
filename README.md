# SpaceMaster (SpaceSniffer Cleaner) v2.1.0

**[中文文档](#中文文档) | [English Documentation](#english-documentation)**

---

## 中文文档

面向专业电脑维修技师的 **Windows (`win-x64`) 便携式磁盘深度诊断与安全清理工具**（.NET 8 / WPF）。免安装运行环境，可同时深入分析系统盘与数据盘，快速说清“**谁占空间、最近为什么变大、哪些确实可处理、处理后能马上腾出多少**”。

### v2.1.0 核心更新与安全整改

- **冻结执行计划与卷身份实时校验**：确认阶段冻结逐文件清单（`ExpandedFiles`、`PlanId`、`PlanRevision`、`RetainedDuplicates`），执行阶段绝不重新枚举目录；实时校验目标卷身份，切盘/重扫/修改排除项或未刷新 UI 更换磁盘时阻断为 `BlockedDriveMismatch`。
- **重复副本强校验与物理标识防误删**：保留副本执行前校验存在性、非重解析点、大小、修改时间、不同 `PhysicalFileId`、头尾部分哈希及完整 SHA-256，拦截同大小同时间戳篡改与硬链接别名（`SkippedRetainedCopyMissing` / `SkippedRetainedCopyChanged`）。
- **集中保护只读资产与单文件分流**：通过 `ReadOnlyAssetPolicy` 集中保护 `.vhdx`/`.vhd`/`.vmdk`/`.vdi`/`.qcow2`、大模型权重（`.safetensors`/`.gguf`/`.ckpt`/`.pt`/`.pth`/`.onnx` 及 AI 目录 >=100 MiB）、未完成下载、稀疏文件、云占位符与未分类目录，合并时取最严格策略；`PermanentDeleteVerifiedRebuildableOnly` 严格按单文件分流执行。
- **确认弹窗与精确匹配加固**：弹窗区分特殊维护操作与普通文件选项、隐藏无依据的静默长路径回退选项；重复目录 `IsExactMatch` 改为递归比较相对目录/文件集合及完整 SHA-256；快照对比校验归一化档位名、`TraversedEntireDrive`、`FilterExpression`、双向 `IsElevated`、`BudgetExceeded` 与 `SkippedRegionCount`。
- **报告脱敏与交互恢复**：技术 JSON 报告默认脱敏（覆盖 `\` 与 JSON 转义 `\\`），CLI 新增 `--include-full-paths`；恢复 `SpaceSniffer 导出明细` 子视图，新增第 7 个工作流页「诊断与保护」（外部工具、已安装软件保护、受保护路径禁区），支持重复组 `[设为保留副本]` 与跨标签搜索同步。

### v2.0.0 基础特性

- **统一版本号管理（`2.1.0`）**：通过 [Directory.Build.props](Directory.Build.props) 集中定义，同步显示于 WPF 窗口标题/顶部徽章及 CLI `--version`。
- **独立内置磁盘扫描引擎（不依赖外部导出）**：
  - 三档扫描模式：**快速扫描（`quick`）**、**深度分析（`deep`）**、**技师穷举（`exhaustive`）**。
  - 单次流式元数据遍历（`MoveNext` 级异常隔离、三态重解析点检测、跳过云端占位文件且不触发下载、无 50 / 300 项结果截断）。
  - 数据盘自定义/迁徙缓存结构归属（拒绝仅凭 `Cache` 目录名误报推荐）、海量小文件堆积聚簇（占用量与文件数双阈值，父子不重复计费）、下载分片与活跃写入识别，以及诚实空间核算（覆盖率、稀疏节省、硬链接去重、统计冲突提示）。
- **加固清理安全底座（P0 / P1 全面回归修复）**：
  - **防错盘**：绑定真实卷标识（`GUID` + 序列号）与扫描会话代次；切盘、取消或同盘符更换移动盘后，旧结果与旧计划立即失效。
  - **防越界**：未归类大目录强制为只读定位（`L0_ReadOnly`）；允许清理的目录统一展开为逐文件清单，遇受保护子树、个人目录、重解析点或未知属性立即剪枝。
  - **重复组留一份**：跨页统一选择存储按物理键与路径去重，锁定保留副本防止跨分类误删或重复计量。
  - **回收与清空互斥**：计划器与执行器双重拒绝同盘混排“移至回收站”与“清空回收站”。
  - **只读核对与执行确认分离**：预览固定只读，默认“移至回收站”（可恢复）；永久删除需单独勾选已核实可重建缓存，确认按钮不绑定 Enter 默认触发。临时文件/日志/崩溃转储内置保留期（7 天 / 30 天），中途取消生成包含未开始项的部分审计报告。
- **扩展规则包与专项检测**：
  - 覆盖浏览器/WebView2、QQ/钉钉/飞书/WPS、Adobe/OBS、AMD/Intel 着色器与 Epic/Battle.net、NuGet/Cargo/Go 等领域（新增规则默认不勾选、需人工确认）。
  - 只读识别虚拟盘（`VHDX`/`WSL2`/`Docker`/模拟器）与本地 AI 模型权重（`Ollama`/`HuggingFace`/`LM Studio`/`ComfyUI`，硬链接去重）。
  - 疑似重复目录聚合（区分完全相同与部分重叠）与技师四句话解释（归谁 / 为何发现 / 处理影响 / 建议动作）。
- **快照差分、客户隔离与脱敏报告**：
  - 支持卷快照基线对比（严格校验卷标识、根路径、规则版本与权限覆盖，避免将少扫目录误报为已清理）。
  - 按 `客户 + 卷` 隔离保存排除规则与技师阈值配置。
  - 一键导出脱敏客户版 Markdown 简明报告（隐藏用户名、个人目录与私人文件名）及完整技术版 JSON。

### 安全禁区与护栏

1. **系统关键目录**：`Windows\System32`、`SysWOW64`、`WinSxS`（直接修改）、`Windows\Installer`、`Windows\Boot`、`Program Files`、`Program Files (x86)`、`ProgramData\Package Cache`、`System Volume Information`、`Recovery`、`pagefile.sys`、`hiberfil.sys`、`swapfile.sys`。
2. **已安装软件动态保护**：自动读取 32/64 位 `HKLM`/`HKCU` 卸载项中的 `InstallLocation` / `FallbackInstallDir`，并保护安全软件、驱动与运行库目录。
3. **任何盘符的个人数据**：`Desktop`、`Documents`、`Downloads`、`Pictures`、`Videos`、`Music`、`Favorites`、`OneDrive`、`WeChat Files`、`xwechat_files`、`Tencent Files`、浏览器凭据/历史/书签/Cookie/扩展/IndexedDB、`kingsoft\office6\backup`、`pnpm\store`（仅显式例外 `tmp`）、`AndroidStudio*\caches`、`JetBrains\*\caches`。
4. **安全不变量**：绝不跟随符号链接/联接点，绝不向 DISM 传递 `/ResetBase`，绝不向 `vssadmin` 传递 `/all`，绝不修改注册表或强制卸载正常软件。

### 项目架构

```text
SpaceMaster/
├── Directory.Build.props                 # 统一版本号 v2.1.0 / Centralized version
├── SpaceSnifferCleaner.sln
├── build/
│   └── publish-portable.ps1              # win-x64 便携版自包含打包脚本
├── src/
│   ├── SpaceSnifferCleaner.Core/         # 核心引擎（零第三方 NuGet 依赖）
│   │   ├── Models/                       # 数据模型、ScanProfile、VolumeIdentity 与接口
│   │   ├── Safety/                       # PathGuard（三态重解析）、保护目录、原生元数据
│   │   ├── Rules/                        # 内置清理规则与扩展规则包
│   │   ├── SpaceSniffer/                 # SpaceSniffer 定位、导出解析与进程调用
│   │   ├── Analyzers/                    # 内置索引、应用归属、DISM、重复/旧文件、AI/虚拟盘、快照差分
│   │   └── Execution/                    # 统一选择/计划引擎、COM 回收站、执行器与审计/脱敏报告
│   ├── SpaceSnifferCleaner.App/          # WPF 桌面端（SpaceSnifferCleaner.exe）
│   └── SpaceSnifferCleaner.Cli/          # 只读命令行诊断工具（SpaceSnifferCleaner.Cli.exe）
└── tests/
    ├── SpaceSnifferCleaner.Tests/        # Core 与 CLI 单元测试/集成测试（207 项非集成全过）
    └── SpaceSnifferCleaner.App.Tests/    # WPF ViewModel、弹窗安全与 WorkflowAcceptance（16 项全过，含 9 项独立验收用例）
```

### 构建、测试与便携版发布

```powershell
# 编译解决方案（Release）
dotnet build .\SpaceSnifferCleaner.sln -c Release

# 运行自动化单元测试（排除依赖真实磁盘/外部工具的集成测试）
dotnet test .\SpaceSnifferCleaner.sln -c Release --no-build --filter "FullyQualifiedName!~RealDriveDryRunTests&FullyQualifiedName!~SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable"

# 发布独立目录便携版（免安装 .NET 运行环境）
powershell -ExecutionPolicy Bypass -File .\build\publish-portable.ps1 -Configuration Release -Runtime win-x64 -OutputDir ".\dist\SpaceSnifferCleaner-v2.1-win-x64"
```

> **Release 附件说明**：`SpaceMaster-v2.1.0-win-x64.zip` 为免安装自包含版本，**不包含第三方 `tools\SpaceSniffer.exe` 本体**。内置 v2.1.0 扫描引擎可完全独立工作；如需启用外部矩形树图（Treemap）导出，可自行将 `SpaceSniffer.exe` 放入解压目录下的 `tools\` 文件夹。

### 命令行（CLI）使用说明（严格只读）

| 参数 | 说明 |
|---|---|
| `--scan` | 对目标盘执行非破坏性诊断扫描 |
| `--drive <盘符>` | 目标盘符或根路径（如 `C` 或 `D:\`），默认 `C` |
| `--profile <模式>` | 扫描档位：`quick` \| `deep` \| `exhaustive` |
| `--large-file-mib <数值>` | 覆盖大文件提示阈值（`>= 8` MiB） |
| `--duplicate-min-kib <数值>` | 覆盖重复文件检测下限（`>= 64` KiB） |
| `--age-days <天数>` | 覆盖陈旧文件年龄阈值（`>= 1` 天） |
| `--dry-run` | 仅模拟执行计划并校验安全护栏，不修改磁盘或注册表 |
| `--filter <表达式>` | 可选的 SpaceSniffer 外部视图过滤表达式（如 `"*.log;>50mb"`） |
| `--report <json路径>` | 导出技术版 JSON 扫描与模拟审计报告（默认脱敏个人路径与文件名） |
| `--include-full-paths` | 在 `--report` 技术版 JSON 中保留未脱敏完整路径与文件名 |
| `--client-report <md路径>` | 导出脱敏客户版 Markdown 简明报告 |
| `--baseline-in <路径>` | 与已有卷快照基线进行空间增长差分对比 |
| `--baseline-out <路径>` | 保存当前卷快照基线供后续对比 |
| `--no-spacesniffer` | 跳过 SpaceSniffer 导出（仅使用内置 .NET 引擎） |
| `--no-duplicates` | 跳过重复文件内容哈希检测 |
| `--no-dead-files` | 跳过陈旧/孤立文件线索检测 |
| `--no-dism` | 跳过 DISM 组件存储分析 |
| `--require-elevation` | 非管理员权限时以退出码 `3` 退出 |
| `--version`, `-v` | 显示版本号（`2.1.0`）并退出 |
| `--help`, `-h` | 显示帮助信息 |

**退出码**：`0` 成功 ｜ `1` 运行/I/O 错误 ｜ `2` 参数错误 ｜ `3` 需要管理员权限。

### 技师标准操作流程

1. 解压便携版后双击 `SpaceSnifferCleaner.exe` 启动（标准用户权限启动，需要系统维护时可在「诊断信息」中点击**「以管理员身份重启」**）。
2. 在首屏选择目标磁盘卡片，点击**「快速扫描」**或**「深度分析」**（可按需勾选**「技师穷举模式」**）。
3. 通过顶部三张榜单与 7 个工作流页（推荐清理 / 需核实 / 占用分析 / 重复组 / 旧文件 / 已选 / 诊断与保护）排查占用，支持排除特定项或目录。
4. 点击底栏**「核对计划」**查看只读分桶统计，确认无误后再进入独立执行确认（默认移至回收站）。
5. 完成后在**「执行报告」**页查看处理明细、实际可用变化，并可一键**「导出客户版报告」**。

---

## English Documentation

**SpaceMaster (`SpaceSniffer Cleaner`) v2.1.0** is a self-contained portable **Windows (`win-x64`) disk diagnostics and safe cleanup toolkit** (.NET 8 / WPF) designed for computer repair technicians. It runs with zero pre-installed runtime dependencies across both system and data drives to answer: **what takes up space, why it grew recently, what is safe to act on, and how much space will actually be freed immediately**.

### What's New in v2.1.0

- **Frozen Execution Plans & Live Volume Identity Verification**: Plans freeze per-file manifests (`ExpandedFiles`, `PlanId`, `PlanRevision`, `RetainedDuplicates`) and never re-enumerate directories during execution. Live volume checks block disk swaps without UI refresh as `BlockedDriveMismatch`.
- **Strict Retained-Copy Verification**: Before deleting a duplicate file, the retained copy is verified for existence, non-reparse state, size, timestamp, distinct `PhysicalFileId`, partial hash, and full SHA-256—blocking same-size/same-timestamp tampering and hard-link aliases (`SkippedRetainedCopyMissing` / `SkippedRetainedCopyChanged`).
- **Centralized Read-Only Asset Protection & Per-File Mode Isolation**: `ReadOnlyAssetPolicy` protects `.vhdx`/`.vhd`/`.vmdk`/`.vdi`/`.qcow2`, AI model weights (`.safetensors`/`.gguf`/`.ckpt`/`.pt`/`.pth`/`.onnx` and AI folders >=100 MiB), partial downloads, sparse files, cloud placeholders, and unclassified directories, applying the strictest policy on merge. `PermanentDeleteVerifiedRebuildableOnly` isolates modes strictly per file.
- **Hardened Dialog, Recursive Dup-Dir Matching & Snapshot Comparability**: Confirmation dialog separates special maintenance actions from ordinary-file options and drops silent long-path fallback; duplicate directory `IsExactMatch` compares recursive relative trees and full SHA-256; snapshot diffs enforce normalized profile name, `TraversedEntireDrive`, `FilterExpression`, bidirectional `IsElevated`, `BudgetExceeded`, and `SkippedRegionCount`.
- **Redacted Reports & Restored Technician Views**: Technical JSON reports redact personal paths by default (handling both `\` and JSON-escaped `\\`), with `--include-full-paths` opt-in on CLI. Restores the `SpaceSniffer` export details sub-view, adds a 7th **Diagnostics & Protection** tab (external tools, installed apps protection, protected paths), adds `[Set as Retained Copy]` for duplicate groups, and syncs search across tabs.

### Highlights from v2.0.0

- **Centralized Versioning (`2.1.0`)**: Defined in [Directory.Build.props](Directory.Build.props) and surfaced in the WPF window title/header badge and CLI `--version`.
- **Standalone Built-In Scan Engine (No External Export Dependency)**:
  - Three profiles: **Quick (`quick`)**, **Deep (`deep`)**, and **Exhaustive (`exhaustive`)**.
  - Single-pass streaming metadata traversal (`MoveNext`-safe error isolation, 3-state reparse point detection, cloud placeholder skip without triggering downloads, no 50/300 truncation).
  - Structural attribution for relocated/custom data-drive caches (refuses recommending bare `Cache` folder names), small-file cluster aggregation (by both size and file count without parent-child double counting), download-fragment/active-write detection, and honest space accounting (coverage %, sparse savings, hard-link deduplication, accounting conflict detection).
- **Hardened Cleanup Safety (P0 / P1 Regressions Fixed)**:
  - **Drive/Volume Guard**: Binds volume `GUID` + serial and scan generation; switching drives, cancelling scans, or swapping removable media on the same drive letter immediately invalidates stale selections and plans.
  - **Per-File Manifest Pruning**: Unclassified large directories are strictly read-only (`L0_ReadOnly`). Cleanable directories expand to per-file manifests that prune protected subtrees, personal folders, reparse points, and unknown-attribute paths.
  - **Duplicate Copy Retention**: Unified cross-tab selection deduplicates by physical key/path and locks at least one retained physical copy per duplicate group.
  - **Recycle / Empty Mutual Exclusion**: Both planner and executor reject combining "Move to Recycle Bin" and "Empty Recycle Bin" on the same drive in one batch.
  - **Read-Only Review vs. Execution**: Preview is strictly read-only; execution defaults to `MoveToRecycleBin` (recoverable). Permanent deletion of verified rebuildable caches requires explicit opt-in, and confirmation buttons never bind Enter (`IsDefault="False"`). Built-in retention periods (7 days temp / 30 days logs & dumps) and partial audit reports on mid-run cancellation.
- **Extended Rule Packs & Detectors**:
  - Additional packs covering browsers/WebView2, QQ/DingTalk/Feishu/WPS, Adobe/OBS, AMD/Intel shaders, Epic/Battle.net, and NuGet/Cargo/Go (all default unselected and require explicit confirmation).
  - Read-only discovery for virtual disks (`VHDX`/`WSL2`/`Docker`/emulators) and local AI models (`Ollama`/`HuggingFace`/`LM Studio`/`ComfyUI`, hard-link deduplicated).
  - Suspected duplicate directory grouping (`ExactMatch` vs `PartialOverlap`) and 4-sentence technician explanations (owner, evidence, impact, suggested action).
- **Snapshot Diffing, Customer Isolation & Redacted Reports**:
  - Volume snapshot baseline comparison with strict comparability checks (`VolumeId`, `CanonicalRoot`, `RulesVersion`, elevation).
  - Exclusions and technician threshold profiles isolated by `customer + volume`.
  - Redacted client-friendly Markdown summary reports (masking usernames, personal directories, and filenames) plus full technical JSON exports.

### Safety Boundaries & Guardrails

1. **System Critical Subtrees**: `Windows\System32`, `SysWOW64`, `WinSxS` (direct edits), `Windows\Installer`, `Windows\Boot`, `Program Files`, `Program Files (x86)`, `ProgramData\Package Cache`, `System Volume Information`, `Recovery`, `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`.
2. **Dynamic Installed Software Protection**: Protects registry-referenced `InstallLocation` / `FallbackInstallDir` from 32/64-bit `HKLM`/`HKCU` uninstall hives, plus security/AV/driver/runtime directories.
3. **Personal Data on Any Drive**: `Desktop`, `Documents`, `Downloads`, `Pictures`, `Videos`, `Music`, `Favorites`, `OneDrive`, `WeChat Files`, `xwechat_files`, `Tencent Files`, browser credentials/history/bookmarks/cookies/extensions/IndexedDB, `kingsoft\office6\backup`, `pnpm\store` (except explicit `tmp`), `AndroidStudio*\caches`, `JetBrains\*\caches`.
4. **Hard Invariants**: Never traverses symlinks/junctions, never passes `/ResetBase` to DISM or `/all` to `vssadmin`, never mutates the registry or forcibly uninstalls normal software.

### Build, Test & Portable Publish

```powershell
# Build entire solution (Release)
dotnet build .\SpaceSnifferCleaner.sln -c Release

# Run automated unit tests (excluding real-drive integration tests)
dotnet test .\SpaceSnifferCleaner.sln -c Release --no-build --filter "FullyQualifiedName!~RealDriveDryRunTests&FullyQualifiedName!~SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable"

# Publish self-contained portable bundle to an isolated folder
powershell -ExecutionPolicy Bypass -File .\build\publish-portable.ps1 -Configuration Release -Runtime win-x64 -OutputDir ".\dist\SpaceSnifferCleaner-v2.1-win-x64"
```

> **Release Asset Note**: `SpaceMaster-v2.1.0-win-x64.zip` is self-contained (no .NET runtime required) and **omits the third-party `tools\SpaceSniffer.exe` binary**. The built-in v2.1.0 scan engine works standalone; optionally place `SpaceSniffer.exe` inside `tools\` to enable external treemap export.

### CLI Usage (`SpaceSnifferCleaner.Cli.exe` — Read-Only)

| Flag | Description |
|---|---|
| `--scan` | Run non-destructive diagnostic scan on target drive |
| `--drive <LetterOrRoot>` | Target drive letter or root (e.g., `C` or `D:\`), default `C` |
| `--profile <mode>` | Scan profile: `quick` \| `deep` \| `exhaustive` |
| `--large-file-mib <int>` | Override large-file threshold (`>= 8` MiB) |
| `--duplicate-min-kib <n>` | Override duplicate minimum size threshold (`>= 64` KiB) |
| `--age-days <int>` | Override stale/old file age threshold (`>= 1` day) |
| `--dry-run` | Simulate cleanup plan without modifying disk or registry |
| `--filter <expr>` | Optional SpaceSniffer filter expression (e.g., `"*.log;>50mb"`) |
| `--report <jsonPath>` | Write technical JSON scan & dry-run audit report (personal paths redacted by default) |
| `--include-full-paths` | Include unredacted paths and filenames in technical `--report` JSON |
| `--client-report <mdPath>` | Write redacted client-friendly Markdown summary report |
| `--baseline-in <path>` | Compare scan against an existing volume snapshot baseline |
| `--baseline-out <path>` | Save current volume snapshot baseline for future growth diff |
| `--no-spacesniffer` | Skip `SpaceSniffer.exe` export (built-in engine only) |
| `--no-duplicates` | Skip duplicate content hashing scan |
| `--no-dead-files` | Skip stale/old-file heuristics scan |
| `--no-dism` | Skip `DISM /AnalyzeComponentStore` check |
| `--require-elevation` | Exit with code `3` if not running as Administrator |
| `--version`, `-v` | Print CLI version (`2.1.0`) and exit |
| `--help`, `-h` | Show usage help |

**Exit Codes**: `0` Success | `1` Runtime / I/O failure | `2` Invalid arguments | `3` Elevation required.

### Technician Workflow

1. Extract the portable archive and launch `SpaceSnifferCleaner.exe` (starts as standard user; click **"以管理员身份重启"** inside **Diagnostics** when elevation is needed).
2. Pick a drive card and run **Quick Scan** or **Deep Analysis** (optionally enabling **Exhaustive Mode**).
3. Inspect the 3 top rankings and 7 workflow tabs (Recommended / Review / Space Analysis / Duplicates / Old Files / Selected / Diagnostics & Protection), excluding items or folders as needed.
4. Click **Review Plan** for the read-only bucketed summary, then proceed to separate execution confirmation (defaults to Move to Recycle Bin).
5. Review outcomes and actual drive delta in the **Execution Report** tab and optionally export a redacted client Markdown report.

# SpaceMaster

**面向电脑维修技师的 Windows 便携式磁盘诊断与安全清理工具（.NET 8 / WPF）**

[English](#english) ｜ [概览](#概览) ｜ [快速开始](#快速开始) ｜ [更新日志](#更新日志) ｜ [安全模型](#安全模型) ｜ [版本历史](#版本历史)

![version](https://img.shields.io/badge/version-2.6.0-2563eb)
![platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0ea5e9)
![dotnet](https://img.shields.io/badge/.NET-8%20WPF-512bd4)
![tests](https://img.shields.io/badge/tests-706%20passing-16a34a)
![portable](https://img.shields.io/badge/portable-no%20install-64748b)

解压即用，目标机无需安装 .NET 运行时。内置扫描引擎可独立完成诊断，也可调用 SpaceSniffer 生成矩形树图做交叉验证。

---

## 概览

现场诊断通常要求在十分钟内给出四类结论，SpaceMaster 对应提供以下能力：

| 诊断问题 | 实现方式 |
| --- | --- |
| 空间占用分布 | 三档扫描（快速 / 深度 / 穷举）、应用归组、硬链接去重；覆盖率、稀疏节省与统计冲突在报告中逐项说明，不做静默合并 |
| 容量近期增长 | 卷快照基线差分；校验卷标识与扫描覆盖范围，未覆盖的目录不计入已清理量 |
| 可清理范围 | 清理资格与只读定位分两条通路；输出逐文件清单，经冻结计划与受保护目录剪枝后才允许执行 |
| 可释放容量 | 逻辑大小、磁盘分配量、拟回收量与立即释放量分别统计，口径不合并 |

---

## 快速开始

1. 在 [Releases](https://github.com/Highlook/SpaceMaster/releases/latest) 下载 `SpaceMaster-v2.6.0-win-x64.zip`（约 70 MB）。
2. 解压到 U 盘或本地任意目录，运行 `SpaceMaster.exe`，普通用户权限即可启动。
3. 选择磁盘 → 快速扫描或深度分析 → 核对计划（只读）→ 执行确认 → 查看执行报告。

涉及管理员权限的系统维护项（Windows 更新缓存、传递优化、还原点、DISM 组件清理）在界面中单独分组，默认不勾选，且须与普通文件回收分批执行。

---

## 更新日志

### v2.6.0

本版完成原生 Windows 11 Fluent 桌面界面重塑、`SpaceMaster.exe` 品牌升版、实时扫描遥测与阶段耗时留底，保持核心清理算法与三段安全模型零改动。

- **品牌与原生 Fluent 外壳**：主程序升版 `2.6.0` 并改名为 `SpaceMaster.exe`（保留 `SpaceSnifferCleaner.Core.dll`、`SpaceSnifferCleaner.Cli.exe` 及外部工具 `SpaceSniffer` 原名不变）；集成 Logo 方案 A（矢量标题栏 + 16/24/32/48/64/256 多尺寸 `.ico`）；采用一体化 Mica 壳层、单轴 `NavigationView` 导航（收纳全部 15 个二级页面并兼容旧索引）、轻量 `AboutWindow` 及 **跟随系统 / 浅色 / 深色** 三态主题引擎（Win11 深色标题栏同步，只读版零配置落盘）。
- **首页与实时扫描遥测**：单套磁盘卡片 + `快速 / 深度 / 穷举` 三档一跳分段控件；Core 接入 `VolumeInventoryEngine.BuildInventory` 节流（`≤5 次/秒`）只读进度回调与 Rules 60%–76% 规则名/序号心跳，并将各阶段真实 `Stopwatch` 耗时记入既有 `StageStatusInfo.DurationMs`（零持久化 Schema 变更）；前端展示吞吐折线、当前读取路径、最近目录流、5 项 KPI、`>5s` 停滞告警与 `≤1s` 取消响应。
- **清理核对、防误触与分批护栏**：清理项精简为 4 列语义徽标表 + 右侧详情 Inspector（禁止排除维护项与盘符根目录）+ 快扫 0 推荐空态；重做 `ConfirmationDialog`（两步指示、消除单选回收站 `0 B` 矛盾、隐藏全 0 卡片、永久删除可重建缓存就地零跳变高亮并实时切换红标、高危/永久复选框 `DockPanel` 拆分仅点方框生效、`Enter` 永不触发执行）；新增居中 `BatchSplitDialog` 分批选择弹窗与执行报告「继续处理下一批」。
- **空间分析、诊断脱敏与响应式**：空间分析增加 5 色空间分布条卡与全视图空态/上下文底栏；诊断页默认隐藏完整本地 `SpaceSniffer.exe` 路径（收进可展开详情），并在展示层本地化跳过/DISM 英文警告；全部窗口启用 `UseLayoutRounding`/`SnapsToDevicePixels`，完整适配 `960×620`、`1024×720`、`1280×800`、`1366×768`、`1920×1080` 及 `100%/150%` DPI，只读版保持全同构与高对比度禁用态。
- **测试与整改复验**：除初始 `V260UiAndTelemetryTests`（9 项）外，另增整改回归 `V260RemediationR1Tests`（16 项，覆盖操作状态隔离、确认弹窗容量一致性与混排公式、窗体级 `Enter` 拦截与 `16×16` 方框热区、分批异步重建与延后队列生命周期、`重新扫描` 沿用上次档位、`910×480` DIP 动态工作区适配、分阶段遥测语义/停滞恢复/Rules 中途取消延迟、主题落盘与合成哨兵路径零泄露、中文本地化及运行期加载模块探针）。源码标准回归 **706/706**（原 690 + 新 16），源码只读专项 **194/194**（原 181 + 新 13）；独立发布包实加载复验与双包重发布一致性见下方“验证状态”。

### v2.5.4

本版为 v2.5.3 独立复验所列 21 个失败场景的逐项闭环，另含 6 项界面修复与 29 项新增测试。

- **隐私与分享**：默认报告在自由文本边界不再残留个人标记（英文句点邮箱、带目录的卷 GUID、反引号内容、中英文标点混排、UNC 路径）；人工备注的确认预览与导出内容一致，不再出现预览未显示却写入分享包的情况；`redactPersonalInfo: false` 本地技师模式仍保留原始信息。
- **会话与卷隔离**：预先取消时进度为 0；受控晚取消、切盘、同盘符换卷返回后，旧报告失效、运行状态释放，可立即重新自检；导出目录与人工备注按会话隔离。
- **校验与统计**：目标盘缺失时 GUI 与自检命令不可用并提示请求的盘符；清单中的矛盾属性被拒绝；缺盘深度档两项汇总为 `BLOCKED`，合计 23。
- **界面**：复选框与按钮间距、自检表与人工表同屏、分隔条行高与方向、状态列宽与结果列换行、备注框可聚焦、受控快速扫描的进度与取消入口。
- **测试**：新增 WPF 工程用例 28 项、CLI 工程用例 1 项；接入独立验收用例 `Independent253`、`Independent254`。

### v2.5.1

本版针对第三方独立验收暴露的 21 个内部包失败场景与 4 个只读包失败场景做根因整改。

- **只读形态底层隔离（P0）**：`SpecialCleanupHandlers`、`DismComponentStoreAnalyzer`、`HandleBoundFileDeleter`、`RecycleBinService` 等全部写入入口接入 `ProductBuildPolicy.IsReadOnlyDiagnosticBuild` 校验。只读构建下不执行系统命令、不启动 Shell、不做删除或移动，统一返回 `BlockedReadOnlyDiagnosticBuild`；只读查询不受影响。
- **报告结构化脱敏（P0）**：`DiagnosticReportExporter` 与 CLI 在序列化前对 `RedactScanReport` / `RedactAuditReport` / `RedactPlan` / `RedactSnapshotDiff` 做结构化脱敏，并配合 JSON 感知的文本脱敏，覆盖客户版、技术版与 CLI 三条通道；保留系统核心 DLL 名，`redactPersonalInfo: false` 为显式开关。
- **审计落盘预检与故障事实保全（P0）**：新增 `ValidateDestinationWritable`，将权限与路径错误与文件名碰撞区分开；非 Dry-Run 在第 0 项之前预检落盘路径，失败返回 `BlockedAuditDestinationUnavailable`，不残留上一份报告。落盘前冻结内存报告，失败时标记 `AuditPersistenceFailed=true`；中途异常保留已完成记录、未执行项标记为 `NotStarted` 后原样抛出。界面顶部以琥珀色告警提示，并提供“补存审计报告”命令。
- **预览、批准、执行与审计一致性（P0）**：由 `PreviewPolicyOnFrozenPlan` 提供只读预览（`AuthorizationStage = ReadOnlyPreview`）；非 Dry-Run 执行必须持有 `FinalApproved` 计划，且请求模式与批准计划一致，否则零命令拒绝（`BlockedNoApprovedPlan` / `BlockedPlanNotApproved` / `BlockedPlanPolicyMismatch`）。
- **`wuauserv` 状态机与取消恢复（P0）**：`ParseServiceState` 对冲突多状态行与未知状态按 fail-closed 处理，返回 `Unknown`；停止服务退出或取消时，先在 `finally` 中用有界 `sc query` 确认真实状态，已在运行或状态不明时不发送 `sc start`，并在审计中输出人工恢复指引。
- **可重建缓存的删除依据（P0）**：移除通用、媒体与脚本类扩展名白名单（`.bin`、`.tmp`、`.cache`、`.dat`、`.jpg`、`.png` 等），改为依据引擎原生目录结构与命名判定（`f_[0-9a-f]{6}`、`data_[0-9]+`、`index`、`the-real-index`、`thumbcache_*.db` 等）及专用编译缓存后缀（`.v8cache`、`.dxbc`、`.cso`、`.whl` 等）；无法归类的文件默认保持可恢复或直接阻断。
- **容量解析与报告本地化（P1）**：严格校验欧美数字格式（`0,5 GB` → 512 MiB、`1,024 KB` → 1 MiB、`0 blocks` → 记为未知并拒绝）；补全中文状态映射（如 `FailedServiceQuery` → “服务查询失败，未执行”）；内部版与只读候选版的 `PORTABLE_README.txt` 完全拆分，只读包不含任何清理执行指引。

新增 27 项边界与异常回归用例：`V251ReadOnlyAndRedactionTests` 8 项、`V251AuditFaultPreservationTests` 5 项、`V251ConsistencyServiceEvidenceAndParsingTests` 14 项。

---

## 核心能力

**扫描与诊断**

- 单次流式元数据遍历，`MoveNext` 级异常隔离，三态重解析点检测；跳过云端占位文件且不触发下载，不对结果集做 50 / 300 项截断。
- 支持自定义与迁移后的第三方缓存结构归属（不单纯依据 `Cache` 目录名判定）、海量小文件聚簇（占用与文件数双阈值，父子目录不重复计费）、下载分片与活跃写入识别。
- 应用归组、已安装软件清单、DISM 组件存储分析、虚拟盘（VHDX / WSL2 / Docker / 模拟器）与本地 AI 模型权重的只读识别（硬链接去重）。
- 疑似重复目录聚合，区分完全相同与部分重叠；执行前校验保留副本存在性、非重解析点、大小、时间戳、`PhysicalFileId`、头尾哈希与完整 SHA-256。

**清理执行**

- 卷身份绑定（`GUID` + 序列号）与扫描代次：切盘、取消扫描、同盘符更换移动盘后，旧结果与旧计划立即失效（`BlockedDriveMismatch`）。
- 未归类的大目录强制只读定位；可清理目录展开为逐文件清单，遇到受保护子树、个人目录或重解析点时直接剪枝。
- 句柄绑定删除：`VerifyAndDeletePermanentlyByHandle` 先按文件句柄复核身份再删除，规避路径替换（TOCTOU）风险。
- 默认移入回收站以保留恢复能力；永久删除仅限已核实可重建的缓存；回收与清空回收站不允许同批混排。
- 内置保留期（临时文件 7 天，日志与转储 30 天）；中途取消或异常会生成含未开始项的部分审计报告。

**报告与交付**

- 客户版 Markdown 脱敏报告（隐藏用户名、个人目录与私人文件名）与技术版 JSON 报告，技术版可选 `--include-full-paths`。
- 按“客户 + 卷”隔离的排除规则与技师阈值；支持卷快照基线差分。
- 审计结果表可按全部 / 已处理 / 跳过失败 / 安全拦截 / 未开始 / 需人工恢复筛选，并保留本次会话的历史报告。

---

## 安全模型

写入路径分三段控制：定位阶段剪枝、计划阶段冻结与授权、执行阶段句柄复核。任一段不满足即整体拒绝执行，不提供“警告后继续”的通道。

| 层级 | 内容 |
| --- | --- |
| 系统关键目录 | `System32`、`SysWOW64`、`WinSxS`（直接修改）、`Windows\Installer`、`Windows\Boot`、`Program Files*`、`ProgramData\Package Cache`、`System Volume Information`、`Recovery`、`pagefile.sys` / `hiberfil.sys` / `swapfile.sys` |
| 已安装软件 | 读取 32/64 位 `HKLM` / `HKCU` 卸载项中的 `InstallLocation` / `FallbackInstallDir`，并保护安全软件、驱动与运行库目录 |
| 个人数据 | `Desktop`、`Documents`、`Downloads`、`Pictures`、`Videos`、`Music`、`Favorites`、`OneDrive`、`WeChat Files`、`xwechat_files`、`Tencent Files`、浏览器凭据/历史/书签/Cookie/扩展/IndexedDB、`kingsoft\office6\backup`、`pnpm\store`、`AndroidStudio*\caches`、`JetBrains\*\caches` |
| 只读资产 | `.vhdx` / `.vhd` / `.vmdk` / `.vdi` / `.qcow2`、AI 模型权重（`.safetensors` / `.gguf` / `.ckpt` / `.pt` / `.pth` / `.onnx` 等）、未完成下载、稀疏文件、云占位符 |
| 硬不变量 | 不跟随符号链接与联接点；不向 DISM 传 `/ResetBase`、不向 `vssadmin` 传 `/all`；不修改注册表；不强制卸载正常软件 |

**只读诊断形态**：源码保留 `-p:ReadOnlyDiagnosticBuild=true` 编译开关，可自行构建零写入能力的只读候选包（`READONLY_DIAGNOSTIC_CANDIDATE`）。本仓库 Release 仅提供标准便携版。

---

## 验证状态

| 验证项 | 结果 |
| --- | --- |
| 源码构建（Release 全量非增量） | 0 错误 / 1 警告（冻结原件 `WorkflowAcceptance.cs` 的既有 `xUnit2031`） |
| 源码回归测试（Source — 标准） | 706 / 706 通过（0 失败 0 跳过；原 690 + R1 新增 16） |
| 源码回归测试（Source — 只读） | 194 / 194 通过（0 失败 0 跳过；`SSC_EXPECT_READONLY_BUILD=1`，原 181 + R1 新增 13） |
| 发布包 DLL 实加载复验（Published DLL — 标准） | 706 / 706 通过（0 失败 0 跳过）；以 `SpaceMaster-v2.6.0-win-x64` 发布件实加载执行 `vstest`，运行时加载路径、版本与 SHA-256 经探针核对，见当批次 `published-dll-tests/` |
| 发布包 DLL 实加载复验（Published DLL — 只读） | 194 / 194 通过（0 失败 0 跳过）；以 `SpaceMaster-v2.6.0-readonly-win-x64` 发布件实加载执行 `vstest`，只读标志与运行时 SHA-256 经探针核对，见当批次 `published-dll-tests/` |
| 双包独立重发布一致性 | 两种便携版各 470 / 470 个负载文件与清单逐字节一致（清单本身另计）；核心 DLL/EXE SHA-256 比对见当批次 `publish/reproducibility-check.txt` |
| 本机桌面截图与 DPI 验证 | 已覆盖 `1280×800`、`1024×720`、`960×620`、`1920×1080` 及 `910×480` DIP @ 150% DPI 工作区适配截图 |
| 真实客户机破坏性清理交互 | 未验证：`wuauserv` SCM 启停边界、回收站还原、`vssadmin` / DISM / 传递优化的实际效果、大规模冷热盘基准 |

自动化测试全部通过仅说明隔离夹具与模拟接口符合预期，不代表可在客户机执行无人值守清理。客户机上的清理权限应以实机或可回滚虚拟机的验证结果为准。

---

## 项目结构

```text
SpaceMaster/
├── Directory.Build.props                 # 统一版本号（2.6.0）与只读构建开关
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
│   ├── SpaceSnifferCleaner.App/          # WPF 桌面端（SpaceMaster.exe）
│   └── SpaceSnifferCleaner.Cli/          # 只读命令行诊断（SpaceSnifferCleaner.Cli.exe）
└── tests/
    ├── SpaceSnifferCleaner.Tests/        # Core 与 CLI（非集成用例）
    └── SpaceSnifferCleaner.App.Tests/    # ViewModel、执行边界、验收与回归
```

---

## 构建、测试与发布

```powershell
# 编译（Release）
dotnet build .\SpaceSnifferCleaner.sln -c Release

# 运行非集成测试（排除依赖真实磁盘与外部工具的用例）
dotnet test .\SpaceSnifferCleaner.sln -c Release --no-build --filter "FullyQualifiedName!~RealDriveDryRunTests&FullyQualifiedName!~SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable"

# 打包标准便携版
powershell -ExecutionPolicy Bypass -File .\build\publish-portable.ps1 -Configuration Release -Runtime win-x64 -OutputDir ".\dist\SpaceMaster-v2.6.0-win-x64"

# 打包只读诊断候选版（零写入能力，本地自用）
powershell -ExecutionPolicy Bypass -File .\build\publish-portable.ps1 -Configuration Release -Runtime win-x64 -OutputDir ".\dist\SpaceMaster-v2.6.0-readonly-win-x64" -ReadOnlyCandidate
```

环境要求：.NET 8 SDK、Windows 10/11 x64。发布包自带运行时，目标机无需安装 .NET。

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

## 使用流程

1. 解压后运行 `SpaceMaster.exe`；需要系统维护时，在「报告与工具 → 诊断信息」页点击“以管理员身份重启”。
2. 选择磁盘，执行快速扫描或深度分析（可勾选“技师穷举模式”）。
3. 在 7 个工作流页（推荐清理 / 需核实 / 占用分析 / 重复组 / 旧文件 / 已选 / 诊断与保护）逐项核对，可排除目录或指定保留副本。
4. 核对计划：查看只读分桶统计（可执行量、待确认、需权限、安全拦截、剪枝与跳过计数），确认后进入独立的执行确认。
5. 执行完成后查看审计报告；若报告落盘失败，顶部告警会保留本批内存结果并提供“补存审计报告”。

---

## 版本历史

| 版本 | 日期 | 备份内容 |
| --- | --- | --- |
| [v2.6.0](https://github.com/Highlook/SpaceMaster/releases/tag/v2.6.0) | 2026-12-30 | 源码快照 + 软件包 + 更新日志（当前 Latest，正式版） |
| [v2.5.4](https://github.com/Highlook/SpaceMaster/releases/tag/v2.5.4) | 2026-12-29 | 源码快照 + 软件包 + 更新日志（正式版） |
| [v2.5.3](https://github.com/Highlook/SpaceMaster/releases/tag/v2.5.3) | 2026-12-28 | 源码快照 + 软件包（过渡版：已通过验收，非稳定版） |
| [v2.5.2](https://github.com/Highlook/SpaceMaster/releases/tag/v2.5.2) | 2026-12-28 | 源码快照 + 软件包（过渡版：已通过验收，非稳定版） |
| [v2.5.1](https://github.com/Highlook/SpaceMaster/releases/tag/v2.5.1) | 2026-12-28 | 源码快照 + 软件包 + 更新日志 |
| [v2.5.0](https://github.com/Highlook/SpaceMaster/releases/tag/v2.5.0) | 2026-12-28 | 源码快照 + 软件包 + 更新日志 |
| [v2.4.0-bin](https://github.com/Highlook/SpaceMaster/releases/tag/v2.4.0-bin) | 2026-12-28 | 仅软件包（开发期未单独提交源码） |
| [v2.3.0-bin](https://github.com/Highlook/SpaceMaster/releases/tag/v2.3.0-bin) | 2026-12-28 | 仅软件包（同上） |
| [v2.2.0-bin](https://github.com/Highlook/SpaceMaster/releases/tag/v2.2.0-bin) | 2026-12-28 | 仅软件包（同上） |
| [v2.1.0](https://github.com/Highlook/SpaceMaster/releases/tag/v2.1.0) | 2026-12-26 | 源码快照 + 软件包 |
| [v2.0.0](https://github.com/Highlook/SpaceMaster/releases/tag/v2.0.0) | 2026-12-26 | 源码快照 + 软件包 |

带 `-bin` 后缀的标签仅承载构件包，不代表该版本的源码快照；使用 `git checkout <标签>` 可恢复 v2.1.0 及以后任意版本的完整源码。

---

## 已知限制与后续计划

- 真实 Windows 主机与桌面交互尚未验收，客户交付前需在可回滚环境实测服务启停、回收站还原、还原点与 DISM 路径。
- 扫描性能仅在小规模合成夹具与个人磁盘上测过，未做 TB 级冷热盘基准。
- 不代执行软件卸载、不修改注册表、不强制结束进程；残留模块分析计划在下一版本以只读形式起步。
- 版本路线与阶段计划见 [SPACEMASTER_ROADMAP.md](SPACEMASTER_ROADMAP.md) 与 [SPACEMASTER_FIRST_90_DAYS.md](SPACEMASTER_FIRST_90_DAYS.md)。

---

## English

**SpaceMaster** is a self-contained portable **Windows (x64) disk diagnostics and safe cleanup toolkit** for computer repair technicians (.NET 8 / WPF). Extract and run; no .NET runtime installation is required on the target machine.

It supports the four conclusions a technician usually needs within ten minutes: **what occupies the space, why the volume grew, what is actually safe to act on, and how much will be released immediately**. Logical size, allocated size, planned recycle bytes and immediate release are reported as separate figures.

### Highlights in v2.6.0

- **Native Windows 11 Fluent shell & branding**: upgraded main executable to `SpaceMaster.exe` (`v2.6.0`) while preserving `SpaceSnifferCleaner.Core.dll`, `SpaceSnifferCleaner.Cli.exe`, and `tools\SpaceSniffer.exe`; added Logo Scheme A (vector header + 6-size `.ico`), single-axis `NavigationView`, `AboutWindow`, and a 3-state theme engine (`System / Light / Dark`) with DWM dark title bar sync and zero disk config writes in read-only builds.
- **Live scan telemetry & stage timing**: unified drive cards with a `Quick / Deep / Exhaustive` launch bar, throttled read-only `VolumeInventoryEngine` progress (`<=5/s`), Rules 60%–76% heartbeats, real `StageStatusInfo.DurationMs`, stage-aware rate/stall semantics (`VolumeIndex` disk stall vs neutral `Rules` copy with instant recovery), and fast mid-scan cancellation (`<=1000 ms`).
- **Operation isolation, safety guardrails & responsive layout**: isolated `ActiveOperationKind` (`Idle / Scanning / Planning / DryRun / Executing / Cancelling`) so non-scan flows never claim no files were modified; unified fallback/mixed-batch capacity math preserving non-rebuildable Recycle Bin amounts; added window-level `Enter` guards and explicit `16×16` DIP box-only checkboxes in `ConfirmationDialog` and `BatchSplitDialog`; async cancellable batch-split plan rebuild with tracked deferred-batch lifecycle; `RescanLastProfileCommand` honoring the last scan profile; and dynamic `WorkArea` clamping supporting `910×480` DIP (`1366×768 @ 150%` DPI with taskbar).
- **Zero Core algorithm changes**: cleanup rules, `PathGuard`, `CleanupExecutor`, and the 3-stage safety model remain untouched.

### Verification status

| Check | Result |
| --- | --- |
| Release build (`--no-incremental`) | 0 errors / 1 pre-existing warning (`WorkflowAcceptance.cs` `xUnit2031`) |
| Source tests (Standard) | 706 / 706 passed (0 failed, 0 skipped; 690 baseline + 16 R1 remediation tests) |
| Source tests (Read-Only) | 194 / 194 passed (0 failed, 0 skipped; `SSC_EXPECT_READONLY_BUILD=1`; 181 baseline + 13 R1 RO-safe tests) |
| Published DLL regression (Standard & Read-Only) | Verified separately by loading actual published `dist\` DLLs under `dotnet vstest` with runtime SHA-256 probe (see batch `published-dll-tests/`) |
| Independent dual-build reproducibility | Built twice cleanly via `build\publish-portable.ps1` and compared key DLL/EXE SHA-256 hashes (see batch `publish/reproducibility-check.txt`) |
| Customer-PC real cleanup interaction | Not verified (`wuauserv` SCM, Recycle Bin restore, `vssadmin`/DISM, TB-scale drives) |

Passing automated tests only shows that the isolated fixtures and simulated interfaces behave as expected; they do not authorize unattended cleanup on customer machines. Cleanup permissions on a customer machine should be based on results from a real host or a rollback-capable virtual machine.

### Quick start

1. Download `SpaceMaster-v2.6.0-win-x64.zip` from [Releases](https://github.com/Highlook/SpaceMaster/releases/latest).
2. Extract anywhere (a USB drive works) and run `SpaceMaster.exe`.
3. Select a drive → Quick Scan or Deep Analysis → Review Plan (read-only) → separate execution confirmation → Execution Report.

### CLI (strictly read-only)

```powershell
SpaceSnifferCleaner.Cli.exe --scan --drive C --profile deep --dry-run --report C:\Users\Public\ss_dryrun.json --client-report C:\Users\Public\client.md
```

Flags: `--scan`, `--drive`, `--profile quick|deep|exhaustive`, `--large-file-mib`, `--duplicate-min-kib`, `--age-days`, `--dry-run`, `--filter`, `--report`, `--include-full-paths`, `--client-report`, `--baseline-in`, `--baseline-out`, `--no-spacesniffer`, `--no-duplicates`, `--no-dead-files`, `--no-dism`, `--require-elevation`, `--version`, `--help`.

Exit codes: `0` success ｜ `1` runtime or I/O failure ｜ `2` invalid arguments ｜ `3` elevation required.

### Safety invariants

Symlinks and junctions are never traversed; `/ResetBase` is never passed to DISM and `/all` never to `vssadmin`; the registry is never modified; installed software is never force-uninstalled. The default action is move-to-recycle-bin, and recycling and emptying the recycle bin are mutually exclusive within one batch.

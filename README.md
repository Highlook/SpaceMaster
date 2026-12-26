# SpaceMaster (SpaceSniffer Cleaner) v2.0.0

面向专业电脑维修技师的 **Windows (`win-x64`) 便携式磁盘深度诊断与安全清理工具**（.NET 8 / WPF）。免安装运行环境，可同时深入分析系统盘与数据盘，快速说清“**谁占空间、最近为什么变大、哪些确实可处理、处理后能马上腾出多少**”。

---

## v2.0.0 核心特性

- **统一版本号管理（`2.0.0`）**：通过 [Directory.Build.props](Directory.Build.props) 集中定义，同步显示于 WPF 窗口标题/顶部徽章及 CLI `--version`。
- **独立内置磁盘扫描引擎（不依赖外部导出）**：
  - 提供三档扫描模式：**快速扫描（`quick`）**、**深度分析（`deep`）**、**技师穷举（`exhaustive`）**。
  - 单次流式元数据遍历（`MoveNext` 级异常隔离、三态重解析点检测、跳过云端占位文件且不触发下载、无 50 / 300 项结果截断）。
  - 数据盘自定义/迁徙缓存结构归属（拒绝仅凭 `Cache` 目录名误报推荐）、海量小文件堆积聚簇（占用量与文件数双阈值，父子不重复计费）、下载分片与活跃写入识别，以及诚实空间核算（覆盖率、稀疏节省、硬链接去重、统计冲突提示）。
- **加固清理安全底座（P0 / P1 全面回归修复）**：
  - **防错盘**：绑定真实卷标识（`GUID` + 序列号）与扫描会话代次；切盘、取消或同盘符更换移动盘后，旧结果与旧计划立即失效。
  - **防越界**：未归类大目录强制为只读定位（`L0_ReadOnly`）；允许清理的目录统一展开为逐文件清单，遇受保护子树、个人目录、重解析点或未知属性立即剪枝。
  - **重复组留一份**：跨页统一选择存储按物理键与路径去重，锁定保留副本防止跨分类误删或重复计量。
  - **回收与清空互斥**：计划器与执行器双重拒绝同盘混排“移至回收站”与“清空回收站”。
  - **只读核对与执行确认分离**：预览固定只读，默认处理方式为“移至回收站”（可恢复）；永久删除需单独勾选已核实可重建缓存，确认按钮不绑定 Enter 默认触发。临时文件/日志/崩溃转储内置保留期（7 天 / 30 天），中途取消生成包含未开始项的部分审计报告。
- **扩展规则包与专项检测**：
  - 覆盖浏览器/WebView2、QQ/钉钉/飞书/WPS、Adobe/OBS、AMD/Intel 着色器与 Epic/Battle.net、NuGet/Cargo/Go 等领域（新增规则默认不勾选、需人工确认）。
  - 只读识别虚拟盘（`VHDX`/`WSL2`/`Docker`/模拟器）与本地 AI 模型权重（`Ollama`/`HuggingFace`/`LM Studio`/`ComfyUI`，硬链接去重）。
  - 疑似重复目录聚合（区分完全相同与部分重叠）与技师四句话解释（归谁 / 为何发现 / 处理影响 / 建议动作）。
- **快照差分、客户隔离与脱敏报告**：
  - 支持卷快照基线对比（严格校验卷标识、根路径、规则版本与权限覆盖，避免将少扫目录误报为已清理）。
  - 按 `客户 + 卷` 隔离保存排除规则与技师阈值配置。
  - 一键导出脱敏客户版 Markdown 简明报告（隐藏用户名、个人目录与私人文件名）及完整技术版 JSON。

---

## 安全禁区与护栏

1. **绝不触碰系统关键目录**：`Windows\System32`、`SysWOW64`、`WinSxS`（直接修改）、`Windows\Installer`、`Windows\Boot`、`Program Files`、`Program Files (x86)`、`ProgramData\Package Cache`、`System Volume Information`、`Recovery`、`pagefile.sys`、`hiberfil.sys`、`swapfile.sys`。
2. **动态保护已安装软件**：自动读取 32/64 位 `HKLM`/`HKCU` 卸载项中的 `InstallLocation` / `FallbackInstallDir`，并保护安全软件、驱动与运行库目录。
3. **任何盘符均保护个人数据**：`Desktop`、`Documents`、`Downloads`、`Pictures`、`Videos`、`Music`、`Favorites`、`OneDrive`、`WeChat Files`、`xwechat_files`、`Tencent Files`、浏览器凭据/历史/书签/Cookie/扩展/IndexedDB、`kingsoft\office6\backup`、`pnpm\store`（仅显式例外 `tmp`）、`AndroidStudio*\caches`、`JetBrains\*\caches`。
4. **绝不越界跟随符号链接 / 联接点**，绝不向 DISM 传递 `/ResetBase`，绝不向 `vssadmin` 传递 `/all`，绝不修改注册表或强制卸载正常软件。

---

## 项目目录结构

```text
SpaceMaster/
├── Directory.Build.props                 # 统一版本号 v2.0.0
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
    ├── SpaceSnifferCleaner.Tests/        # Core 与 CLI 单元测试/集成测试（197 项非集成全过）
    └── SpaceSnifferCleaner.App.Tests/    # WPF ViewModel 与弹窗安全测试（6 项全过）
```

---

## 构建、测试与便携版发布

```powershell
# 编译解决方案（Release）
dotnet build .\SpaceSnifferCleaner.sln -c Release

# 运行自动化单元测试（排除依赖真实磁盘/外部工具的集成测试）
dotnet test .\SpaceSnifferCleaner.sln -c Release --no-build --filter "FullyQualifiedName!~RealDriveDryRunTests&FullyQualifiedName!~SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable"

# 发布独立目录便携版（免安装 .NET 运行环境）
powershell -ExecutionPolicy Bypass -File .\build\publish-portable.ps1 -Configuration Release -Runtime win-x64 -OutputDir ".\dist\SpaceSnifferCleaner-v2-win-x64"
```

> **提示**：GitHub Release 附件 `SpaceMaster-v2.0.0-win-x64.zip` 为免安装自包含版本，**不包含第三方 `tools\SpaceSniffer.exe` 本体**。内置 v2.0.0 扫描引擎可完全独立工作；如需启用外部矩形树图（Treemap）导出，可自行将 `SpaceSniffer.exe` 放入解压目录下的 `tools\` 文件夹。

---

## 命令行（CLI）使用说明（严格只读）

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
| `--report <json路径>` | 导出完整技术版 JSON 扫描与模拟审计报告 |
| `--client-report <md路径>` | 导出脱敏客户版 Markdown 简明报告 |
| `--baseline-in <路径>` | 与已有卷快照基线进行空间增长差分对比 |
| `--baseline-out <路径>` | 保存当前卷快照基线供后续对比 |
| `--no-spacesniffer` | 跳过 SpaceSniffer 导出（仅使用内置 .NET 引擎） |
| `--no-duplicates` | 跳过重复文件内容哈希检测 |
| `--no-dead-files` | 跳过陈旧/孤立文件线索检测 |
| `--no-dism` | 跳过 DISM 组件存储分析 |
| `--require-elevation` | 非管理员权限时以退出码 `3` 退出 |
| `--version`, `-v` | 显示版本号（`2.0.0`）并退出 |
| `--help`, `-h` | 显示帮助信息 |

**退出码**：`0` 成功 ｜ `1` 运行/I/O 错误 ｜ `2` 参数错误 ｜ `3` 需要管理员权限。

---

## 技师标准操作流程

1. 解压便携版后双击 `SpaceSnifferCleaner.exe` 启动（标准用户权限启动，需要系统维护时可在「诊断信息」中点击**「以管理员身份重启」**）。
2. 在首屏选择目标磁盘卡片，点击**「快速扫描」**或**「深度分析」**（可按需勾选**「技师穷举模式」**）。
3. 通过顶部三张榜单与 6 个工作流页（推荐清理 / 需核实 / 占用分析 / 重复组 / 旧文件 / 已选）排查占用，支持排除特定项或目录。
4. 点击底栏**「核对计划」**查看只读分桶统计，确认无误后再进入独立执行确认（默认移至回收站）。
5. 完成后在**「执行报告」**页查看处理明细、实际可用变化，并可一键**「导出客户版报告」**。

---

## English Overview

**SpaceMaster (`SpaceSniffer Cleaner`) v2.0.0** is a self-contained portable Windows (`win-x64`) disk diagnostics and safe cleanup toolkit built on .NET 8 / WPF for repair technicians. It combines a standalone single-pass built-in volume inventory engine (`quick` / `deep` / `exhaustive` profiles), relocated cache and small-file cluster discovery, strict P0/P1 safety guardrails (volume GUID/serial validation, per-file manifest pruning, duplicate retained-copy protection, recycle/empty mutual exclusion), snapshot diffing, and redacted client-facing reports.

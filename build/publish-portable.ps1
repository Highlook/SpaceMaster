[CmdletBinding()]
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$OutputDir = "",
    [switch]$ReadOnlyCandidate
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "dist\SpaceSnifferCleaner-$Runtime"
}

$appProj = Join-Path $repoRoot "src\SpaceSnifferCleaner.App\SpaceSnifferCleaner.App.csproj"
$cliProj = Join-Path $repoRoot "src\SpaceSnifferCleaner.Cli\SpaceSnifferCleaner.Cli.csproj"

Write-Host "=== SpaceSniffer Cleaner Portable Publisher ===" -ForegroundColor Cyan
Write-Host "Repository Root : $repoRoot"
Write-Host "Output Directory: $OutputDir"
Write-Host "Configuration   : $Configuration | Runtime: $Runtime | ReadOnlyCandidate: $($ReadOnlyCandidate.IsPresent)"

$extraBuildProps = @()
if ($ReadOnlyCandidate.IsPresent) {
    $extraBuildProps += "-p:ReadOnlyDiagnosticBuild=true"
}

if (Test-Path $OutputDir) {
    Write-Host "Cleaning existing output directory..."
    Remove-Item -Path $OutputDir -Recurse -Force
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

Write-Host "`n[1/4] Publishing SpaceSnifferCleaner.App (WPF GUI)..." -ForegroundColor Yellow
dotnet publish $appProj `
    -c $Configuration `
    -r $Runtime `
    --self-contained true `
    -p:PublishSingleFile=false `
    -p:DebugType=None `
    -p:DebugSymbols=false `
    @extraBuildProps `
    -o $OutputDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed for SpaceSnifferCleaner.App (exit code $LASTEXITCODE)."
}

Write-Host "`n[2/4] Publishing SpaceSnifferCleaner.Cli (Headless CLI)..." -ForegroundColor Yellow
dotnet publish $cliProj `
    -c $Configuration `
    -r $Runtime `
    --self-contained true `
    -p:PublishSingleFile=false `
    -p:DebugType=None `
    -p:DebugSymbols=false `
    @extraBuildProps `
    -o $OutputDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed for SpaceSnifferCleaner.Cli (exit code $LASTEXITCODE)."
}

Write-Host "`n[3/4] Bundling SpaceSniffer.exe..." -ForegroundColor Yellow
$toolsDir = Join-Path $OutputDir "tools"
New-Item -ItemType Directory -Path $toolsDir -Force | Out-Null

$spaceSnifferSources = @(
    "D:\gz\SpaceSniffer.exe",
    "D:\图吧工具箱202601\tools\硬盘工具\SpaceSniffer\SpaceSniffer.exe"
)

$resolvedSpaceSniffer = $null
foreach ($src in $spaceSnifferSources) {
    if (Test-Path $src) {
        $resolvedSpaceSniffer = $src
        break
    }
}

if (-not $resolvedSpaceSniffer) {
    throw "Could not find SpaceSniffer.exe in expected locations: $($spaceSnifferSources -join ', ')"
}

$destSpaceSniffer = Join-Path $toolsDir "SpaceSniffer.exe"
Copy-Item -Path $resolvedSpaceSniffer -Destination $destSpaceSniffer -Force
Write-Host "Copied SpaceSniffer.exe from: $resolvedSpaceSniffer"

# Remove any residual .pdb clutter to keep portable bundle lean
Get-ChildItem -Path $OutputDir -Filter "*.pdb" -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host "`n[4/4] Writing PORTABLE_README.txt and verifying outputs..." -ForegroundColor Yellow
$buildPropsPath = Join-Path $repoRoot "Directory.Build.props"
$pkgVersion = "2.5.2"
if (Test-Path $buildPropsPath) {
    [xml]$propsXml = Get-Content -Path $buildPropsPath -Raw
    $verNode = @($propsXml.Project.PropertyGroup) | ForEach-Object { $_.Version } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1
    if (-not [string]::IsNullOrWhiteSpace($verNode)) {
        $pkgVersion = ([string]$verNode).Trim()
    }
}
if ($ReadOnlyCandidate.IsPresent) {
$portableReadme = @"
SpaceMaster (SpaceSniffer Cleaner) v$pkgVersion（只读诊断候选版 / Read-Only Diagnostic Candidate） — 便携式诊断包 (win-x64)
====================================================================================================

[只读构建声明]
本包通过 -p:ReadOnlyDiagnosticBuild=true 编译。所有文件删除、移入回收站、永久删除及系统维护操作
（Windows Update 清理、传递优化、卷影副本、清空回收站、DISM 清理、Windows.old 外部引导）
均已在执行器、底层维护组件（SpecialCleanupHandlers）、永久删除器、回收站服务、DISM 清理器、
界面、确认对话框与 CLI 层面硬禁用。本包仅用于只读磁盘占用分析与报告导出。

[中文使用步骤]
目录内容：
- SpaceSnifferCleaner.exe      : 便携式 WPF 桌面端（自包含 .NET 8 WindowsDesktop，只读诊断模式）
- SpaceSnifferCleaner.Cli.exe  : 只读命令行诊断与模拟审计工具
- tools\SpaceSniffer.exe       : 可选集成的 SpaceSniffer 矩形树图与导出引擎

操作步骤：
1. 将本文件夹拷贝至 U 盘或目标 Windows 10/11 (x64) 电脑。
2. 双击 SpaceSnifferCleaner.exe 启动（无需提前安装 .NET 运行库；窗口标题标注「只读诊断版」）。
3. 选择目标磁盘卡片，点击「快速扫描」或「深度分析」（可按需开启「技师穷举模式」）。
4. 完成后查看占用明细、或点击「核对计划」进行只读评估（执行按钮在只读版中已禁用）。
5. 点击「导出客户版报告」保存脱敏摘要报告，分享前请人工复核路径与文件名。

允许的本地写入位置：
- 仅限用户显式指定的报告导出路径，以及模拟/只读审计日志目录 %LocalAppData%\SpaceSnifferCleaner\Logs\。
- 不会改动任何被扫描的文件、系统服务、回收站或注册表。

命令行只读示例（默认启用个人路径与受保护文件名脱敏）：
  SpaceSnifferCleaner.Cli.exe --scan --drive C --profile deep --dry-run --report C:\Users\Public\ss_dryrun.json --client-report C:\Users\Public\client.md

隐私说明：CLI 与客户版/默认技术报告均默认脱敏系统用户名、个人目录与受保护文件名；
CLI 提供的 --include-full-paths 仅为本地技师显式排障选项，导出包含完整路径，分享前请务必复核。

----------------------------------------------------------------------------------------------------

[English]
[Read-Only Build Notice]
This bundle was compiled with -p:ReadOnlyDiagnosticBuild=true. All file deletions, Recycle Bin moves,
permanent deletes, and system maintenance handlers (Windows Update, Delivery Optimization, VSS,
Recycle Bin empty, DISM cleanup, Windows.old launch) are hard-disabled across the executor,
underlying components (SpecialCleanupHandlers, HandleBoundFileDeleter, RecycleBinService,
DismComponentStoreAnalyzer), UI, confirmation dialog, and CLI.

Contents:
- SpaceSnifferCleaner.exe      : Portable WPF Desktop GUI (self-contained .NET 8 WindowsDesktop, read-only)
- SpaceSnifferCleaner.Cli.exe  : Read-only diagnostic & dry-run audit CLI
- tools\SpaceSniffer.exe       : Optional SpaceSniffer treemap & export engine

Steps:
1. Copy this folder to a USB drive or target Windows 10/11 (x64) PC.
2. Double-click SpaceSnifferCleaner.exe (no .NET runtime pre-installation required; title shows Read-Only).
3. Select a drive card and run Quick Scan or Deep Analysis (optionally enabling Exhaustive Mode).
4. Inspect disk usage or open Review Plan for a read-only summary (execution button is disabled).
5. Export the redacted client report and review it before sharing externally.

Allowed Local Writes:
- Only user-specified report export files and dry-run/read-only audit logs under %LocalAppData%\SpaceSnifferCleaner\Logs\.
- Never modifies scanned files, Windows services, Recycle Bin contents, or registry keys.

CLI Read-Only Example (redacts user paths and protected basenames by default):
  SpaceSnifferCleaner.Cli.exe --scan --drive C --profile deep --dry-run --report C:\Users\Public\ss_dryrun.json --client-report C:\Users\Public\client.md

Privacy Note: Default client and technical reports redact user names, personal folders, and protected
basenames. The opt-in CLI flag --include-full-paths is strictly for local technician troubleshooting
and must not be shared externally without review.
"@
} else {
$portableReadme = @"
SpaceMaster (SpaceSniffer Cleaner) v$pkgVersion — 内部校验与受控技师包 / Internal Validation Toolkit (win-x64)
====================================================================================================

[受控使用声明]
本包为内部校验与受控技师测试包，**未放行用于客户机无监督自动清理**。
向客户交付只读排查工具时，请使用独立构建的 SpaceSnifferCleaner-v$pkgVersion-readonly-win-x64。

[中文]
目录内容：
- SpaceSnifferCleaner.exe      : 便携式 WPF 桌面端（自包含 .NET 8 WindowsDesktop，免安装运行环境）
- SpaceSnifferCleaner.Cli.exe  : 只读命令行诊断与模拟审计工具
- tools\SpaceSniffer.exe       : 可选集成的 SpaceSniffer 矩形树图与导出引擎

操作步骤（仅限受控测试环境）：
1. 将本文件夹拷贝至测试 Windows 10/11 (x64) 环境或 U 盘。
2. 双击 SpaceSnifferCleaner.exe 启动（无需提前安装 .NET 运行库）。
3. 选择目标磁盘卡片，点击「快速扫描」或「深度分析」（可开启「技师穷举模式」）。
4. 完成后点击「核对计划」查看只读统计；如确需测试执行，须进入独立执行确认（默认移至回收站）。
5. 执行结束后可在「执行报告」页筛选结果，如遇日志目录不可写可点击「补存审计报告」（切勿重复清理）。

命令行只读示例（默认启用脱敏；--include-full-paths 为显式本地完整路径选项）：
  SpaceSnifferCleaner.Cli.exe --scan --drive C --profile deep --dry-run --report C:\Users\Public\ss_dryrun.json --client-report C:\Users\Public\client.md

审计日志：%LocalAppData%\SpaceSnifferCleaner\Logs\

安全边界：严禁删除 System32、WinSxS、Windows\Installer、Package Cache、pagefile/hiberfil/swapfile、
已注册 InstallLocation、个人目录（Desktop/Documents/Downloads/WeChat Files/xwechat_files/Tencent Files）、
浏览器凭据/扩展、pnpm\store 或符号链接/联接点；严禁 /ResetBase、vssadmin /all 及注册表修改。

----------------------------------------------------------------------------------------------------

[English]
[Controlled Use Notice]
This is an internal validation & controlled technician package. **Unattended cleanup on customer PCs
is NOT authorized.** Use SpaceSnifferCleaner-v$pkgVersion-readonly-win-x64 for customer read-only diagnostics.

Contents:
- SpaceSnifferCleaner.exe      : Portable WPF Desktop GUI (self-contained .NET 8 WindowsDesktop)
- SpaceSnifferCleaner.Cli.exe  : Read-only diagnostic & dry-run audit CLI
- tools\SpaceSniffer.exe       : Optional SpaceSniffer treemap & export engine

Steps (Controlled Environments Only):
1. Copy this folder to a Windows 10/11 (x64) test PC or USB drive.
2. Double-click SpaceSnifferCleaner.exe (no .NET runtime pre-installation required).
3. Select a drive card and run Quick Scan or Deep Analysis (optionally enabling Exhaustive Mode).
4. Click Review Plan for the read-only summary; if executing in a controlled test, confirm separately (defaults to Recycle Bin).
5. Review results on the Report tab; if disk logging fails, use Save Report As instead of re-running cleanup.

CLI Read-Only Example (redacts by default; --include-full-paths is opt-in for local full paths):
  SpaceSnifferCleaner.Cli.exe --scan --drive C --profile deep --dry-run --report C:\Users\Public\ss_dryrun.json --client-report C:\Users\Public\client.md

Audit Logs: %LocalAppData%\SpaceSnifferCleaner\Logs\

Safety Boundaries: Never deletes System32, WinSxS, Windows\Installer, Package Cache,
pagefile/hiberfil/swapfile, registered InstallLocation paths, personal folders (Desktop/Documents/
Downloads/WeChat Files/xwechat_files/Tencent Files), browser credentials/extensions, pnpm\store,
or symlinks/junctions; never runs DISM /ResetBase, vssadmin /all, or registry edits.
"@
}

$readmePath = Join-Path $OutputDir "PORTABLE_README.txt"
[System.IO.File]::WriteAllText($readmePath, $portableReadme, [System.Text.UTF8Encoding]::new($false))

$requiredFiles = @(
    (Join-Path $OutputDir "SpaceSnifferCleaner.exe"),
    (Join-Path $OutputDir "SpaceSnifferCleaner.Cli.exe"),
    (Join-Path $OutputDir "tools\SpaceSniffer.exe"),
    $readmePath
)

foreach ($req in $requiredFiles) {
    if (-not (Test-Path $req)) {
        throw "Verification failed: expected portable artifact missing -> $req"
    }
}

$totalFiles = (Get-ChildItem -Path $OutputDir -Recurse -File).Count
$totalSizeMb = [Math]::Round(((Get-ChildItem -Path $OutputDir -Recurse -File | Measure-Object -Property Length -Sum).Sum / 1MB), 2)

Write-Host "`nPortable bundle published successfully!" -ForegroundColor Green
Write-Host "Version    : $pkgVersion"
Write-Host "Location   : $OutputDir"
Write-Host "File Count : $totalFiles"
Write-Host "Total Size : $totalSizeMb MB"
Write-Host "`nAssembly SHA-256 Checksums:" -ForegroundColor Cyan
foreach ($bin in @("SpaceSnifferCleaner.exe","SpaceSnifferCleaner.dll","SpaceSnifferCleaner.Core.dll","SpaceSnifferCleaner.Cli.exe","SpaceSnifferCleaner.Cli.dll")) {
    $binPath = Join-Path $OutputDir $bin
    if (Test-Path $binPath) {
        $hash = (Get-FileHash -Path $binPath -Algorithm SHA256).Hash
        $ver = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($binPath).ProductVersion
        Write-Host ("  {0} ({1}) : {2}" -f $bin, $ver, $hash)
    }
}

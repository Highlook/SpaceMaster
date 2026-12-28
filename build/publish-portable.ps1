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
$pkgVersion = "2.5.0"
if (Test-Path $buildPropsPath) {
    [xml]$propsXml = Get-Content -Path $buildPropsPath -Raw
    $verNode = @($propsXml.Project.PropertyGroup) | ForEach-Object { $_.Version } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1
    if (-not [string]::IsNullOrWhiteSpace($verNode)) {
        $pkgVersion = ([string]$verNode).Trim()
    }
}
$readmeTitleLine = if ($ReadOnlyCandidate.IsPresent) {
    "SpaceMaster (SpaceSniffer Cleaner) v$pkgVersion（只读诊断候选版 / Read-Only Diagnostic Candidate） — 便携式技师工具包 (win-x64)"
} else {
    "SpaceMaster (SpaceSniffer Cleaner) v$pkgVersion — 便携式技师工具包 / Portable Technician Toolkit (win-x64)"
}
$readOnlyBannerNote = if ($ReadOnlyCandidate.IsPresent) {
    "`r`n[只读构建声明] 本包通过 -p:ReadOnlyDiagnosticBuild=true 编译，已在执行器、界面、确认对话框与 CLI 层面硬禁用所有文件删除与系统维护操作，仅允许扫描、只读计划核对、Dry-Run 模拟与脱敏报告导出。`r`n"
} else {
    ""
}
$portableReadme = @"
$readmeTitleLine
====================================================================================================
$readOnlyBannerNote

[中文]
目录内容：
- SpaceSnifferCleaner.exe      : 便携式 WPF 桌面端（自包含 .NET 8 WindowsDesktop，免安装运行环境）
- SpaceSnifferCleaner.Cli.exe  : 只读命令行诊断与模拟审计工具
- tools\SpaceSniffer.exe       : 可选集成的 SpaceSniffer 矩形树图与导出引擎

快速上手：
1. 将本文件夹拷贝至 U 盘或目标 Windows 10/11 (x64) 电脑。
2. 双击 SpaceSnifferCleaner.exe 启动（无需提前安装 .NET 运行库）。
3. 选择目标磁盘卡片，点击「快速扫描」或「深度分析」（可开启「技师穷举模式」）。
4. 完成后点击「核对计划」查看只读统计，再进入独立执行确认（默认移至回收站）。

命令行只读示例：
  SpaceSnifferCleaner.Cli.exe --scan --drive C --profile deep --dry-run --report C:\Users\Public\ss_dryrun.json --client-report C:\Users\Public\client.md

审计日志：%LocalAppData%\SpaceSnifferCleaner\Logs\

安全边界：严禁删除 System32、WinSxS、Windows\Installer、Package Cache、pagefile/hiberfil/swapfile、
已注册 InstallLocation、个人目录（Desktop/Documents/Downloads/WeChat Files/xwechat_files/Tencent Files）、
浏览器凭据/扩展、pnpm\store 或符号链接/联接点；严禁 /ResetBase、vssadmin /all 及注册表修改。

----------------------------------------------------------------------------------------------------

[English]
Contents:
- SpaceSnifferCleaner.exe      : Portable WPF Desktop GUI (self-contained .NET 8 WindowsDesktop)
- SpaceSnifferCleaner.Cli.exe  : Read-only diagnostic & dry-run audit CLI
- tools\SpaceSniffer.exe       : Optional SpaceSniffer treemap & export engine

Quick Start:
1. Copy this folder to a USB drive or target Windows 10/11 (x64) PC.
2. Double-click SpaceSnifferCleaner.exe (no .NET runtime pre-installation required).
3. Select a drive card and run Quick Scan or Deep Analysis (optionally enabling Exhaustive Mode).
4. Click Review Plan for the read-only summary, then confirm execution separately (defaults to Recycle Bin).

CLI Read-Only Example:
  SpaceSnifferCleaner.Cli.exe --scan --drive C --profile deep --dry-run --report C:\Users\Public\ss_dryrun.json --client-report C:\Users\Public\client.md

Audit Logs: %LocalAppData%\SpaceSnifferCleaner\Logs\

Safety Boundaries: Never deletes System32, WinSxS, Windows\Installer, Package Cache,
pagefile/hiberfil/swapfile, registered InstallLocation paths, personal folders (Desktop/Documents/
Downloads/WeChat Files/xwechat_files/Tencent Files), browser credentials/extensions, pnpm\store,
or symlinks/junctions; never runs DISM /ResetBase, vssadmin /all, or registry edits.
"@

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

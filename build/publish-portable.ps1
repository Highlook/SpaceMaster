[CmdletBinding()]
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$OutputDir = ""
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
Write-Host "Configuration   : $Configuration | Runtime: $Runtime"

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
$portableReadme = @"
SpaceMaster (SpaceSniffer Cleaner) v2.0.0 — 便携式技师工具包 (win-x64)
====================================================================

目录内容：
- SpaceSnifferCleaner.exe      : 便携式 WPF 桌面端（自包含 .NET 8 WindowsDesktop，免安装运行环境）
- SpaceSnifferCleaner.Cli.exe  : 只读命令行诊断与模拟审计工具
- tools\SpaceSniffer.exe       : 可选集成的 SpaceSniffer 矩形树图与导出引擎

快速上手（技师工作流）：
1. 将本文件夹拷贝至 U 盘或目标 Windows 10/11 (x64) 电脑。
2. 双击 SpaceSnifferCleaner.exe 启动（无需提前安装 .NET 运行库）。
3. 选择目标磁盘卡片（系统盘或数据盘），点击「快速扫描」或「深度分析」（可展开「技师穷举模式」）。
4. 如需执行系统组件分析（DISM WinSxS）、Windows 更新缓存或卷影副本检查，可在「诊断信息」中点击「以管理员身份重启」。
5. 查看推荐清理、需核实、占用分析、小文件堆积、重复组与旧文件后，点击「核对计划」进行只读预览。
6. 确认无误后进入独立执行确认（默认移至回收站，可随时还原；永久删除需单独勾选）。

命令行只读示例：
  SpaceSnifferCleaner.Cli.exe --scan --drive C --profile deep --dry-run --report C:\Users\Public\ss_dryrun.json --client-report C:\Users\Public\client.md

审计日志位置：
  %LocalAppData%\SpaceSnifferCleaner\Logs\

安全边界：
- 严禁删除 System32、WinSxS（直接修改）、Windows\Installer、ProgramData\Package Cache、
  pagefile/hiberfil/swapfile、已注册 InstallLocation 或符号链接/联接点。
- 严禁删除个人目录（Desktop、Documents、Downloads、Pictures、Videos、Music、OneDrive、
  WeChat Files、xwechat_files、Tencent Files）、浏览器凭据/扩展与 pnpm\store。
- 严禁修改 Windows 注册表、卸载常规软件、向 DISM 传递 /ResetBase 或向 vssadmin 传递 /all。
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
Write-Host "Location   : $OutputDir"
Write-Host "File Count : $totalFiles"
Write-Host "Total Size : $totalSizeMb MB"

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
SpaceSniffer Cleaner — Portable Technician Toolkit (win-x64)
============================================================

Contents:
- SpaceSnifferCleaner.exe      : Portable WPF Desktop GUI (self-contained .NET 8 WindowsDesktop)
- SpaceSnifferCleaner.Cli.exe  : Headless diagnostic & dry-run audit CLI
- tools\SpaceSniffer.exe       : Integrated SpaceSniffer treemap & export engine

Quick Start (Technician Workflow):
1. Copy this entire folder to a USB drive or target Windows 10/11 (x64) PC.
2. Double-click SpaceSnifferCleaner.exe (no .NET runtime pre-installation required).
3. Select the target drive letter (e.g., C:\ or D:\) and click "开始全面扫描".
4. Optional: Click "以管理员身份重启" if you need DISM WinSxS analysis, Windows Update cache
   cleanup, or VSS shadow-copy management.
5. Review L1/L2 candidates, SpaceSniffer large items, duplicates, and dead files.
6. Run "Dry-Run 模拟预览" first or click "执行安全清理..." to open the confirmation dialog.

CLI Dry-Run Verification Example:
  SpaceSnifferCleaner.Cli.exe --scan --drive C --dry-run --report C:\Users\Public\ss_dryrun.json

Audit Logs:
  Saved automatically to: %LocalAppData%\SpaceSnifferCleaner\Logs\

Safety Boundaries:
- Never deletes System32, WinSxS (direct files), Windows\Installer, ProgramData\Package Cache,
  pagefile/hiberfil/swapfile, registry-referenced InstallLocation paths, or symlinks/reparse points.
- Never deletes personal folders (Desktop, Documents, Downloads, Pictures, Videos, Music, OneDrive,
  WeChat Files, xwechat_files, Tencent Files), browser credentials/extensions, or pnpm\store.
- Never modifies the Windows registry or uninstalls normal software.
- Never passes /ResetBase to DISM or /all to vssadmin.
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

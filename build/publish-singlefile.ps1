[CmdletBinding()]
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$OutputDir = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "dist\SpaceSnifferCleaner-SingleFile"
}

$appProj = Join-Path $repoRoot "src\SpaceSnifferCleaner.App\SpaceSnifferCleaner.App.csproj"

Write-Host "=== SpaceSniffer Cleaner Single-File Green Publisher ===" -ForegroundColor Cyan
Write-Host "Repository Root : $repoRoot"
Write-Host "Output Directory: $OutputDir"
Write-Host "Configuration   : $Configuration | Runtime: $Runtime"

$spaceSnifferSources = @(
    (Join-Path $repoRoot "dist\SpaceSnifferCleaner-win-x64\tools\SpaceSniffer.exe"),
    "D:\gz\SpaceSniffer.exe",
    "D:\图吧工具箱202601\tools\硬盘工具\SpaceSniffer\SpaceSniffer.exe"
)

$resolvedSpaceSniffer = $null
foreach ($src in $spaceSnifferSources) {
    if (Test-Path -LiteralPath $src) {
        $resolvedSpaceSniffer = (Resolve-Path -LiteralPath $src).Path
        break
    }
}

if (-not $resolvedSpaceSniffer) {
    throw "Could not find SpaceSniffer.exe in expected locations: $($spaceSnifferSources -join ', ')"
}
Write-Host "Embedding       : $resolvedSpaceSniffer"

if (Test-Path -LiteralPath $OutputDir) {
    Write-Host "Cleaning existing single-file output directory..."
    Remove-Item -LiteralPath $OutputDir -Recurse -Force
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

Write-Host "`n[1/2] Publishing single-file self-contained SpaceSnifferCleaner.exe..." -ForegroundColor Yellow
dotnet publish $appProj `
    -c $Configuration `
    -r $Runtime `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableCompressionInSingleFile=true `
    -p:EmbedSpaceSniffer=true `
    -p:SpaceSnifferSourcePath="$resolvedSpaceSniffer" `
    -p:DebugType=None `
    -p:DebugSymbols=false `
    -o $OutputDir
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed for single-file SpaceSnifferCleaner.App (exit code $LASTEXITCODE)."
}

# Remove any residual .pdb or loose artifacts if emitted
Get-ChildItem -LiteralPath $OutputDir -Filter "*.pdb" -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue

Write-Host "`n[2/2] Verifying strict single-file output..." -ForegroundColor Yellow
$outFiles = @(Get-ChildItem -LiteralPath $OutputDir -Recurse -File)
if ($outFiles.Count -ne 1 -or $outFiles[0].Name -ne "SpaceSnifferCleaner.exe") {
    $names = ($outFiles | ForEach-Object { $_.FullName }) -join ", "
    throw "Expected strictly 1 file (SpaceSnifferCleaner.exe), found $($outFiles.Count): $names"
}

$exe = $outFiles[0]
$sizeMb = [Math]::Round($exe.Length / 1MB, 2)
Write-Host "`nSingle-file green package published successfully!" -ForegroundColor Green
Write-Host "Executable : $($exe.FullName)"
Write-Host "Size       : $sizeMb MB ($($exe.Length) bytes)"

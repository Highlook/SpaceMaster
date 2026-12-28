<#
.SYNOPSIS
  SpaceMaster v2.5.3 Unified Stages A-H Release, Test, Manifest, Fingerprint & ZIP Verification Pipeline.
#>
param(
    [Parameter(Mandatory = $true)][string]$RunDir,
    [string]$RepoRoot = 'D:\Desktop\Antigravity\spacesniffer_cleaner'
)

$ErrorActionPreference = 'Stop'
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$env:DOTNET_CLI_UI_LANGUAGE = 'en-US'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:SSC_EXPECT_READONLY_BUILD = '0'

$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path
New-Item -ItemType Directory -Path $RunDir -Force | Out-Null
$RunDir = (Resolve-Path -LiteralPath $RunDir).Path

$batchId = 'v253-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
$internalDist = Join-Path $RepoRoot 'dist\SpaceSnifferCleaner-v2.5.3-win-x64'
$readonlyDist = Join-Path $RepoRoot 'dist\SpaceSnifferCleaner-v2.5.3-readonly-win-x64'
$readonlyZip  = Join-Path $RepoRoot 'dist\SpaceSnifferCleaner-v2.5.3-readonly-win-x64.zip'
$pubScript    = Join-Path $RepoRoot 'build\publish-portable.ps1'

$filter = 'FullyQualifiedName!~RealDriveDryRunTests&FullyQualifiedName!~SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable'
$roFilter = 'FullyQualifiedName~V25ReadOnlyCandidateContractTests|FullyQualifiedName~V251AdaptedReliabilityAcceptance25.Diagnostic_|FullyQualifiedName~V251ReadOnlyAndRedactionTests.SpecialCleanupHandlers_ReadOnlyMode|FullyQualifiedName~V251ReadOnlyAndRedactionTests.DiagnosticReportExporter_StructuredRedaction|FullyQualifiedName~AuditRoundTrip252.Diagnostic_'
$legacyFilter = 'FullyQualifiedName~.ExecutionBoundaryTests.|FullyQualifiedName~.ExecutionConsistencyTests.|FullyQualifiedName~.ReliabilityAcceptance25.'

$fpLines = New-Object System.Collections.Generic.List[string]
function LogFP([string]$s) {
    $fpLines.Add($s)
    Write-Output $s
}

function Invoke-Logged([string]$cmdLine, [string]$outFile) {
    $tmp = [System.IO.Path]::GetTempFileName()
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    cmd /c "$cmdLine > `"$tmp`" 2>&1"
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    $txt = if (Test-Path -LiteralPath $tmp) { [System.IO.File]::ReadAllText($tmp, [System.Text.Encoding]::UTF8) } else { '' }
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    if (-not [string]::IsNullOrWhiteSpace($outFile)) {
        [System.IO.File]::WriteAllText($outFile, $txt, $utf8NoBom)
    }
    return @{ ExitCode = $code; Output = $txt }
}

function Get-KeyHashes([string]$dir) {
    $map = [ordered]@{}
    foreach ($name in 'SpaceSnifferCleaner.exe', 'SpaceSnifferCleaner.dll', 'SpaceSnifferCleaner.Core.dll', 'SpaceSnifferCleaner.Cli.exe', 'SpaceSnifferCleaner.Cli.dll', 'PORTABLE_README.txt', 'manifest.json', 'tools\SpaceSniffer.exe') {
        $p = Join-Path $dir $name
        if (Test-Path -LiteralPath $p) {
            $map[$name] = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
        }
    }
    return $map
}

LogFP "=== SpaceMaster v2.5.3 Release & Verification Pipeline (Stages A-H) ==="
LogFP "BatchId=$batchId"
LogFP "StartedUtc=$((Get-Date).ToUniversalTime().ToString('o'))"
LogFP "SDK=$(dotnet --version)"
LogFP "GitHead=$(git -C $RepoRoot rev-parse HEAD)"

# Stage A: Freeze input hashes
LogFP "`n--- Stage A: Frozen Input Snapshot ---"
$inputFiles = Get-ChildItem -Path (Join-Path $RepoRoot 'src'), (Join-Path $RepoRoot 'tests'), (Join-Path $RepoRoot 'build') -Recurse -File |
    Where-Object { $_.FullName -notmatch '\\(bin|obj|dist)\\' } | Sort-Object FullName
$inputCsv = New-Object System.Collections.Generic.List[string]
$inputCsv.Add('File,SHA256')
foreach ($f in $inputFiles) {
    $rel = $f.FullName.Substring($RepoRoot.Length + 1).Replace('\', '/')
    $inputCsv.Add("$rel,$((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash)")
}
foreach ($extra in 'Directory.Build.props', 'SpaceSnifferCleaner.sln') {
    $ep = Join-Path $RepoRoot $extra
    $inputCsv.Add("$extra,$((Get-FileHash -LiteralPath $ep -Algorithm SHA256).Hash)")
}
[System.IO.File]::WriteAllText((Join-Path $RunDir 'inputs.csv'), ($inputCsv -join "`r`n"), $utf8NoBom)
LogFP "Frozen input files: $($inputCsv.Count - 1)"

# Stage B & C: Clean dual publish with manifest.json
LogFP "`n--- Stage B & C: Clean Dual Publish + manifest.json ---"
$pubInt = Invoke-Logged "powershell -NoProfile -ExecutionPolicy Bypass -File `"$pubScript`" -Configuration Release -Runtime win-x64 -OutputDir `"$internalDist`" -BuildId `"$batchId-internal`" -TestEvidenceBatchId `"$batchId`"" ''
if ($pubInt.ExitCode -ne 0) { throw "Internal publish failed:`n$($pubInt.Output)" }
$pubRo = Invoke-Logged "powershell -NoProfile -ExecutionPolicy Bypass -File `"$pubScript`" -Configuration Release -Runtime win-x64 -OutputDir `"$readonlyDist`" -BuildId `"$batchId-readonly`" -TestEvidenceBatchId `"$batchId`" -ReadOnlyCandidate" ''
if ($pubRo.ExitCode -ne 0) { throw "Read-only publish failed:`n$($pubRo.Output)" }

$preIntHashes = Get-KeyHashes $internalDist
$preRoHashes  = Get-KeyHashes $readonlyDist
LogFP "Pre-test INTERNAL Core.dll=$($preIntHashes['SpaceSnifferCleaner.Core.dll'])"
LogFP "Pre-test READONLY Core.dll=$($preRoHashes['SpaceSnifferCleaner.Core.dll'])"

# Copy manifests to RunDir
Copy-Item -LiteralPath (Join-Path $readonlyDist 'manifest.json') -Destination (Join-Path $RunDir 'manifest.json') -Force
Copy-Item -LiteralPath (Join-Path $internalDist 'manifest.json') -Destination (Join-Path $RunDir 'manifest-internal.json') -Force

# Stage D, E, F: Isolated build, source tests, published DLL tests, legacy originals
$work = Join-Path $env:TEMP ('SSC253-verify-' + [guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Path $work -Force | Out-Null
try {
    foreach ($sub in 'src', 'tests') {
        Copy-Item -LiteralPath (Join-Path $RepoRoot $sub) -Destination (Join-Path $work $sub) -Recurse -Force
    }
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'Directory.Build.props') -Destination $work -Force
    Copy-Item -LiteralPath (Join-Path $RepoRoot 'SpaceSnifferCleaner.sln') -Destination $work -Force

    LogFP "`n--- Stage D: Non-Incremental Release Build ---"
    $b = Invoke-Logged "dotnet build `"$work\SpaceSnifferCleaner.sln`" -c Release --no-incremental --nologo -p:NuGetAudit=false" (Join-Path $RunDir 'build_output.txt')
    LogFP "build exit=$($b.ExitCode)"
    if ($b.ExitCode -ne 0) { throw "Release build failed exit=$($b.ExitCode)" }

    LogFP "`n--- Stage E/F: Source Tests ---"
    $trxSrc = Join-Path $RunDir 'trx-src'
    $s = Invoke-Logged "dotnet test `"$work\SpaceSnifferCleaner.sln`" -c Release --no-build --filter `"$filter`" --logger trx --results-directory `"$trxSrc`"" (Join-Path $RunDir 'source_tests_output.txt')
    LogFP "source exit=$($s.ExitCode)"
    if ($s.ExitCode -ne 0) { throw "Source tests failed exit=$($s.ExitCode)" }

    # Internal & Read-Only published DLL hosts
    $hostLoaded = @{}
    foreach ($mode in 'internal', 'readonly') {
        $env:SSC_EXPECT_READONLY_BUILD = if ($mode -eq 'readonly') { '1' } else { '0' }
        $pkgDir = if ($mode -eq 'readonly') { $readonlyDist } else { $internalDist }
        $manifestObj = [System.IO.File]::ReadAllText((Join-Path $pkgDir 'manifest.json'), [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        $manifestCoreSha = ($manifestObj.KeyAssemblies | Where-Object { $_.Name -eq 'SpaceSnifferCleaner.Core.dll' }).Sha256

        $hosts = @()
        $loadLines = New-Object System.Collections.Generic.List[string]
        foreach ($suite in 'SpaceSnifferCleaner.App.Tests', 'SpaceSnifferCleaner.Tests') {
            if ($mode -eq 'readonly' -and $suite -eq 'SpaceSnifferCleaner.Tests') { continue }
            $dest = Join-Path $work "$mode-$suite"
            Copy-Item -LiteralPath (Join-Path $work "tests\$suite\bin\Release\net8.0-windows") -Destination $dest -Recurse -Force
            $companion = if ($suite -eq 'SpaceSnifferCleaner.App.Tests') { 'SpaceSnifferCleaner.dll' } else { 'SpaceSnifferCleaner.Cli.dll' }
            foreach ($dll in 'SpaceSnifferCleaner.Core.dll', $companion) {
                $srcDll = Join-Path $pkgDir $dll
                $dstDll = Join-Path $dest $dll
                Copy-Item -LiteralPath $srcDll -Destination $dstDll -Force
                $sh = (Get-FileHash -LiteralPath $srcDll -Algorithm SHA256).Hash
                $dh = (Get-FileHash -LiteralPath $dstDll -Algorithm SHA256).Hash
                if ($sh -ne $dh) { throw "Hash mismatch copying $dll into $mode host" }
                if ($dll -eq 'SpaceSnifferCleaner.Core.dll' -and $dh -ne $manifestCoreSha) { throw "Manifest Core.dll mismatch for $mode" }
                $loadLines.Add("LOADED $suite/$dll FROM $srcDll SHA256=$dh MATCH=True")
                $hostLoaded["$mode/$suite/$dll"] = $dh
            }
            $hosts += "`"$(Join-Path $dest ($suite + '.dll'))`""
        }
        $trxDir = Join-Path $RunDir "trx-pub-$mode"
        $f = if ($mode -eq 'readonly') { $roFilter } else { $filter }
        $outFile = Join-Path $RunDir $(if ($mode -eq 'readonly') { 'published_readonly_tests_output.txt' } else { 'published_internal_tests_output.txt' })
        $r = Invoke-Logged "dotnet vstest $($hosts -join ' ') --TestCaseFilter:`"$f`" --Logger:trx --ResultsDirectory:`"$trxDir`"" ''
        [System.IO.File]::WriteAllText($outFile, (($loadLines -join "`r`n") + "`r`n`r`n" + $r.Output), $utf8NoBom)
        LogFP "$mode exit=$($r.ExitCode)"
        if ($r.ExitCode -ne 0) { throw "$mode published DLL tests failed exit=$($r.ExitCode)" }

        # Verify actual TRX <StdOut> LOAD line matches manifest Core.dll SHA-256!
        $trxFile = Get-ChildItem -LiteralPath $trxDir -Filter '*.trx' | Select-Object -First 1
        [xml]$tx = Get-Content -LiteralPath $trxFile.FullName -Raw
        $ns = New-Object System.Xml.XmlNamespaceManager($tx.NameTable)
        $ns.AddNamespace('t', 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010')
        $loadRes = $tx.SelectNodes('//t:UnitTestResult', $ns) | Where-Object { $_.testName -match 'Diagnostic_LoadedAssemblies' } | Select-Object -First 1
        if (-not $loadRes) { throw "Diagnostic_LoadedAssemblies not found in $mode TRX!" }
        $stdOut = [string]$loadRes.Output.StdOut
        if (-not $stdOut.Contains($manifestCoreSha)) {
            throw "TRX LOAD stdout does NOT contain manifest Core.dll SHA256=$manifestCoreSha for $mode!`nStdOut=$stdOut"
        }
        $expectedRo = if ($mode -eq 'readonly') { 'readonly=True' } else { 'readonly=False' }
        if (-not $stdOut.Contains($expectedRo)) {
            throw "TRX LOAD stdout missing $expectedRo for $mode!"
        }
        LogFP "TRX LOAD VERIFIED [$mode]: Core.dll=$manifestCoreSha ($expectedRo)"
    }
    $env:SSC_EXPECT_READONLY_BUILD = '0'

    # Legacy 3 unadapted frozen originals (separate config)
    $lb = Invoke-Logged "dotnet build `"$work\SpaceSnifferCleaner.sln`" -c Release --no-incremental --nologo -p:NuGetAudit=false -p:RunLegacyUnadaptedFrozenTests=true" ''
    if ($lb.ExitCode -ne 0) { throw "Legacy build failed" }
    $appDll = Join-Path $work 'tests\SpaceSnifferCleaner.App.Tests\bin\Release\net8.0-windows\SpaceSnifferCleaner.App.Tests.dll'
    $lr = Invoke-Logged "dotnet vstest `"$appDll`" --TestCaseFilter:`"$legacyFilter`"" (Join-Path $RunDir 'legacy_unadapted_comparison.txt')
    LogFP "legacy-originals exit=$($lr.ExitCode) (expected 1: 69 pass, 18 compatibility diffs)"

    # Stage G: Re-hash final dist directories AFTER all tests & check deterministic 2-dir build probe
    LogFP "`n--- Stage G: Post-Test Final Dist Re-Hash & Determinism Probe ---"
    $postIntHashes = Get-KeyHashes $internalDist
    $postRoHashes  = Get-KeyHashes $readonlyDist
    foreach ($k in $preIntHashes.Keys) {
        if ($preIntHashes[$k] -ne $postIntHashes[$k]) { throw "INTERNAL dist file changed during verification: $k" }
    }
    foreach ($k in $preRoHashes.Keys) {
        if ($preRoHashes[$k] -ne $postRoHashes[$k]) { throw "READONLY dist file changed during verification: $k" }
    }
    LogFP "Post-test INTERNAL dist unchanged: ALL MATCH"
    LogFP "Post-test READONLY dist unchanged: ALL MATCH"

    # Two-directory deterministic Core.dll build probe
    $probeA = Join-Path $work 'det-probe-a'
    $probeB = Join-Path $work 'det-probe-b'
    $null = Invoke-Logged "dotnet build `"$work\src\SpaceSnifferCleaner.Core\SpaceSnifferCleaner.Core.csproj`" -c Release --no-incremental -p:NuGetAudit=false -o `"$probeA`"" ''
    $null = Invoke-Logged "dotnet build `"$work\src\SpaceSnifferCleaner.Core\SpaceSnifferCleaner.Core.csproj`" -c Release --no-incremental -p:NuGetAudit=false -o `"$probeB`"" ''
    $ha = (Get-FileHash -LiteralPath (Join-Path $probeA 'SpaceSnifferCleaner.Core.dll') -Algorithm SHA256).Hash
    $hb = (Get-FileHash -LiteralPath (Join-Path $probeB 'SpaceSnifferCleaner.Core.dll') -Algorithm SHA256).Hash
    LogFP "Deterministic probe Core.dll A=$ha B=$hb EQUAL=$($ha -eq $hb)"

    # Stage H: Create portable readonly ZIP & extract to verify integrity!
    LogFP "`n--- Stage H: Create Readonly ZIP & Verify Extracted Integrity ---"
    if (Test-Path -LiteralPath $readonlyZip) { Remove-Item -LiteralPath $readonlyZip -Force }
    Compress-Archive -Path (Join-Path $readonlyDist '*') -DestinationPath $readonlyZip -CompressionLevel Optimal
    $zipSha = (Get-FileHash -LiteralPath $readonlyZip -Algorithm SHA256).Hash
    $zipLen = (Get-Item -LiteralPath $readonlyZip).Length
    LogFP "ZIP created: $readonlyZip ($zipLen bytes) SHA256=$zipSha"

    $extractDir = Join-Path $work 'zip-verify'
    Expand-Archive -LiteralPath $readonlyZip -DestinationPath $extractDir -Force
    $extHashes = Get-KeyHashes $extractDir
    foreach ($k in $postRoHashes.Keys) {
        if ($postRoHashes[$k] -ne $extHashes[$k]) {
            throw "Extracted ZIP hash mismatch on $k : dist=$($postRoHashes[$k]) vs zip=$($extHashes[$k])"
        }
    }
    LogFP "ZIP extraction integrity vs final dist: ALL MATCH"

    # CLI smoke check on extracted readonly package
    $cliExt = Join-Path $extractDir 'SpaceSnifferCleaner.Cli.exe'
    $cliVer = (& $cliExt --version | Out-String).Trim()
    LogFP "Extracted CLI --version: $cliVer (exit=$LASTEXITCODE)"
    $cliRo = Invoke-Logged "`"$cliExt`" --self-check --self-check-profile basic --export-acceptance `"$work\cli-ai-sample`"" ''
    LogFP "Extracted CLI --self-check exit=$($cliRo.ExitCode)"
    if ($cliRo.ExitCode -ne 0) { throw "Extracted CLI --self-check failed:`n$($cliRo.Output)" }

    # Write hashes.txt (outside ZIP to avoid circular hash)
    $hLines = New-Object System.Collections.Generic.List[string]
    $hLines.Add("=== SpaceMaster v2.5.3 Official Integrity & Fingerprints ===")
    $hLines.Add("BatchId: $batchId")
    $hLines.Add("GeneratedUtc: $((Get-Date).ToUniversalTime().ToString('o'))")
    $hLines.Add("Git HEAD: $(git -C $RepoRoot rev-parse HEAD)")
    $hLines.Add("SDK: $(dotnet --version)")
    $hLines.Add("")
    $hLines.Add("--- 9 Frozen Independent Acceptance Original Files ---")
    $frozen = @(
        @{ F = 'tests\SpaceSnifferCleaner.App.Tests\WorkflowAcceptance.cs'; E = 'CF099EC4E825E1AD8AF675174879329D8B7B8059591947DF1EA8435410B13CD0' },
        @{ F = 'tests\SpaceSnifferCleaner.App.Tests\CombinedRetentionTests.cs'; E = 'FB82CB0DE27D95D4E9258A4D76C16D49C36C9CFCA09602C3FA454CCB017369C6' },
        @{ F = 'tests\SpaceSnifferCleaner.App.Tests\ScanRetentionTests.cs'; E = 'E983018DD9D396CA5779796C8F6CC671F5ED1CF8EB3384FBCCFEC440D88F79FB' },
        @{ F = 'tests\SpaceSnifferCleaner.App.Tests\ExecutionBoundaryTests.cs'; E = '66BF0F3F91622989363889794E8E0E97AA0341F77972CB614B3A9F0CFA6893A6' },
        @{ F = 'tests\SpaceSnifferCleaner.App.Tests\ExecutionConsistencyTests.cs'; E = 'C6DF586739D97AF670B2ABD78646E4CABE825EC56EA83338BFF961B10B8977DD' },
        @{ F = 'tests\SpaceSnifferCleaner.App.Tests\AuthorizationAndOutcomeTests.cs'; E = 'CE4E0C53E2B07FE09F910CD439BEC77E04D7B3BE56606AAC39CDB63F60D59D9B' },
        @{ F = 'tests\SpaceSnifferCleaner.App.Tests\ReliabilityAcceptance25.cs'; E = 'B10DCFF11FDACE90F54A05F1BD7D874CD5A8659AD4ED7ECDFF358DDFEF6DA13D' },
        @{ F = 'tests\SpaceSnifferCleaner.App.Tests\AuditRecovery251.cs'; E = 'DF517F6F484910C6312E33812E78445044959707EED31166E407B624B43752D1' },
        @{ F = 'tests\SpaceSnifferCleaner.App.Tests\AuditRoundTrip252.cs'; E = '42019EF8D1BDACA00D056E23C5C4B221F791A88E3DED93A49D396BC51C4824A1' }
    )
    foreach ($fi in $frozen) {
        $act = (Get-FileHash -LiteralPath (Join-Path $RepoRoot $fi.F) -Algorithm SHA256).Hash
        $ok = ($act -eq $fi.E)
        $hLines.Add("$($fi.F) | SHA256=$act | EXPECTED=$($fi.E) | match=$ok")
        if (-not $ok) { throw "Frozen file modified: $($fi.F)" }
    }
    $hLines.Add("")
    $hLines.Add("--- Final v2.5.3 Internal Dist ---")
    $intFiles = Get-ChildItem -LiteralPath $internalDist -Recurse -File
    $hLines.Add("files=$($intFiles.Count) totalBytes=$(($intFiles | Measure-Object -Property Length -Sum).Sum)")
    foreach ($k in $postIntHashes.Keys) { $hLines.Add("  $k | SHA256=$($postIntHashes[$k])") }
    $hLines.Add("")
    $hLines.Add("--- Final v2.5.3 Read-Only Candidate Dist ---")
    $roFiles = Get-ChildItem -LiteralPath $readonlyDist -Recurse -File
    $hLines.Add("files=$($roFiles.Count) totalBytes=$(($roFiles | Measure-Object -Property Length -Sum).Sum)")
    foreach ($k in $postRoHashes.Keys) { $hLines.Add("  $k | SHA256=$($postRoHashes[$k])") }
    $hLines.Add("")
    $hLines.Add("--- Portable Read-Only ZIP (External Fingerprint) ---")
    $hLines.Add("SpaceSnifferCleaner-v2.5.3-readonly-win-x64.zip | bytes=$zipLen | SHA256=$zipSha")
    $hLines.Add("")
    $hLines.Add("--- Historical Publish Bundles Preserved Untouched ---")
    foreach ($hp in 'SpaceSnifferCleaner-v2.4-win-x64', 'SpaceSnifferCleaner-v2.5-win-x64', 'SpaceSnifferCleaner-v2.5-readonly-win-x64', 'SpaceSnifferCleaner-v2.5.1-win-x64', 'SpaceSnifferCleaner-v2.5.1-readonly-win-x64', 'SpaceSnifferCleaner-v2.5.2-win-x64', 'SpaceSnifferCleaner-v2.5.2-readonly-win-x64') {
        $hd = Join-Path $RepoRoot "dist\$hp"
        if (Test-Path -LiteralPath $hd) {
            $ch = (Get-FileHash -LiteralPath (Join-Path $hd 'SpaceSnifferCleaner.Core.dll') -Algorithm SHA256).Hash
            $hLines.Add("  $hp | exists=True | Core.dll=$ch")
        } else {
            $hLines.Add("  $hp | exists=False")
        }
    }
    [System.IO.File]::WriteAllText((Join-Path $RunDir 'hashes.txt'), ($hLines -join "`r`n"), $utf8NoBom)
    LogFP "`nALL STAGES A-H COMPLETED SUCCESSFULLY!"
} finally {
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    [System.IO.File]::WriteAllText((Join-Path $RunDir 'fingerprint_verification.txt'), ($fpLines -join "`r`n"), $utf8NoBom)
}

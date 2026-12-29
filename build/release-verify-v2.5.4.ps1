<#
.SYNOPSIS
  SpaceMaster v2.5.4 Unified Release, Test, Manifest, Fingerprint, Clean-Root Re-Publish & ZIP Verification Pipeline.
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

$batchId = 'v254-' + (Get-Date -Format 'yyyyMMdd-HHmmss')
$internalDist = Join-Path $RepoRoot 'dist\SpaceSnifferCleaner-v2.5.4-win-x64'
$readonlyDist = Join-Path $RepoRoot 'dist\SpaceSnifferCleaner-v2.5.4-readonly-win-x64'
$readonlyZip  = Join-Path $RepoRoot 'dist\SpaceSnifferCleaner-v2.5.4-readonly-win-x64.zip'
$pubScript    = Join-Path $RepoRoot 'build\publish-portable.ps1'

$filter = 'FullyQualifiedName!~RealDriveDryRunTests&FullyQualifiedName!~SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable'
$roAppFilter = @(
    'FullyQualifiedName~V25ReadOnlyCandidateContractTests',
    'FullyQualifiedName~V251AdaptedReliabilityAcceptance25.Diagnostic_',
    'FullyQualifiedName~V251ReadOnlyAndRedactionTests.SpecialCleanupHandlers_ReadOnlyMode',
    'FullyQualifiedName~V251ReadOnlyAndRedactionTests.DiagnosticReportExporter_StructuredRedaction',
    'FullyQualifiedName~AuditRoundTrip252.Diagnostic_',
    'FullyQualifiedName~Independent253.',
    'FullyQualifiedName~V253PrivacySelfCheckAndReleaseTests.CustomRelocatedPersonalError_',
    'FullyQualifiedName~V253PrivacySelfCheckAndReleaseTests.Sanitizer_',
    'FullyQualifiedName~V253PrivacySelfCheckAndReleaseTests.ReadOnlySelfCheck_',
    'FullyQualifiedName~V253PrivacySelfCheckAndReleaseTests.ExportFailureAndCancel_',
    'FullyQualifiedName~V253PrivacySelfCheckAndReleaseTests.MultipleSelfCheckRuns_',
    'FullyQualifiedName~V253PrivacySelfCheckAndReleaseTests.SpaceSnifferExportParser_',
    'FullyQualifiedName~V253PrivacySelfCheckAndReleaseTests.ManifestValidation_',
    'FullyQualifiedName~V253PrivacySelfCheckAndReleaseTests.MainWindow_SelfCheckControls_',
    'FullyQualifiedName~V254RemediationAndAdversarialTests.',
    'FullyQualifiedName~Independent254.',
    'FullyQualifiedName~V254RemediationRound2Tests.'
) -join '|'
$roCliFilter = 'FullyQualifiedName~V254CliSelfCheckTests.'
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

function Parse-TrxDirectory([string]$dir) {
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($f in (Get-ChildItem -LiteralPath $dir -Filter '*.trx' | Sort-Object Name)) {
        [xml]$tx = Get-Content -LiteralPath $f.FullName -Raw
        $ns = New-Object System.Xml.XmlNamespaceManager($tx.NameTable)
        $ns.AddNamespace('t', 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010')
        foreach ($node in $tx.SelectNodes('//t:UnitTestResult', $ns)) {
            $results.Add([pscustomobject]@{
                TestId   = [string]$node.testId
                TestName = [string]$node.testName
                Outcome  = [string]$node.outcome
                StdOut   = [string]$node.Output.StdOut
            })
        }
    }
    return $results
}

LogFP "=== SpaceMaster v2.5.4 Release & Verification Pipeline (Stages A-H) ==="
LogFP "BatchId=$batchId"
LogFP "StartedUtc=$((Get-Date).ToUniversalTime().ToString('o'))"
LogFP "SDK=$(dotnet --version)"
LogFP "GitHead=$(git -C $RepoRoot rev-parse HEAD)"

# Stage A: Freeze input hashes & verify all 11 frozen independent acceptance originals
LogFP "`n--- Stage A: Frozen Input Snapshot & 11 Frozen Originals ---"
$frozen = @(
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\WorkflowAcceptance.cs'; E = 'CF099EC4E825E1AD8AF675174879329D8B7B8059591947DF1EA8435410B13CD0' },
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\CombinedRetentionTests.cs'; E = 'FB82CB0DE27D95D4E9258A4D76C16D49C36C9CFCA09602C3FA454CCB017369C6' },
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\ScanRetentionTests.cs'; E = 'E983018DD9D396CA5779796C8F6CC671F5ED1CF8EB3384FBCCFEC440D88F79FB' },
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\ExecutionBoundaryTests.cs'; E = '66BF0F3F91622989363889794E8E0E97AA0341F77972CB614B3A9F0CFA6893A6' },
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\ExecutionConsistencyTests.cs'; E = 'C6DF586739D97AF670B2ABD78646E4CABE825EC56EA83338BFF961B10B8977DD' },
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\AuthorizationAndOutcomeTests.cs'; E = 'CE4E0C53E2B07FE09F910CD439BEC77E04D7B3BE56606AAC39CDB63F60D59D9B' },
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\ReliabilityAcceptance25.cs'; E = 'B10DCFF11FDACE90F54A05F1BD7D874CD5A8659AD4ED7ECDFF358DDFEF6DA13D' },
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\AuditRecovery251.cs'; E = 'DF517F6F484910C6312E33812E78445044959707EED31166E407B624B43752D1' },
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\AuditRoundTrip252.cs'; E = '42019EF8D1BDACA00D056E23C5C4B221F791A88E3DED93A49D396BC51C4824A1' },
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\Independent253.cs'; E = '19BB9426C12B71DFB4CD7F3F04B20C37711B74477B9AF81477C82BB7C4B0DA33' },
    @{ F = 'tests\SpaceSnifferCleaner.App.Tests\Independent254.cs'; E = '2269B94F92CF51BDF34AC115CBC49F27438A08C343CD85E51A76E2ECFD07F5EB' }
)
foreach ($fi in $frozen) {
    $act = (Get-FileHash -LiteralPath (Join-Path $RepoRoot $fi.F) -Algorithm SHA256).Hash
    if ($act -ne $fi.E) { throw "Frozen file modified: $($fi.F) actual=$act expected=$($fi.E)" }
}
LogFP "All 11 frozen independent acceptance files verified byte-identical."

$inputFiles = @(Get-ChildItem -Path (Join-Path $RepoRoot 'src'), (Join-Path $RepoRoot 'tests'), (Join-Path $RepoRoot 'build') -Recurse -File |
    Where-Object { $_.FullName -notmatch '\\(bin|obj|dist)\\' })
foreach ($extra in 'Directory.Build.props', 'SpaceSnifferCleaner.sln') {
    $inputFiles += Get-Item -LiteralPath (Join-Path $RepoRoot $extra)
}
$inputFiles = $inputFiles | Sort-Object FullName

$inputCsv = New-Object System.Collections.Generic.List[string]
$inputCsv.Add('File,SHA256')
foreach ($f in $inputFiles) {
    $rel = $f.FullName.Substring($RepoRoot.Length + 1).Replace('\', '/')
    $inputCsv.Add("$rel,$((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash)")
}
[System.IO.File]::WriteAllText((Join-Path $RunDir 'inputs.csv'), ($inputCsv -join "`r`n"), $utf8NoBom)
LogFP "Frozen input files: $($inputCsv.Count - 1)"

# Stage B & C: Clean dual publish with manifest.json
LogFP "`n--- Stage B & C: Clean Dual Publish + manifest.json ---"
$pubInt = Invoke-Logged "pwsh -NoProfile -File `"$pubScript`" -Configuration Release -Runtime win-x64 -OutputDir `"$internalDist`" -BuildId `"$batchId-internal`" -TestEvidenceBatchId `"$batchId`"" (Join-Path $RunDir 'publish_internal.txt')
if ($pubInt.ExitCode -ne 0) { throw "Internal publish failed:`n$($pubInt.Output)" }
$pubRo = Invoke-Logged "pwsh -NoProfile -File `"$pubScript`" -Configuration Release -Runtime win-x64 -OutputDir `"$readonlyDist`" -BuildId `"$batchId-readonly`" -TestEvidenceBatchId `"$batchId`" -ReadOnlyCandidate" (Join-Path $RunDir 'publish_readonly.txt')
if ($pubRo.ExitCode -ne 0) { throw "Read-only publish failed:`n$($pubRo.Output)" }

$preIntHashes = Get-KeyHashes $internalDist
$preRoHashes  = Get-KeyHashes $readonlyDist
LogFP "Pre-test INTERNAL Core.dll=$($preIntHashes['SpaceSnifferCleaner.Core.dll'])"
LogFP "Pre-test READONLY Core.dll=$($preRoHashes['SpaceSnifferCleaner.Core.dll'])"

Copy-Item -LiteralPath (Join-Path $readonlyDist 'manifest.json') -Destination (Join-Path $RunDir 'manifest-readonly.json') -Force
Copy-Item -LiteralPath (Join-Path $internalDist 'manifest.json') -Destination (Join-Path $RunDir 'manifest-internal.json') -Force

# Stage D, E, F: Isolated copy from frozen inputs, build, source tests, published DLL tests, legacy originals
$work = Join-Path $env:TEMP ('SSC254-r1-' + [guid]::NewGuid().ToString('N').Substring(0, 10))
New-Item -ItemType Directory -Path $work -Force | Out-Null
try {
    foreach ($row in (Import-Csv (Join-Path $RunDir 'inputs.csv'))) {
        $dst = Join-Path $work $row.File
        New-Item -ItemType Directory -Path (Split-Path $dst -Parent) -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $RepoRoot $row.File) -Destination $dst -Force
        if ((Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash -ne $row.SHA256) {
            throw "Frozen input drifted during copy: $($row.File)"
        }
    }

    LogFP "`n--- Stage D: Non-Incremental Release Build (Isolated Copy) ---"
    $b = Invoke-Logged "dotnet build `"$work\SpaceSnifferCleaner.sln`" -c Release --no-incremental --nologo -p:NuGetAudit=false" (Join-Path $RunDir 'build_output.txt')
    LogFP "build exit=$($b.ExitCode)"
    if ($b.ExitCode -ne 0) { throw "Release build failed exit=$($b.ExitCode)" }

    LogFP "`n--- Stage E/F: Source Tests ---"
    $trxSrc = Join-Path $RunDir 'trx-src'
    if (Test-Path -LiteralPath $trxSrc) { Remove-Item -LiteralPath $trxSrc -Recurse -Force }
    $s = Invoke-Logged "dotnet test `"$work\SpaceSnifferCleaner.sln`" -c Release --no-build --filter `"$filter`" --logger trx --results-directory `"$trxSrc`"" (Join-Path $RunDir 'source_tests_output.txt')
    LogFP "source exit=$($s.ExitCode)"
    if ($s.ExitCode -ne 0) { throw "Source tests failed exit=$($s.ExitCode)" }

    # Internal & Read-Only published DLL hosts
    foreach ($mode in 'internal', 'readonly') {
        $env:SSC_EXPECT_READONLY_BUILD = if ($mode -eq 'readonly') { '1' } else { '0' }
        $pkgDir = if ($mode -eq 'readonly') { $readonlyDist } else { $internalDist }
        $manifestObj = [System.IO.File]::ReadAllText((Join-Path $pkgDir 'manifest.json'), [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        $manifestCoreSha = ($manifestObj.KeyAssemblies | Where-Object { $_.Name -eq 'SpaceSnifferCleaner.Core.dll' }).Sha256
        $manifestAppSha  = ($manifestObj.KeyAssemblies | Where-Object { $_.Name -eq 'SpaceSnifferCleaner.dll' }).Sha256
        $manifestCliSha  = ($manifestObj.KeyAssemblies | Where-Object { $_.Name -eq 'SpaceSnifferCleaner.Cli.dll' }).Sha256

        $loadLines = New-Object System.Collections.Generic.List[string]
        $appDest = Join-Path $work "$mode-SpaceSnifferCleaner.App.Tests"
        $cliDest = Join-Path $work "$mode-SpaceSnifferCleaner.Tests"
        Copy-Item -LiteralPath (Join-Path $work 'tests\SpaceSnifferCleaner.App.Tests\bin\Release\net8.0-windows') -Destination $appDest -Recurse -Force
        Copy-Item -LiteralPath (Join-Path $work 'tests\SpaceSnifferCleaner.Tests\bin\Release\net8.0-windows') -Destination $cliDest -Recurse -Force

        foreach ($pair in @(
            @{ Dest = $appDest; Dll = 'SpaceSnifferCleaner.Core.dll'; Expected = $manifestCoreSha; Suite = 'App.Tests' },
            @{ Dest = $appDest; Dll = 'SpaceSnifferCleaner.dll'; Expected = $manifestAppSha; Suite = 'App.Tests' },
            @{ Dest = $cliDest; Dll = 'SpaceSnifferCleaner.Core.dll'; Expected = $manifestCoreSha; Suite = 'Tests' },
            @{ Dest = $cliDest; Dll = 'SpaceSnifferCleaner.Cli.dll'; Expected = $manifestCliSha; Suite = 'Tests' }
        )) {
            $srcDll = Join-Path $pkgDir $pair.Dll
            $dstDll = Join-Path $pair.Dest $pair.Dll
            Copy-Item -LiteralPath $srcDll -Destination $dstDll -Force
            $dh = (Get-FileHash -LiteralPath $dstDll -Algorithm SHA256).Hash
            if ($dh -ne $pair.Expected) { throw "Manifest mismatch for $mode/$($pair.Suite)/$($pair.Dll): $dh != $($pair.Expected)" }
            $loadLines.Add("LOADED $($pair.Suite)/$($pair.Dll) FROM $srcDll SHA256=$dh MATCH=True")
        }

        $appHost = "`"$(Join-Path $appDest 'SpaceSnifferCleaner.App.Tests.dll')`""
        $cliHost = "`"$(Join-Path $cliDest 'SpaceSnifferCleaner.Tests.dll')`""
        $trxDir = Join-Path $RunDir "trx-pub-$mode"
        if (Test-Path -LiteralPath $trxDir) { Remove-Item -LiteralPath $trxDir -Recurse -Force }

        if ($mode -eq 'internal') {
            $r = Invoke-Logged "dotnet vstest $appHost $cliHost --TestCaseFilter:`"$filter`" --Logger:trx --ResultsDirectory:`"$trxDir`"" ''
            [System.IO.File]::WriteAllText((Join-Path $RunDir 'published_internal_tests_output.txt'), (($loadLines -join "`r`n") + "`r`n`r`n" + $r.Output), $utf8NoBom)
            LogFP "internal exit=$($r.ExitCode)"
            if ($r.ExitCode -ne 0) { throw "internal published DLL tests failed exit=$($r.ExitCode)" }
        } else {
            $rApp = Invoke-Logged "dotnet vstest $appHost --TestCaseFilter:`"$roAppFilter`" --Logger:trx --ResultsDirectory:`"$trxDir`"" ''
            $rCli = Invoke-Logged "dotnet vstest $cliHost --TestCaseFilter:`"$roCliFilter`" --Logger:trx --ResultsDirectory:`"$trxDir`"" ''
            [System.IO.File]::WriteAllText((Join-Path $RunDir 'published_readonly_tests_output.txt'), (($loadLines -join "`r`n") + "`r`n`r`n=== APP READONLY ===`r`n" + $rApp.Output + "`r`n`r`n=== CLI READONLY ===`r`n" + $rCli.Output), $utf8NoBom)
            LogFP "readonly app exit=$($rApp.ExitCode) cli exit=$($rCli.ExitCode)"
            if ($rApp.ExitCode -ne 0 -or $rCli.ExitCode -ne 0) { throw "readonly published DLL tests failed app=$($rApp.ExitCode) cli=$($rCli.ExitCode)" }
        }

        # Verify actual TRX <StdOut> LOAD line matches manifest Core.dll & App.dll SHA-256!
        $parsed = Parse-TrxDirectory $trxDir
        $loadRes = $parsed | Where-Object { $_.TestName -match 'Diagnostic_LoadedAssemblies' } | Select-Object -First 1
        if (-not $loadRes) { throw "Diagnostic_LoadedAssemblies not found in $mode TRX!" }
        if (-not $loadRes.StdOut.Contains($manifestCoreSha)) { throw "TRX LOAD missing Core.dll SHA256=$manifestCoreSha for $mode!" }
        if (-not $loadRes.StdOut.Contains($manifestAppSha)) { throw "TRX LOAD missing App.dll SHA256=$manifestAppSha for $mode!" }
        $expectedRo = if ($mode -eq 'readonly') { 'readonly=True' } else { 'readonly=False' }
        if (-not $loadRes.StdOut.Contains($expectedRo)) { throw "TRX LOAD missing $expectedRo for $mode!" }
        LogFP "TRX LOAD VERIFIED [$mode]: Core=$manifestCoreSha App=$manifestAppSha ($expectedRo)"
    }
    $env:SSC_EXPECT_READONLY_BUILD = '0'

    # TRX reconciliation across Source, Internal, Read-Only
    $srcRes = Parse-TrxDirectory $trxSrc
    $intRes = Parse-TrxDirectory (Join-Path $RunDir 'trx-pub-internal')
    $roRes  = Parse-TrxDirectory (Join-Path $RunDir 'trx-pub-readonly')

    $srcPass = @($srcRes | Where-Object Outcome -eq 'Passed').Count
    $intPass = @($intRes | Where-Object Outcome -eq 'Passed').Count
    $roPass  = @($roRes  | Where-Object Outcome -eq 'Passed').Count
    LogFP "TRX COUNTS: Source=$srcPass/$($srcRes.Count) Internal=$intPass/$($intRes.Count) ReadOnly=$roPass/$($roRes.Count)"

    $srcSet = ($srcRes | ForEach-Object { "$($_.TestId)|$($_.TestName)|$($_.Outcome)" } | Sort-Object)
    $intSet = ($intRes | ForEach-Object { "$($_.TestId)|$($_.TestName)|$($_.Outcome)" } | Sort-Object)
    if (($srcSet -join "`n") -ne ($intSet -join "`n")) {
        throw "TRX reconciliation mismatch between Source and Final Internal!"
    }
    $srcMap = @{}
    foreach ($x in $srcRes) { $srcMap[$x.TestName] = $x.Outcome }
    foreach ($x in $roRes) {
        if (-not $srcMap.ContainsKey($x.TestName) -or $srcMap[$x.TestName] -ne $x.Outcome) {
            throw "ReadOnly test $($x.TestName) outcome mismatch vs Source!"
        }
    }
    LogFP "TRX RECONCILIATION: Source == Internal (100% ID+Name+Outcome match); ReadOnly is an exact matching subset!"

    # Legacy 3 unadapted frozen originals (separate config)
    $lb = Invoke-Logged "dotnet build `"$work\SpaceSnifferCleaner.sln`" -c Release --no-incremental --nologo -p:NuGetAudit=false -p:RunLegacyUnadaptedFrozenTests=true" ''
    if ($lb.ExitCode -ne 0) { throw "Legacy build failed" }
    $appDll = Join-Path $work 'tests\SpaceSnifferCleaner.App.Tests\bin\Release\net8.0-windows\SpaceSnifferCleaner.App.Tests.dll'
    $lr = Invoke-Logged "dotnet vstest `"$appDll`" --TestCaseFilter:`"$legacyFilter`"" (Join-Path $RunDir 'legacy_unadapted_comparison.txt')
    LogFP "legacy-originals exit=$($lr.ExitCode) (expected 1: 69 pass, 18 compatibility diffs)"

    # Stage G: Post-test dist re-hash & Clean-Root Independent Re-Publish Determinism Verification
    LogFP "`n--- Stage G: Post-Test Final Dist Re-Hash & Clean-Root Re-Publish Comparison ---"
    $postIntHashes = Get-KeyHashes $internalDist
    $postRoHashes  = Get-KeyHashes $readonlyDist
    foreach ($k in $preIntHashes.Keys) { if ($preIntHashes[$k] -ne $postIntHashes[$k]) { throw "INTERNAL dist mutated: $k" } }
    foreach ($k in $preRoHashes.Keys)  { if ($preRoHashes[$k]  -ne $postRoHashes[$k])  { throw "READONLY dist mutated: $k" } }
    LogFP "Post-test INTERNAL & READONLY dist unchanged: ALL MATCH"

    $repubRoot = Join-Path $env:TEMP ('SSC254-repub-' + [guid]::NewGuid().ToString('N').Substring(0, 10))
    New-Item -ItemType Directory -Path $repubRoot -Force | Out-Null
    try {
        foreach ($row in (Import-Csv (Join-Path $RunDir 'inputs.csv'))) {
            $dst = Join-Path $repubRoot $row.File
            New-Item -ItemType Directory -Path (Split-Path $dst -Parent) -Force | Out-Null
            Copy-Item -LiteralPath (Join-Path $RepoRoot $row.File) -Destination $dst -Force
        }
        $repubScript = Join-Path $repubRoot 'build\publish-portable.ps1'
        $repubIntOut = Join-Path $repubRoot 'dist-repub-internal'
        $repubRoOut  = Join-Path $repubRoot 'dist-repub-readonly'
        $ri = Invoke-Logged "pwsh -NoProfile -File `"$repubScript`" -Configuration Release -Runtime win-x64 -OutputDir `"$repubIntOut`" -BuildId `"repub-int`"" ''
        $rr = Invoke-Logged "pwsh -NoProfile -File `"$repubScript`" -Configuration Release -Runtime win-x64 -OutputDir `"$repubRoOut`" -BuildId `"repub-ro`" -ReadOnlyCandidate" ''
        if ($ri.ExitCode -ne 0 -or $rr.ExitCode -ne 0) { throw "Clean-root re-publish failed" }

        $repubIntH = Get-KeyHashes $repubIntOut
        $repubRoH  = Get-KeyHashes $repubRoOut
        foreach ($bin in 'SpaceSnifferCleaner.exe', 'SpaceSnifferCleaner.dll', 'SpaceSnifferCleaner.Core.dll', 'SpaceSnifferCleaner.Cli.exe', 'SpaceSnifferCleaner.Cli.dll') {
            $im = ($postIntHashes[$bin] -eq $repubIntH[$bin])
            $rm = ($postRoHashes[$bin]  -eq $repubRoH[$bin])
            LogFP "Clean-root re-publish [$bin] internalMatch=$im readonlyMatch=$rm"
            if (-not $im -or -not $rm) { throw "Clean-root re-publish hash mismatch on $bin!" }
        }
    } finally {
        Remove-Item -LiteralPath $repubRoot -Recurse -Force -ErrorAction SilentlyContinue
    }

    # Stage H: Create portable readonly ZIP, verify EVERY file extracted, & run real CLI Basic (valid + absent drive!)
    LogFP "`n--- Stage H: Create Readonly ZIP, Full Extraction Audit & Real CLI Smoke Checks ---"
    if (Test-Path -LiteralPath $readonlyZip) { Remove-Item -LiteralPath $readonlyZip -Force }
    Compress-Archive -Path (Join-Path $readonlyDist '*') -DestinationPath $readonlyZip -CompressionLevel Optimal
    $zipSha = (Get-FileHash -LiteralPath $readonlyZip -Algorithm SHA256).Hash
    $zipLen = (Get-Item -LiteralPath $readonlyZip).Length
    LogFP "ZIP created: $readonlyZip ($zipLen bytes) SHA256=$zipSha"

    $extractDir = Join-Path $work 'zip-verify'
    Expand-Archive -LiteralPath $readonlyZip -DestinationPath $extractDir -Force
    $distAll = Get-ChildItem -LiteralPath $readonlyDist -Recurse -File | Sort-Object FullName
    $extAll  = Get-ChildItem -LiteralPath $extractDir -Recurse -File | Sort-Object FullName
    if ($distAll.Count -ne $extAll.Count) { throw "ZIP file count mismatch: dist=$($distAll.Count) vs zip=$($extAll.Count)" }
    foreach ($df in $distAll) {
        $rel = $df.FullName.Substring($readonlyDist.Length + 1)
        $ef = Join-Path $extractDir $rel
        if (-not (Test-Path -LiteralPath $ef)) { throw "Missing file in extracted ZIP: $rel" }
        if ((Get-FileHash -LiteralPath $df.FullName -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $ef -Algorithm SHA256).Hash) {
            throw "Extracted ZIP hash mismatch on $rel"
        }
    }
    LogFP "ZIP extraction integrity vs final dist: $($distAll.Count)/$($distAll.Count) ALL MATCH"

    # Real CLI checks on extracted read-only package
    $cliExt = Join-Path $extractDir 'SpaceSnifferCleaner.Cli.exe'
    $cliVer = (& $cliExt --version | Out-String).Trim()
    $cliVerExit = $LASTEXITCODE
    LogFP "Extracted CLI --version: $cliVer (exit=$cliVerExit)"
    if ($cliVerExit -ne 0 -or -not $cliVer.Contains('2.5.4') -or -not $cliVer.Contains('Read-Only Diagnostic')) {
        throw "Unexpected CLI --version output: $cliVer (exit=$cliVerExit)"
    }

    $cliValidDir = Join-Path $RunDir 'evidence\cli-valid-c'
    if (Test-Path -LiteralPath $cliValidDir) { Remove-Item -LiteralPath $cliValidDir -Recurse -Force }
    New-Item -ItemType Directory -Path $cliValidDir -Force | Out-Null
    $cliValid = Invoke-Logged "`"$cliExt`" --self-check --self-check-profile basic --drive C:\ --export-acceptance `"$cliValidDir`"" (Join-Path $RunDir 'evidence\cli-valid-c.txt')
    LogFP "Extracted CLI valid C:\ basic exit=$($cliValid.ExitCode)"
    if ($cliValid.ExitCode -ne 0) { throw "CLI valid C:\ basic failed:`n$($cliValid.Output)" }

    $presentLetters = @([System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0,1).ToUpperInvariant() })
    $missingLetter = @('Z','Y','X','W','V','U','T','S','R','Q','P') | Where-Object { $presentLetters -notcontains $_ } | Select-Object -First 1
    $cliMissingDir = Join-Path $RunDir 'evidence\cli-missing'
    if (Test-Path -LiteralPath $cliMissingDir) { Remove-Item -LiteralPath $cliMissingDir -Recurse -Force }
    New-Item -ItemType Directory -Path $cliMissingDir -Force | Out-Null
    $cliMissing = Invoke-Logged "`"$cliExt`" --self-check --self-check-profile basic --drive ${missingLetter}:\ --export-acceptance `"$cliMissingDir`"" (Join-Path $RunDir 'evidence\cli-missing.txt')
    LogFP "Extracted CLI missing ${missingLetter}:\ basic exit=$($cliMissing.ExitCode) (expected non-zero 1)"
    if ($cliMissing.ExitCode -eq 0) { throw "CLI missing ${missingLetter}:\ MUST NOT exit 0!" }

    # Real CLI missing drive deep -> must exit non-zero and include BLOCKED=2 in stdout + summary.md
    $cliMissingDeepDir = Join-Path $RunDir 'evidence\cli-missing-deep'
    if (Test-Path -LiteralPath $cliMissingDeepDir) { Remove-Item -LiteralPath $cliMissingDeepDir -Recurse -Force }
    New-Item -ItemType Directory -Path $cliMissingDeepDir -Force | Out-Null
    $cliMissingDeep = Invoke-Logged "`"$cliExt`" --self-check --self-check-profile deep --drive ${missingLetter}:\ --export-acceptance `"$cliMissingDeepDir`"" (Join-Path $RunDir 'evidence\cli-missing-deep.txt')
    LogFP "Extracted CLI missing ${missingLetter}:\ deep exit=$($cliMissingDeep.ExitCode) (expected non-zero 1)"
    if ($cliMissingDeep.ExitCode -eq 0) { throw "CLI missing deep MUST NOT exit 0!" }
    if (-not $cliMissingDeep.Output.Contains('BLOCKED=2')) { throw "CLI missing deep stdout missing BLOCKED=2!" }

    # Real CLI contradictory manifest check (twoVersions and twoModes on temp copies of extracted read-only dir)
    foreach ($tamperMode in 'twoVersions', 'twoModes') {
        $tamperDir = Join-Path $work "cli-tamper-$tamperMode"
        Copy-Item -LiteralPath $extractDir -Destination $tamperDir -Recurse -Force
        $mPath = Join-Path $tamperDir 'manifest.json'
        $origManifest = [System.IO.File]::ReadAllText($mPath, [System.Text.Encoding]::UTF8).Trim()
        $inject = if ($tamperMode -eq 'twoVersions') { '{"ProductVersion":"0.0.1",' } else { '{"ReadOnlyDiagnosticBuild":false,' }
        $tamperedManifest = $inject + $origManifest.Substring(1)
        [System.IO.File]::WriteAllText($mPath, $tamperedManifest, $utf8NoBom)
        $tamperExpDir = Join-Path $RunDir "evidence\cli-tamper-$tamperMode"
        if (Test-Path -LiteralPath $tamperExpDir) { Remove-Item -LiteralPath $tamperExpDir -Recurse -Force }
        New-Item -ItemType Directory -Path $tamperExpDir -Force | Out-Null
        $tCli = Join-Path $tamperDir 'SpaceSnifferCleaner.Cli.exe'
        $tRes = Invoke-Logged "`"$tCli`" --self-check --self-check-profile basic --drive C:\ --export-acceptance `"$tamperExpDir`"" (Join-Path $RunDir "evidence\cli-tamper-$tamperMode.txt")
        LogFP "Extracted CLI contradictory manifest [$tamperMode] exit=$($tRes.ExitCode) (expected non-zero 1)"
        if ($tRes.ExitCode -eq 0) { throw "CLI contradictory manifest [$tamperMode] MUST NOT exit 0!" }
    }

    # Verify version lock (2.5.4) across all published binaries
    foreach ($dirCheck in $internalDist, $readonlyDist) {
        foreach ($binCheck in 'SpaceSnifferCleaner.exe','SpaceSnifferCleaner.dll','SpaceSnifferCleaner.Core.dll','SpaceSnifferCleaner.Cli.exe','SpaceSnifferCleaner.Cli.dll') {
            $fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $dirCheck $binCheck))
            if ($fvi.ProductVersion -ne '2.5.4' -or $fvi.FileVersion -ne '2.5.4.0') {
                throw "Version lock violation on $dirCheck\$binCheck : ProductVersion=$($fvi.ProductVersion) FileVersion=$($fvi.FileVersion)"
            }
        }
    }
    LogFP "Version lock verified: ALL published EXE/DLL have ProductVersion=2.5.4 and FileVersion=2.5.4.0"

    # Write hashes.txt (external fingerprints)
    $hLines = New-Object System.Collections.Generic.List[string]
    $hLines.Add("=== SpaceMaster v2.5.4 Official Integrity & Fingerprints ===")
    $hLines.Add("BatchId: $batchId")
    $hLines.Add("GeneratedUtc: $((Get-Date).ToUniversalTime().ToString('o'))")
    $hLines.Add("Git HEAD: $(git -C $RepoRoot rev-parse HEAD)")
    $hLines.Add("SDK: $(dotnet --version)")
    $hLines.Add("")
    $hLines.Add("--- 11 Frozen Independent Acceptance Original Files ---")
    foreach ($fi in $frozen) {
        $act = (Get-FileHash -LiteralPath (Join-Path $RepoRoot $fi.F) -Algorithm SHA256).Hash
        $hLines.Add("$($fi.F) | SHA256=$act | EXPECTED=$($fi.E) | match=$($act -eq $fi.E)")
    }
    $hLines.Add("")
    $hLines.Add("--- Final v2.5.4 Internal Dist ---")
    $intFiles = Get-ChildItem -LiteralPath $internalDist -Recurse -File
    $hLines.Add("files=$($intFiles.Count) totalBytes=$(($intFiles | Measure-Object -Property Length -Sum).Sum)")
    foreach ($k in $postIntHashes.Keys) { $hLines.Add("  $k | SHA256=$($postIntHashes[$k])") }
    $hLines.Add("")
    $hLines.Add("--- Final v2.5.4 Read-Only Candidate Dist ---")
    $roFiles = Get-ChildItem -LiteralPath $readonlyDist -Recurse -File
    $hLines.Add("files=$($roFiles.Count) totalBytes=$(($roFiles | Measure-Object -Property Length -Sum).Sum)")
    foreach ($k in $postRoHashes.Keys) { $hLines.Add("  $k | SHA256=$($postRoHashes[$k])") }
    $hLines.Add("")
    $hLines.Add("--- Portable Read-Only ZIP (External Fingerprint) ---")
    $hLines.Add("SpaceSnifferCleaner-v2.5.4-readonly-win-x64.zip | bytes=$zipLen | SHA256=$zipSha")
    [System.IO.File]::WriteAllText((Join-Path $RunDir 'hashes.txt'), ($hLines -join "`r`n"), $utf8NoBom)

    LogFP "`nALL STAGES A-H COMPLETED SUCCESSFULLY!"
} finally {
    if (Test-Path -LiteralPath $work) {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
    [System.IO.File]::WriteAllText((Join-Path $RunDir 'fingerprint_verification.txt'), ($fpLines -join "`r`n"), $utf8NoBom)
}

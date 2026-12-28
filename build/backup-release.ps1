#Requires -Version 5.1
<#
.SYNOPSIS
    SpaceMaster 版本自动备份：检测版本变化 → 提交源码 → 打标签 → 发布 Release → 上传便携包。

.DESCRIPTION
    按项目既定的版本备份规则执行，可无人值守重复运行（幂等）。判定分三档：

      NewVersion      远端还没有 v<版本> 标签 → 提交、打标签、建 Release 并上传标准便携包。
      RevisionRelease 版本号未变，但 src/ 或 Directory.Build.props 有变化
                      → 用独立修订标签 v<版本>-r<n> 发布，原版本保持不动。
      CommitOnly      版本号未变且产品代码未变（只动了构建脚本、测试或文档）
                      → 只提交并推送源码，不制造新版本、不新建 Release。

    其他固定行为：
      - 版本号一律从 Directory.Build.props 读取，不写死；
      - 提交前先过构建门禁（默认 dotnet build -c Release，可选跑非集成测试），
        构建不过就放弃备份，避免把半成品状态提交上线；
      - 只上传标准便携版，不上传只读诊断包；dist/bin/obj/日志由 .gitignore 排除；
      - 禁止强制推送、禁止改写历史、禁止重复上传同名附件；
      - 上传后回查远端标签、附件大小与下载可达性。

.PARAMETER Check
    只检测并输出将要执行的动作，不做任何写操作。

.PARAMETER Prerelease
    本次 Release 标记为 Pre-release（已验收但属非稳定版、不建议直接使用），且不抢占 Latest。

.PARAMETER RunTests
    构建门禁之外再跑一遍非集成测试，任一失败则放弃备份。

.PARAMETER NoAutoPublish
    缺少构建包时不自动调用 publish-portable.ps1，直接跳过。

.PARAMETER SkipBuildGate
    跳过构建门禁（仅在你确认工作树可编译时使用）。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\build\backup-release.ps1 -Check

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\build\backup-release.ps1 -RunTests
#>
[CmdletBinding()]
param(
    [switch]$Check,
    [switch]$Prerelease,
    [switch]$RunTests,
    [switch]$NoAutoPublish,
    [switch]$SkipBuildGate,
    [string]$RepoRoot = "",
    [string]$RepoSlug = "Highlook/SpaceMaster",
    [string]$ApiBase = "https://api.github.com",
    [int]$LogRetentionDays = 30
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- 基础环境 --
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($RepoRoot)) { $RepoRoot = Split-Path -Parent $scriptDir }
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

$stateDir = Join-Path $env:LOCALAPPDATA 'SpaceMasterBackup'
$logDir = Join-Path $stateDir 'logs'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
$logFile = Join-Path $logDir ("backup-{0}.log" -f (Get-Date -Format 'yyyyMMdd'))

function Write-Log {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'OK')][string]$Level = 'INFO'
    )
    $line = "[{0}] [{1}] {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8
    Write-Host $line
}

function Invoke-Native {
    # $ErrorActionPreference='Stop' 会把原生命令写到 stderr 的普通提示（如 git 的 LF/CRLF 警告）
    # 当成异常抛出，这里局部降级为 Continue，只依据退出码判断成功与否。
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string[]]$ArgList,
        [string]$WorkDir = $RepoRoot
    )
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $Exe @ArgList 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return [pscustomobject]@{
        Code   = $code
        Output = @($output | ForEach-Object { [string]$_ })
    }
}

function Invoke-Git {
    param([Parameter(Mandatory = $true)][string[]]$GitArgs)
    $result = Invoke-Native -Exe 'git' -ArgList (@('-C', $RepoRoot) + $GitArgs)
    if ($result.Code -ne 0) {
        throw ("git {0} 失败（exit {1}）：{2}" -f ($GitArgs -join ' '), $result.Code, ($result.Output -join "`n"))
    }
    return $result.Output
}

function Invoke-GitQuiet {
    param([Parameter(Mandatory = $true)][string[]]$GitArgs)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & git -C $RepoRoot @GitArgs 2>$null
    } finally {
        $ErrorActionPreference = $previous
    }
    return @($output | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ })
}

function Write-TextFileNoBom {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Text
    )
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

# 防止定时任务与手工运行重叠
$lockFile = Join-Path $stateDir 'backup.lock'
if (Test-Path -LiteralPath $lockFile) {
    $lockAge = (Get-Date) - (Get-Item -LiteralPath $lockFile).LastWriteTime
    if ($lockAge.TotalMinutes -lt 90) {
        Write-Log -Level WARN -Message ("已有备份进程在运行（锁文件 {0:N0} 分钟前），本次退出。" -f $lockAge.TotalMinutes)
        exit 0
    }
    Remove-Item -LiteralPath $lockFile -Force
}
New-Item -ItemType File -Path $lockFile -Force | Out-Null

$token = $null
$uploadBase = $ApiBase -replace '^(https?://)api\.', '$1uploads.'
$gitProxy = $null
$curlProxy = @()

try {
    Write-Log ("开始检查：{0}" -f $RepoRoot)

    # ------------------------------------------------------------ 版本号 --
    $propsPath = Join-Path $RepoRoot 'Directory.Build.props'
    if (-not (Test-Path -LiteralPath $propsPath)) { throw "找不到 Directory.Build.props，无法读取版本号。" }
    [xml]$propsXml = Get-Content -LiteralPath $propsPath -Raw
    $version = @($propsXml.Project.PropertyGroup) |
        ForEach-Object { $_.Version } |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        Select-Object -First 1
    if ([string]::IsNullOrWhiteSpace($version)) { throw "Directory.Build.props 中没有 <Version> 节点。" }
    $version = ([string]$version).Trim()
    Write-Log ("本地版本号：{0}" -f $version)

    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw "找不到 git。" }
    if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) { throw "找不到 curl.exe（Windows 10+ 自带）。" }

    $proxyRaw = & git -C $RepoRoot config --get http.proxy 2>$null
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($proxyRaw)) { $gitProxy = ([string]$proxyRaw).Trim() }
    if ($gitProxy) {
        $curlProxy = @('--proxy', $gitProxy)
        Write-Log ("使用代理：{0}" -f $gitProxy)
    }

    # ------------------------------------------------------------ 凭据 --
    function Get-StoredGitHubToken {
        # 从 Windows 凭据管理器取 token：临时文件 + cmd 重定向喂 stdin，
        # 规避 PowerShell 5.1 与 7 在原生命令管道编码/换行上的差异。
        $inFile = Join-Path $env:TEMP ("spacemaster-cred-{0}.txt" -f [guid]::NewGuid().ToString('N'))
        try {
            [System.IO.File]::WriteAllText($inFile, "protocol=https`r`nhost=github.com`r`n`r`n", (New-Object System.Text.ASCIIEncoding))
            $credResult = Invoke-Native -Exe 'cmd.exe' -ArgList @('/c', "git credential fill < `"$inFile`"")
            foreach ($line in $credResult.Output) {
                if ($line -like 'password=*') { return $line.Substring(9).Trim() }
            }
            return $null
        } finally {
            Remove-Item -LiteralPath $inFile -Force -ErrorAction SilentlyContinue
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($env:GH_TOKEN)) { $token = $env:GH_TOKEN.Trim() }
    elseif (-not [string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)) { $token = $env:GITHUB_TOKEN.Trim() }
    else { $token = Get-StoredGitHubToken }
    if ([string]::IsNullOrWhiteSpace($token)) {
        throw "无法获得 GitHub 凭据：请先手工 git push 一次让凭据管理器保存，或设置环境变量 GH_TOKEN。"
    }
    Write-Log "已获取 GitHub 凭据。"

    function Invoke-Api {
        param(
            [Parameter(Mandatory = $true)][string]$Method,
            [Parameter(Mandatory = $true)][string]$Path,
            $Body = $null
        )
        $params = @{
            Method     = $Method
            Uri        = "$ApiBase$Path"
            Headers    = @{
                Authorization = "Bearer $token"
                Accept        = 'application/vnd.github+json'
                'User-Agent'  = 'SpaceMasterBackup'
            }
            TimeoutSec = 120
        }
        if ($gitProxy) { $params['Proxy'] = $gitProxy }
        # GET 不能带 body，否则 5.1 会报 "Cannot send a content-body with this verb-type"
        if (-not [string]::IsNullOrWhiteSpace([string]$Body)) {
            $params['ContentType'] = 'application/json; charset=utf-8'
            $params['Body'] = [System.Text.Encoding]::UTF8.GetBytes([string]$Body)
        }
        return Invoke-RestMethod @params
    }

    Invoke-Git -GitArgs @('fetch', '--tags', '--prune', 'origin') | Out-Null
    $branch = (@(Invoke-Git -GitArgs @('rev-parse', '--abbrev-ref', 'HEAD')) -join '').Trim()
    if ($branch -eq 'HEAD') { throw "当前处于游离 HEAD，不做自动备份。" }
    $headCommit = (@(Invoke-Git -GitArgs @('rev-parse', 'HEAD')) -join '').Trim()

    $versionTags = @(Invoke-GitQuiet -GitArgs @('tag', '--list') | Where-Object { $_ -match '^v\d+\.\d+\.\d+(-bin|-r\d+)?$' })

    # ------------------------------------------------------------ 判定动作 --
    $productPaths = @('src', 'Directory.Build.props')
    $tagName = "v$version"
    $tagExists = ($versionTags -contains $tagName)

    $pendingFiles = @(Invoke-GitQuiet -GitArgs @('status', '--porcelain') | Where-Object { $_ -ne '' })
    $productDiff = @()
    if ($tagExists) {
        $committed = @(Invoke-GitQuiet -GitArgs (@('diff', '--name-only', $tagName, 'HEAD', '--') + $productPaths))
        $worktree = @()
        foreach ($line in @(Invoke-GitQuiet -GitArgs (@('status', '--porcelain', '--') + $productPaths))) {
            if ($line.Length -gt 3) { $worktree += $line.Substring(3).Trim() }
        }
        $productDiff = @(@($committed + $worktree) | Where-Object { $_ -ne '' } | Sort-Object -Unique)
    }

    if (-not $tagExists) {
        $mode = 'NewVersion'
        Write-Log ("判定：新版本 {0}（远端无同名标签）。" -f $version)
    } elseif ($productDiff.Count -gt 0) {
        $mode = 'RevisionRelease'
        Write-Log ("判定：版本号未变，但产品代码有 {0} 处变化，将发布修订版本。" -f $productDiff.Count)
    } elseif ($pendingFiles.Count -gt 0) {
        $mode = 'CommitOnly'
        Write-Log ("判定：只有非产品代码变化（{0} 个文件待提交），仅推送源码，不新建版本。" -f $pendingFiles.Count)
    } else {
        Write-Log -Level OK ("版本 {0} 已备份且工作树干净，无需处理。" -f $version)
        exit 0
    }

    $revisionNumber = 0
    if ($mode -eq 'RevisionRelease') {
        $maxRevision = 0
        $pattern = '^v' + [regex]::Escape($version) + '-r(\d+)$'
        foreach ($t in $versionTags) {
            if ($t -match $pattern) {
                $n = [int]$Matches[1]
                if ($n -gt $maxRevision) { $maxRevision = $n }
            }
        }
        $revisionNumber = $maxRevision + 1
        $tagName = "v$version-r$revisionNumber"
        Write-Log ("修订标签：{0}" -f $tagName)
    }

    if ($Check) {
        if ($mode -eq 'CommitOnly') {
            Write-Log -Level WARN ("[检查模式] 将执行：提交 {0} 个变更 → 推送到 {1}（不新建版本）" -f $pendingFiles.Count, $branch)
        } else {
            Write-Log -Level WARN ("[检查模式] 将执行：提交 → 打标签 {0} → 推送 → 创建 Release → 上传 SpaceMaster-{0}-win-x64.zip" -f $tagName)
        }
        exit 0
    }

    # ---------------------------------------------------------------- 构建门禁 --
    if (-not $SkipBuildGate) {
        Write-Log "构建门禁：dotnet build -c Release……"
        $buildResult = Invoke-Native -Exe 'dotnet' -ArgList @('build', (Join-Path $RepoRoot 'SpaceSnifferCleaner.sln'), '-c', 'Release', '--nologo', '-v', 'q')
        if ($buildResult.Code -ne 0) {
            Write-Log -Level ERROR ("构建失败，放弃本次备份（源码保持未提交）。输出尾部：`n{0}" -f (($buildResult.Output | Select-Object -Last 12) -join "`n"))
            exit 1
        }
        if (@($buildResult.Output | Where-Object { $_ -match ' error ' }).Count -gt 0) {
            Write-Log -Level ERROR "构建输出包含错误，放弃本次备份。"
            exit 1
        }
        Write-Log -Level OK "构建通过。"

        if ($RunTests) {
            Write-Log "测试门禁：非集成测试……"
            $filter = 'FullyQualifiedName!~RealDriveDryRunTests&FullyQualifiedName!~SpaceSnifferRunner_KillsProcessTreeOnTimeout_WhenExecutableAvailable'
            $testResult = Invoke-Native -Exe 'dotnet' -ArgList @('test', (Join-Path $RepoRoot 'SpaceSnifferCleaner.sln'), '-c', 'Release', '--no-build', '--filter', $filter, '--nologo', '-v', 'q')
            if ($testResult.Code -ne 0) {
                Write-Log -Level ERROR ("测试失败，放弃本次备份。输出尾部：`n{0}" -f (($testResult.Output | Select-Object -Last 12) -join "`n"))
                exit 1
            }
            Write-Log -Level OK "测试门禁通过。"
        }
    }

    # ---------------------------------------------------------------- 提交源码 --
    if ($pendingFiles.Count -gt 0) {
        Invoke-Git -GitArgs @('add', '-A') | Out-Null
        $staged = @(Invoke-GitQuiet -GitArgs @('diff', '--cached', '--name-status'))
        $added = @($staged | Where-Object { $_ -match '^A' }).Count
        $modified = @($staged | Where-Object { $_ -match '^M' }).Count
        $deleted = @($staged | Where-Object { $_ -match '^D' }).Count

        $commitSubject = "release: SpaceMaster $version 自动备份"
        if ($mode -eq 'CommitOnly') { $commitSubject = "chore: SpaceMaster $version 备份（无产品代码变更）" }
        if ($mode -eq 'RevisionRelease') { $commitSubject = "release: SpaceMaster $version 修订 r$revisionNumber 自动备份" }

        $bodyLines = @()
        $bodyLines += "由 build\backup-release.ps1 自动生成。"
        $bodyLines += ""
        $bodyLines += "- 版本号：$version（来源 Directory.Build.props）"
        $bodyLines += "- 备份模式：$mode"
        $bodyLines += "- 变更统计：新增 $added / 修改 $modified / 删除 $deleted"
        if ($SkipBuildGate) { $bodyLines += "- 构建门禁：已跳过" } else { $bodyLines += "- 构建门禁：通过" }
        if ($RunTests) { $bodyLines += "- 测试门禁：通过" }
        $bodyLines += ""
        $bodyLines += "文件清单："
        foreach ($s in ($staged | Select-Object -First 40)) { $bodyLines += "  $s" }
        if ($staged.Count -gt 40) { $bodyLines += ("  ……其余 {0} 个文件见提交差异" -f ($staged.Count - 40)) }

        $msgFile = Join-Path $env:TEMP ("spacemaster-commit-{0}.txt" -f $tagName)
        Write-TextFileNoBom -Path $msgFile -Text (@($commitSubject, '', $bodyLines) -join "`r`n")
        Invoke-Git -GitArgs @('commit', '-F', $msgFile) | Out-Null
        Remove-Item -LiteralPath $msgFile -Force -ErrorAction SilentlyContinue
        $headCommit = (@(Invoke-Git -GitArgs @('rev-parse', 'HEAD')) -join '').Trim()
        Write-Log -Level OK ("已提交 {0}：新增 {1} / 修改 {2} / 删除 {3}" -f $headCommit.Substring(0, 7), $added, $modified, $deleted)
    } else {
        Write-Log "工作树干净，跳过提交。"
    }

    if ($mode -eq 'CommitOnly') {
        Write-Log ("推送 {0}……" -f $branch)
        Invoke-Git -GitArgs @('push', 'origin', $branch) | Out-Null
        Write-Log -Level OK "源码已推送，未创建新版本（非产品代码变更）。"
        exit 0
    }

    # ---------------------------------------------------------------- 构建包 --
    function Find-PackageDir {
        param([string]$DirVersion)
        $shortVersion = $DirVersion -replace '\.0$', ''
        foreach ($c in @(
                (Join-Path $RepoRoot "dist\SpaceSnifferCleaner-v$DirVersion-win-x64"),
                (Join-Path $RepoRoot "dist\SpaceSnifferCleaner-v$shortVersion-win-x64"))) {
            if (Test-Path -LiteralPath $c) { return $c }
        }
        return $null
    }

    $packageKey = $tagName
    $packageDir = Find-PackageDir -DirVersion $packageKey
    if (($null -eq $packageDir) -and ($mode -eq 'NewVersion')) { $packageDir = Find-PackageDir -DirVersion $version }

    if (($null -eq $packageDir) -and ($mode -eq 'RevisionRelease')) {
        # 修订版必须从当前源码重新构建，不能复用上一版本的旧包
        $packageDir = $null
    }

    if (($null -eq $packageDir) -and (-not $NoAutoPublish)) {
        Write-Log ("缺少 {0} 的构建包，开始发布标准便携版……" -f $packageKey)
        $publishScript = Join-Path $RepoRoot 'build\publish-portable.ps1'
        $outDir = Join-Path $RepoRoot "dist\SpaceSnifferCleaner-v$packageKey-win-x64"
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $publishScript -Configuration Release -Runtime win-x64 -OutputDir $outDir
        if ($LASTEXITCODE -ne 0) { throw "publish-portable.ps1 执行失败，终止备份。" }
        $packageDir = Find-PackageDir -DirVersion $packageKey
    }
    if ($null -eq $packageDir) {
        Write-Log -Level WARN ("没有 {0} 的构建包，本次不发布 Release（源码已提交）。" -f $tagName)
        exit 3
    }

    $exePath = Join-Path $packageDir 'SpaceSnifferCleaner.exe'
    $exeVersion = (Get-Item -LiteralPath $exePath).VersionInfo.FileVersion
    if ($exeVersion -notlike "$version*") {
        throw ("构建包版本不匹配：包内 SpaceSnifferCleaner.exe 为 {0}，项目版本为 {1}。请先重新发布。" -f $exeVersion, $version)
    }
    Write-Log ("构建包：{0}（FileVersion {1}）" -f $packageDir, $exeVersion)

    $releaseDir = Join-Path $RepoRoot "dist\release-$tagName"
    if (-not (Test-Path -LiteralPath $releaseDir)) { New-Item -ItemType Directory -Path $releaseDir -Force | Out-Null }
    $zipName = "SpaceMaster-$tagName-win-x64.zip"
    $zipPath = Join-Path $releaseDir $zipName
    if (-not (Test-Path -LiteralPath $zipPath)) {
        Write-Log ("打包 {0}……" -f $zipName)
        Compress-Archive -Path (Join-Path $packageDir '*') -DestinationPath $zipPath -CompressionLevel Optimal
    }
    $zipHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
    $zipSize = (Get-Item -LiteralPath $zipPath).Length
    Write-Log ("包：{0}（{1:N2} MiB，SHA-256 {2}）" -f $zipName, ($zipSize / 1MB), $zipHash)

    # ---------------------------------------------------------------- 标签推送 --
    if (-not ($versionTags -contains $tagName)) {
        Invoke-Git -GitArgs @('tag', '-a', $tagName, '-m', "SpaceMaster $tagName - 自动备份") | Out-Null
    }
    Write-Log ("推送 {0} 与标签 {1}……" -f $branch, $tagName)
    Invoke-Git -GitArgs @('push', 'origin', $branch) | Out-Null
    Invoke-Git -GitArgs @('push', 'origin', $tagName) | Out-Null
    Write-Log -Level OK "推送完成。"

    # ---------------------------------------------------------------- 创建发布 --
    $previousTagText = '（无）'
    $stableTags = @($versionTags | Where-Object { $_ -match '^v\d+\.\d+\.\d+$' })
    if ($stableTags.Count -gt 0) {
        $sorted = @($stableTags | Sort-Object { [version]($_ -replace '^v', '') })
        $previousTagText = [string]$sorted[$sorted.Count - 1]
        if ($previousTagText -eq $tagName) {
            $previousTagText = if ($sorted.Count -gt 1) { [string]$sorted[$sorted.Count - 2] } else { '（无）' }
        }
    }

    $changedVsPrevious = @(Invoke-GitQuiet -GitArgs @('diff', '--name-only', 'HEAD~1', 'HEAD') | Where-Object { $_ -ne '' })
    $fileCount = @(Get-ChildItem -LiteralPath $packageDir -Recurse -File).Count

    $bodyLines = @()
    $bodyLines += "## SpaceMaster $tagName"
    $bodyLines += ""
    $bodyLines += "> 由 ``build\backup-release.ps1`` 自动生成的版本快照。"
    $bodyLines += ""
    $bodyLines += "### 版本信息"
    $bodyLines += "- 版本号：**$version**"
    $bodyLines += "- 上一版本：$previousTagText"
    $bodyLines += "- 提交：``$($headCommit.Substring(0, 7))``"
    $bodyLines += "- 备份时间：$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    $bodyLines += "- 目标框架：.NET 8 WindowsDesktop（自包含，Windows 10/11 x64）"
    $bodyLines += ""
    $bodyLines += "### 本次变更（相对上一提交，共 $($changedVsPrevious.Count) 个文件）"
    foreach ($f in ($changedVsPrevious | Select-Object -First 30)) { $bodyLines += "- ``$f``" }
    if ($changedVsPrevious.Count -gt 30) { $bodyLines += "- ……其余 $($changedVsPrevious.Count - 30) 个文件见提交差异" }
    $bodyLines += ""
    $bodyLines += "### 下载"
    $bodyLines += "| 文件 | 说明 |"
    $bodyLines += "| --- | --- |"
    $bodyLines += "| ``$zipName`` | 标准便携版：WPF 桌面端 + 只读 CLI + 内置 SpaceSniffer 引擎（$fileCount 个文件） |"
    $bodyLines += ""
    $bodyLines += "### 校验值（SHA-256）"
    $bodyLines += '```'
    $bodyLines += "$zipName  $zipHash"
    $bodyLines += '```'
    $bodyLines += ""
    $bodyLines += "### 验证"
    if ($SkipBuildGate) { $bodyLines += "- 构建门禁：跳过（按运行参数）" } else { $bodyLines += "- 构建门禁：``dotnet build -c Release`` 通过" }
    if ($RunTests) { $bodyLines += "- 测试门禁：非集成测试全部通过" }
    $bodyLines += "- 真实 Windows 主机与桌面交互：不在本流程内验证"
    $bodyLines += ""
    $bodyLines += "### 源码快照"
    $bodyLines += "标签 ``$tagName`` 指向 ``$($headCommit.Substring(0, 7))``，可完整恢复本次源码；源码仓库不含 ``dist/`` 产物。"
    $releaseBody = $bodyLines -join "`n"

    $isPrerelease = $Prerelease.IsPresent -or ($mode -eq 'RevisionRelease')
    $payloadObject = @{
        tag_name         = $tagName
        target_commitish = $headCommit
        name             = "SpaceMaster $tagName — 自动备份"
        body             = $releaseBody
        draft            = $false
        prerelease       = $isPrerelease
    }
    if (-not $isPrerelease) { $payloadObject['make_latest'] = 'true' }
    $payload = $payloadObject | ConvertTo-Json -Depth 4 -Compress

    $created = $null
    try {
        $created = Invoke-Api -Method 'POST' -Path "/repos/$RepoSlug/releases" -Body $payload
    } catch {
        throw ("创建 Release 失败：{0} {1}" -f $_.Exception.Message, $_.ErrorDetails.Message)
    }
    Write-Log -Level OK ("Release 已创建：{0}" -f $created.html_url)

    # ---------------------------------------------------------------- 上传附件 --
    $alreadyUploaded = $false
    foreach ($existing in $created.assets) {
        if ($existing.name -eq $zipName) { $alreadyUploaded = $true }
    }
    if ($alreadyUploaded) {
        Write-Log -Level WARN "该附件已存在，跳过重复上传。"
        exit 0
    }

    $uploadArgs = @(
        '-sS', '-X', 'POST',
        '-H', "Authorization: Bearer $token",
        '-H', 'Accept: application/vnd.github+json',
        '-H', 'User-Agent: SpaceMasterBackup',
        '-H', 'Content-Type: application/zip',
        '--data-binary', "@$zipPath",
        "$uploadBase/repos/$RepoSlug/releases/$($created.id)/assets?name=$zipName"
    ) + $curlProxy
    $uploadResult = & curl.exe @uploadArgs 2>&1
    if ($LASTEXITCODE -ne 0) { throw ("上传附件失败：{0}" -f (@($uploadResult) -join "`n")) }
    $asset = $uploadResult | ConvertFrom-Json
    if ($null -eq $asset.id) { throw ("上传返回异常：{0}" -f (@($uploadResult) -join "`n")) }
    Write-Log -Level OK ("附件已上传：{0}（{1} 字节，状态 {2}）" -f $asset.name, $asset.size, $asset.state)

    # ---------------------------------------------------------------- 远端核对 --
    $verify = Invoke-Api -Method 'GET' -Path "/repos/$RepoSlug/releases/tags/$tagName"
    $assetOk = $false
    foreach ($a in $verify.assets) {
        if ($a.name -eq $zipName -and $a.size -eq $zipSize) { $assetOk = $true }
    }
    $httpOk = $false
    try {
        $headParams = @{
            Uri                = "https://github.com/$RepoSlug/releases/download/$tagName/$zipName"
            Method             = 'Head'
            UseBasicParsing    = $true
            MaximumRedirection = 5
            TimeoutSec         = 60
        }
        if ($gitProxy) { $headParams['Proxy'] = $gitProxy }
        $resp = Invoke-WebRequest @headParams
        $httpOk = ($resp.StatusCode -eq 200)
    } catch {
        $httpOk = $false
    }
    if (-not ($assetOk -and $httpOk)) {
        throw ("远端核对未通过：附件匹配={0}，下载可达={1}" -f $assetOk, $httpOk)
    }
    Write-Log -Level OK ("核对通过：标签 {0} / 附件 {1} / 下载 HTTP 200 / SHA-256 {2}" -f $tagName, $zipName, $zipHash)
    Write-Log ("备份完成：{0}" -f $created.html_url)
    exit 0
}
catch {
    Write-Log -Level ERROR ("备份中止：{0}" -f $_.Exception.Message)
    Write-Log -Level ERROR ("位置：{0}" -f $_.InvocationInfo.PositionMessage)
    exit 1
}
finally {
    if (Test-Path -LiteralPath $lockFile) { Remove-Item -LiteralPath $lockFile -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $logDir) {
        Get-ChildItem -LiteralPath $logDir -Filter 'backup-*.log' -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-$LogRetentionDays) } |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }
}

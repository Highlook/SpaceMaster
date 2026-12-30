using System.Diagnostics;
using System.Text.RegularExpressions;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;

namespace SpaceSnifferCleaner.Core.Analyzers;

public sealed record ScanProgressUpdate(string Stage, int Percent, string Message)
{
    public string? CurrentPath { get; init; }
    public int FilesEnumerated { get; init; }
    public int DirectoriesEnumerated { get; init; }
    public long ScannedLogicalBytes { get; init; }
    public int SkippedCount { get; init; }
    public int RuleIndex { get; init; }
    public int RuleTotal { get; init; }
    public string? CurrentRuleName { get; init; }
}

public sealed class LocalScanCoordinator
{
    private const long DefaultLargeSuspiciousThresholdBytes = 500L * 1024 * 1024;

    private static readonly Regex VssUsedRegex = new(
        @"(?:Used\s+Shadow\s+Copy\s+Storage\s+space|已使用的卷影副本存储空间|Used)\s*[:：]\s*(?<val>[^\r\n(]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static long _globalGenerationCounter;

    private readonly ISpaceSnifferRunner _spaceSnifferRunner;
    private readonly SoftwareInventoryService _softwareInventory;
    private readonly IPathGuard _pathGuard;
    private readonly ICommandRunner _commandRunner;
    private readonly DismComponentStoreAnalyzer _dismAnalyzer;
    private readonly DuplicateAndDeadFileAnalyzer _duplicateAnalyzer;
    private readonly ExternalToolDetector _externalToolDetector;
    private readonly IVolumeIdentityProvider _volumeIdentityProvider;
    private readonly VolumeInventoryEngine _inventoryEngine;

    public LocalScanCoordinator(
        ISpaceSnifferRunner? spaceSnifferRunner = null,
        SoftwareInventoryService? softwareInventory = null,
        IPathGuard? pathGuard = null,
        ICommandRunner? commandRunner = null,
        DismComponentStoreAnalyzer? dismAnalyzer = null,
        DuplicateAndDeadFileAnalyzer? duplicateAnalyzer = null,
        ExternalToolDetector? externalToolDetector = null,
        IVolumeIdentityProvider? volumeIdentityProvider = null,
        VolumeInventoryEngine? inventoryEngine = null)
    {
        _spaceSnifferRunner = spaceSnifferRunner ?? new SpaceSnifferRunner();
        _softwareInventory = softwareInventory ?? new SoftwareInventoryService();
        _pathGuard = pathGuard ?? new PathGuard(_softwareInventory.RegistryReader);
        _commandRunner = commandRunner ?? new ProcessCommandRunner();
        _dismAnalyzer = dismAnalyzer ?? new DismComponentStoreAnalyzer(_commandRunner);
        _duplicateAnalyzer = duplicateAnalyzer ?? new DuplicateAndDeadFileAnalyzer();
        _externalToolDetector = externalToolDetector ?? new ExternalToolDetector(_softwareInventory.RegistryReader);
        _volumeIdentityProvider = volumeIdentityProvider ?? new WindowsVolumeIdentityProvider();
        _inventoryEngine = inventoryEngine ?? new VolumeInventoryEngine();
    }

    public TimeSpan SpaceSnifferTimeout { get; set; } = TimeSpan.FromSeconds(120);
    public long LargeSuspiciousThresholdBytes { get; set; } = DefaultLargeSuspiciousThresholdBytes;

    public async Task<ScanReport> ScanAsync(
        ScanEnvironmentContext env,
        IProgress<ScanProgressUpdate>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(env);

        var warnings = new List<string>();
        var stageStatuses = new List<StageStatusInfo>();
        string targetDrive = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot);
        (long driveTotalBytes, long driveFreeBytes) = TryGetDriveSpace(targetDrive);

        ScanProfile profile = env.Profile ?? ScanProfile.CreateDeep() with
        {
            DuplicateMinBytes = env.DuplicateMinBytes,
            IncludeSpaceSnifferByDefault = env.IncludeSpaceSniffer,
            IncludeDuplicatesByDefault = env.IncludeDuplicates,
            IncludeDeadFilesByDefault = env.IncludeDeadFiles,
            IncludeDismByDefault = env.IncludeDism
        };

        VolumeIdentity volumeIdentity = _volumeIdentityProvider.GetVolumeIdentity(targetDrive);
        long generation = Interlocked.Increment(ref _globalGenerationCounter);
        var session = new ScanSessionInfo(
            SessionId: Guid.NewGuid().ToString("N"),
            Generation: generation,
            Volume: volumeIdentity,
            CanonicalRoot: targetDrive,
            ProfileName: profile.DisplayName,
            OptionsRevision: env.OptionsRevision,
            RulesVersion: "2.0",
            StartedUtc: DateTime.UtcNow,
            IsElevated: env.IsElevated);

        var invSw = Stopwatch.StartNew();
        progress?.Report(new ScanProgressUpdate("Inventory", 8, "正在读取已安装软件清单与受保护目录..."));
        IReadOnlyList<InstalledSoftwareEntry> installedApps = _softwareInventory.GetInstalledSoftware();

        progress?.Report(new ScanProgressUpdate("ExternalTools", 15, "正在检测本机可用诊断与清理工具..."));
        IReadOnlyList<ExternalToolInfo> externalTools = _externalToolDetector.Detect(env, installedApps);
        invSw.Stop();
        stageStatuses.Add(new StageStatusInfo(
            "Inventory",
            "软件与保护目录加载",
            ScanStageState.Completed,
            $"已加载 {installedApps.Count} 项软件信息与保护规则。",
            ProcessedCount: installedApps.Count,
            DurationMs: invSw.ElapsedMilliseconds));

        int lastFiles = 0;
        int lastDirs = 0;
        int lastSkipped = 0;
        long lastBytes = 0L;

        // Built-in single-pass volume inventory (independent of SpaceSniffer!)
        VolumeInventoryResult? inventoryResult = null;
        if (profile.TraverseEntireDrive)
        {
            progress?.Report(new ScanProgressUpdate("VolumeIndex", 25, "正在执行内置磁盘索引与小文件聚簇分析..."));
            IProgress<VolumeInventoryProgress>? volProgress = progress == null
                ? null
                : new InlineProgress<VolumeInventoryProgress>(u =>
                {
                    lastFiles = u.FilesEnumerated;
                    lastDirs = u.DirectoriesEnumerated;
                    lastBytes = u.LogicalBytes;
                    lastSkipped = u.SkippedCount;
                    progress.Report(new ScanProgressUpdate("VolumeIndex", 25, $"正在扫描目录索引：{u.FilesEnumerated:N0} 文件...")
                    {
                        CurrentPath = u.CurrentPath,
                        FilesEnumerated = u.FilesEnumerated,
                        DirectoriesEnumerated = u.DirectoriesEnumerated,
                        ScannedLogicalBytes = u.LogicalBytes,
                        SkippedCount = u.SkippedCount
                    });
                });

            inventoryResult = await Task.Run(() =>
                _inventoryEngine.BuildInventory(
                    env, installedApps, driveTotalBytes, driveFreeBytes, profile, null, volProgress, cancellationToken),
                cancellationToken).ConfigureAwait(false);

            lastFiles = inventoryResult.Summary.TotalFilesEnumerated;
            lastDirs = inventoryResult.Summary.TotalDirectoriesEnumerated;
            lastBytes = inventoryResult.Summary.TotalLogicalBytes;
            lastSkipped = inventoryResult.Summary.SkippedRegionsCount;

            stageStatuses.Add(new StageStatusInfo(
                "VolumeInventory",
                "内置空间索引与小文件分析",
                inventoryResult.Summary.IsPartial ? ScanStageState.PartialCompleted : ScanStageState.Completed,
                inventoryResult.Summary.IsPartial
                    ? $"已索引 {inventoryResult.Summary.TotalFilesEnumerated:N0} 个文件，跳过 {inventoryResult.Summary.SkippedRegionsCount:N0} 处受限区域" +
                      (inventoryResult.Summary.BudgetExceeded ? "（已达预算上限）" : string.Empty)
                    : $"已索引 {inventoryResult.Summary.TotalFilesEnumerated:N0} 个文件，发现 {inventoryResult.SmallFileClusters.Count} 组小文件堆积。",
                CanRetry: false,
                ProcessedCount: inventoryResult.Summary.TotalFilesEnumerated,
                SkippedCount: inventoryResult.Summary.SkippedRegionsCount,
                DurationMs: inventoryResult.Summary.DurationMs));
        }
        else
        {
            stageStatuses.Add(new StageStatusInfo("VolumeInventory", "内置空间索引与小文件分析", ScanStageState.NotEnabled, "当前快速扫描未启用全盘遍历。"));
        }

        // SpaceSniffer export (optional supplement; failure NEVER hides built-in inventory!)
        bool spaceSnifferFallbackUsed = false;
        IReadOnlyList<SpaceSnifferEntry> spaceSnifferEntries = [];
        SpaceSnifferSummary? spaceSnifferSummary = null;

        if (env.IncludeSpaceSniffer)
        {
            progress?.Report(new ScanProgressUpdate("SpaceSniffer", 42, "正在运行 SpaceSniffer 空间分布导出..."));
            string tempDir = Path.Combine(Path.GetTempPath(), "SpaceSnifferCleaner", Guid.NewGuid().ToString("N"));
            string tempExport = Path.Combine(tempDir, "grouped_by_folder.txt");
            var ssSw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                Directory.CreateDirectory(tempDir);
                TimeSpan ssTimeout = TimeSpan.FromSeconds(Math.Max(15, profile.SpaceSnifferTimeoutSeconds));
                if (SpaceSnifferTimeout != TimeSpan.FromSeconds(120))
                {
                    ssTimeout = SpaceSnifferTimeout;
                }

                SpaceSnifferRunResult ssResult = await _spaceSnifferRunner.RunExportAsync(
                    targetDrive,
                    env.SpaceSnifferFilter,
                    SpaceSnifferExportParser.ConfigGroupedByFolder,
                    tempExport,
                    ssTimeout,
                    cancellationToken).ConfigureAwait(false);
                ssSw.Stop();

                if (ssResult.Succeeded)
                {
                    spaceSnifferEntries = ssResult.Entries;
                    spaceSnifferSummary = ssResult.Summary;
                    bool dirOnly = ssResult.Entries.Count > 0 && ssResult.Entries.All(e => e.IsDirectory);
                    ScanStageState ssState = ssResult.Entries.Count == 0
                        ? ScanStageState.EmptyResult
                        : dirOnly ? ScanStageState.PartialCompleted : ScanStageState.Completed;
                    stageStatuses.Add(new StageStatusInfo(
                        "SpaceSniffer", "外部空间分布 (SpaceSniffer)", ssState,
                        ssState == ScanStageState.EmptyResult
                            ? "外部导出为空，内置索引仍独立生效。"
                            : dirOnly
                                ? $"外部导出仅返回目录 ({ssResult.Entries.Count} 项)，内置索引仍提供完整文件视图。"
                                : $"导出完成 ({ssResult.Entries.Count} 条)。",
                        CanRetry: ssState != ScanStageState.Completed,
                        ProcessedCount: ssResult.Entries.Count,
                        DurationMs: ssSw.ElapsedMilliseconds));
                }
                else
                {
                    spaceSnifferFallbackUsed = true;
                    string err = ssResult.ErrorMessage ?? "SpaceSniffer 导出未完成。";
                    warnings.Add(err);
                    stageStatuses.Add(new StageStatusInfo(
                        "SpaceSniffer", "外部空间分布 (SpaceSniffer)",
                        ssResult.TimedOut ? ScanStageState.TimedOut : ScanStageState.Failed,
                        ssResult.TimedOut
                            ? $"空间分布分析超时（已保留内置索引结果，可单独重试）。{err}"
                            : $"空间分布分析未完成（已保留内置索引结果，可单独重试）。{err}",
                        CanRetry: true,
                        DurationMs: ssSw.ElapsedMilliseconds));
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                ssSw.Stop();
                spaceSnifferFallbackUsed = true;
                warnings.Add($"SpaceSniffer 导出失败 ({ex.Message})；内置索引结果不受影响。");
                stageStatuses.Add(new StageStatusInfo(
                    "SpaceSniffer", "外部空间分布 (SpaceSniffer)", ScanStageState.Failed,
                    $"导出异常: {ex.Message}", CanRetry: true, DurationMs: ssSw.ElapsedMilliseconds));
            }
            finally
            {
                TryDeleteTempDirectory(tempDir);
            }
        }
        else
        {
            stageStatuses.Add(new StageStatusInfo("SpaceSniffer", "外部空间分布 (SpaceSniffer)", ScanStageState.NotEnabled, "未启用外部 SpaceSniffer 导出（内置引擎独立分析）。"));
        }

        // DISM Component Store analysis (strictly gated on SystemDriveRoot)
        progress?.Report(new ScanProgressUpdate("DISM", 55, "正在检查 Windows 组件存储 (WinSxS) 状态...")
        {
            FilesEnumerated = lastFiles,
            DirectoriesEnumerated = lastDirs,
            ScannedLogicalBytes = lastBytes,
            SkippedCount = lastSkipped
        });
        DismComponentStoreStatus? dismStatus = null;
        if (env.IncludeDism)
        {
            var dismSw = Stopwatch.StartNew();
            dismStatus = await _dismAnalyzer.AnalyzeAsync(env, cancellationToken).ConfigureAwait(false);
            dismSw.Stop();
            stageStatuses.Add(new StageStatusInfo(
                "DISM", "系统组件存储 (DISM)",
                !dismStatus.SupportedOnTargetDrive ? ScanStageState.NotEnabled
                    : dismStatus.ElevationRequired ? ScanStageState.AccessDenied
                    : dismStatus.Succeeded ? ScanStageState.Completed : ScanStageState.Failed,
                !dismStatus.SupportedOnTargetDrive ? "非系统盘，跳过 DISM 分析。"
                    : dismStatus.ElevationRequired ? "需要管理员权限执行组件分析。"
                    : dismStatus.Succeeded ? "组件分析已完成（只读）。" : "DISM 未返回有效结果。",
                CanRetry: dismStatus.SupportedOnTargetDrive && !dismStatus.Succeeded && !dismStatus.ElevationRequired,
                DurationMs: dismSw.ElapsedMilliseconds));
        }
        else
        {
            stageStatuses.Add(new StageStatusInfo("DISM", "系统组件存储 (DISM)", ScanStageState.NotEnabled, "未启用 DISM 组件分析。"));
        }

        // Rule catalog sizing & PathGuard verification
        var rulesSw = Stopwatch.StartNew();
        long lastRuleReportMs = -250;
        progress?.Report(new ScanProgressUpdate("Rules", 60, "正在评估多层缓存、更新残留与版本规则...")
        {
            FilesEnumerated = lastFiles,
            DirectoriesEnumerated = lastDirs,
            ScannedLogicalBytes = lastBytes,
            SkippedCount = lastSkipped
        });
        var cleanupCandidates = new List<ScanCandidateItem>();
        IReadOnlyList<ResolvedCleanupTarget> resolvedTargets = CleanupRuleCatalog.ResolveApplicableTargets(
            env,
            installedApps,
            _softwareInventory.RegistryReader);

        int inaccessibleProfileDirs = 0;
        int ruleTotal = resolvedTargets.Count;
        for (int i = 0; i < ruleTotal; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ResolvedCleanupTarget target = resolvedTargets[i];
            int ruleIdx = i + 1;
            string ruleName = target.Rule.DisplayName;
            int pct = 60 + (ruleTotal > 0 ? (int)(ruleIdx * 16.0 / ruleTotal) : 0);

            void ReportRuleHeartbeat(string activePath, bool force = false)
            {
                if (progress == null) return;
                long nowMs = rulesSw.ElapsedMilliseconds;
                if (!force && nowMs - lastRuleReportMs < 200) return;
                lastRuleReportMs = nowMs;
                progress.Report(new ScanProgressUpdate("Rules", pct, $"正在核对应用缓存规则：{ruleName} ({ruleIdx}/{ruleTotal})")
                {
                    CurrentPath = activePath,
                    FilesEnumerated = lastFiles,
                    DirectoriesEnumerated = lastDirs,
                    ScannedLogicalBytes = lastBytes,
                    SkippedCount = lastSkipped,
                    RuleIndex = ruleIdx,
                    RuleTotal = ruleTotal,
                    CurrentRuleName = ruleName
                });
            }

            ReportRuleHeartbeat(target.TargetPath, force: i == 0 || i == ruleTotal - 1);

            PathGuardResult guardResult = _pathGuard.EvaluateTarget(
                new PathGuardRequest(target.TargetPath, TargetOrigin.CatalogRule, target.Rule, ExplicitUserConfirmed: false),
                installedApps,
                env);

            if (guardResult.Decision != PathGuardDecision.Allowed)
            {
                continue;
            }

            ScanCandidateItem? candidate = await EvaluateCatalogTargetAsync(
                target,
                guardResult,
                env,
                dismStatus,
                cancellationToken,
                () => inaccessibleProfileDirs++,
                p => ReportRuleHeartbeat(p)).ConfigureAwait(false);

            if (candidate != null)
            {
                cleanupCandidates.Add(candidate);
            }
        }
        rulesSw.Stop();

        stageStatuses.Add(new StageStatusInfo(
            "Rules",
            "应用缓存与维护规则核对",
            ScanStageState.Completed,
            $"已核对 {resolvedTargets.Count} 项缓存与维护规则，命中 {cleanupCandidates.Count} 项。",
            ProcessedCount: resolvedTargets.Count,
            SkippedCount: inaccessibleProfileDirs,
            DurationMs: rulesSw.ElapsedMilliseconds));

        if (inaccessibleProfileDirs > 0)
        {
            warnings.Add($"已跳过 {inaccessibleProfileDirs} 处受限目录（通常为其他用户配置文件，需管理员权限读取）。");
        }

        // Duplicate large files, dead files & unknown plugins (reuse single-pass inventory when available!)
        var heurSw = Stopwatch.StartNew();
        progress?.Report(new ScanProgressUpdate("Heuristics", 78, "正在分析重复内容、长期未修改文件与未知插件...")
        {
            FilesEnumerated = lastFiles,
            DirectoriesEnumerated = lastDirs,
            ScannedLogicalBytes = lastBytes,
            SkippedCount = lastSkipped
        });
        DuplicateAndDeadAnalysisResult dupAndDead = inventoryResult != null
            ? await _duplicateAnalyzer.AnalyzeFromSnapshotsAsync(
                inventoryResult.EligibleFilesForHeuristics,
                env,
                installedApps,
                utcNowOverride: null,
                cancellationToken).ConfigureAwait(false)
            : await _duplicateAnalyzer.AnalyzeAsync(
                env,
                installedApps,
                utcNowOverride: null,
                cancellationToken).ConfigureAwait(false);
        heurSw.Stop();
        warnings.AddRange(dupAndDead.Warnings);

        stageStatuses.Add(new StageStatusInfo(
            "Duplicates", "重复内容检测",
            !env.IncludeDuplicates ? ScanStageState.NotEnabled
                : dupAndDead.DuplicateGroups.Count == 0 ? ScanStageState.EmptyResult : ScanStageState.Completed,
            !env.IncludeDuplicates ? "当前档位未启用重复检测。"
                : $"发现 {dupAndDead.DuplicateGroups.Count} 组内容相同的重复文件。",
            ProcessedCount: dupAndDead.DuplicateGroups.Count,
            DurationMs: heurSw.ElapsedMilliseconds));

        // Surface non-personal duplicate copies (skip first copy per group so user retains at least one copy)
        foreach (DuplicateGroup group in dupAndDead.DuplicateGroups)
        {
            for (int i = 1; i < group.Files.Count; i++)
            {
                DuplicateFileEntry entry = group.Files[i];
                if (entry.IsInProtectedPersonalPath || ProtectedPathCatalog.IsPersonalPath(entry.FullPath, env))
                {
                    continue;
                }

                // B04: Read-only assets (VHDX, AI models, partial downloads) are never surfaced as deletable duplicate candidates
                if (ReadOnlyAssetPolicy.IsProtectedReadOnlyAssetFile(entry.FullPath, entry.SizeBytes))
                {
                    continue;
                }

                PathGuardResult dupGuard = _pathGuard.EvaluateTarget(
                    new PathGuardRequest(entry.FullPath, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
                    installedApps,
                    env);
                if (dupGuard.Decision != PathGuardDecision.Allowed)
                {
                    continue;
                }

                cleanupCandidates.Add(new ScanCandidateItem(
                    Id: $"dup:{group.Sha256[..Math.Min(12, group.Sha256.Length)]}:{i}:{entry.FullPath.ToLowerInvariant()}",
                    Origin: TargetOrigin.ManualHeuristicCandidate,
                    Kind: TargetKind.SingleFile,
                    SpecialHandler: SpecialHandlerKind.None,
                    Tier: RiskTier.L2_SystemOrConfirm,
                    Category: "DuplicateLargeFile",
                    DisplayName: $"重复内容 ({Path.GetFileName(entry.FullPath)})",
                    TargetPath: entry.FullPath,
                    FilePattern: null,
                    EstimatedBytes: entry.SizeBytes,
                    IsSelectedByDefault: false,
                    RequiresExplicitSelection: true,
                    IsDeletable: true,
                    RequiresElevation: false,
                    RemoveContainerIfEmpty: false,
                    Evidence: $"校验一致 ({group.Sha256[..Math.Min(16, group.Sha256.Length)]}...)，保留副本: {group.Files[0].FullPath}",
                    StatusNote: "需人工确认（每组默认保留一份，建议移至回收站）",
                    InventoryKey: entry.PhysicalFileId != null ? $"PHY:{entry.PhysicalFileId.ToUpperInvariant()}" : null,
                    DuplicateGroupId: group.Sha256,
                    IsRetainedDuplicateCopy: false,
                    DataSource: inventoryResult != null ? "BuiltInInventory" : "LegacyTraversal"));
            }
        }

        // Surface non-personal dead files
        foreach (DeadFileCandidate dead in dupAndDead.DeadFileCandidates)
        {
            if (!dead.IsDeletable || ProtectedPathCatalog.IsPersonalPath(dead.FullPath, env) ||
                ReadOnlyAssetPolicy.IsProtectedReadOnlyAssetFile(dead.FullPath, dead.SizeBytes))
            {
                continue;
            }

            PathGuardResult deadGuard = _pathGuard.EvaluateTarget(
                new PathGuardRequest(dead.FullPath, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
                installedApps,
                env);
            if (deadGuard.Decision != PathGuardDecision.Allowed)
            {
                continue;
            }

            cleanupCandidates.Add(new ScanCandidateItem(
                Id: $"dead:{dead.FullPath.ToLowerInvariant()}",
                Origin: TargetOrigin.ManualHeuristicCandidate,
                Kind: TargetKind.SingleFile,
                SpecialHandler: SpecialHandlerKind.None,
                Tier: RiskTier.L2_SystemOrConfirm,
                Category: "DeadFile",
                DisplayName: $"长期未修改文件 ({Path.GetFileName(dead.FullPath)})",
                TargetPath: dead.FullPath,
                FilePattern: null,
                EstimatedBytes: dead.SizeBytes,
                IsSelectedByDefault: false,
                RequiresExplicitSelection: true,
                IsDeletable: true,
                RequiresElevation: false,
                RemoveContainerIfEmpty: false,
                Evidence: dead.Reason,
                StatusNote: "需人工确认（默认不勾选，建议移至回收站）",
                InventoryKey: !string.IsNullOrEmpty(dead.PhysicalFileId) ? $"PHY:{dead.PhysicalFileId.ToUpperInvariant()}" : null));
        }

        // Large unrecognized items: merge SpaceSniffer + Built-in inventory WITHOUT 50/300 truncation
        // P0-02: Unclassified large DIRECTORIES are strictly L0_ReadOnly (locate/drill-down only, never direct delete!)
        var summarySw = Stopwatch.StartNew();
        progress?.Report(new ScanProgressUpdate("LargeItems", 92, "正在整理扫描结果...")
        {
            FilesEnumerated = lastFiles,
            DirectoriesEnumerated = lastDirs,
            ScannedLogicalBytes = lastBytes,
            SkippedCount = lastSkipped
        });
        IReadOnlyList<ScanCandidateItem> largeSuspiciousItems = BuildLargeSuspiciousItems(
            spaceSnifferEntries,
            inventoryResult?.IndexedEntries ?? [],
            env,
            installedApps,
            cleanupCandidates,
            profile);

        // Attach 4-sentence technician explanations to every candidate
        var explainedCandidates = cleanupCandidates
            .OrderBy(c => c.Tier)
            .ThenByDescending(c => c.EstimatedBytes)
            .Select(c => c with { Explanation = c.Explanation ?? FindingExplanationBuilder.Build(c) })
            .ToArray();

        // A4: Duplicate directory grouping (read-only)
        IReadOnlyList<DuplicateDirectoryGroup> dupDirs = profile.IncludeDuplicateDirectories
            ? new DuplicateDirectoryAnalyzer().DetectDuplicateDirectories(dupAndDead.DuplicateGroups)
            : [];

        // Virtualization / WSL2 / Local AI model weights (read-only) — enforce strictest policy when merging!
        var specialAssets = profile.IncludeVirtualizationAndAi && inventoryResult != null
            ? new VirtualizationAndAiDetector().DetectFromInventory(inventoryResult.IndexedEntries)
            : [];

        var mergedLarge = largeSuspiciousItems.ToList();
        var mergedLargeIndexByPath = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < mergedLarge.Count; i++)
        {
            mergedLargeIndexByPath[ProtectedPathCatalog.CanonicalizePath(mergedLarge[i].TargetPath)] = i;
        }

        foreach (SpecialAssetFinding asset in specialAssets)
        {
            var assetCand = new ScanCandidateItem(
                Id: $"asset:{asset.CanonicalPath.ToLowerInvariant()}",
                Origin: TargetOrigin.ManualHeuristicCandidate,
                Kind: TargetKind.SingleFile,
                SpecialHandler: SpecialHandlerKind.None,
                Tier: RiskTier.L0_ReadOnly,
                Category: asset.AssetKind,
                DisplayName: $"{asset.OwnerApp} ({Path.GetFileName(asset.CanonicalPath)})",
                TargetPath: asset.CanonicalPath,
                FilePattern: null,
                EstimatedBytes: asset.LogicalBytes,
                IsSelectedByDefault: false,
                RequiresExplicitSelection: true,
                IsDeletable: false,
                RequiresElevation: false,
                RemoveContainerIfEmpty: false,
                Evidence: $"逻辑 {Execution.AuditReportWriter.FormatBytes(asset.LogicalBytes)} / 分配 {(asset.IsAllocatedKnown ? Execution.AuditReportWriter.FormatBytes(asset.AllocatedBytes) : "未知")}",
                StatusNote: asset.OfficialManagementHint,
                OwnerApp: asset.OwnerApp,
                ImpactSummary: asset.OfficialManagementHint,
                SuggestedAction: "仅定位，交给对应应用或官方命令管理",
                DataSource: "BuiltInInventory",
                AllocatedBytes: asset.IsAllocatedKnown ? asset.AllocatedBytes : null);
            var explained = assetCand with { Explanation = FindingExplanationBuilder.Build(assetCand) };

            string normAsset = ProtectedPathCatalog.CanonicalizePath(asset.CanonicalPath);
            if (mergedLargeIndexByPath.TryGetValue(normAsset, out int existingIdx))
            {
                // B04: Strictest policy ALWAYS wins — override any looser generic LargeSuspiciousItem!
                mergedLarge[existingIdx] = explained;
            }
            else
            {
                mergedLargeIndexByPath[normAsset] = mergedLarge.Count;
                mergedLarge.Add(explained);
            }
        }

        IReadOnlyList<string> protectedSummary = BuildProtectedPathsSummary(env, installedApps);
        summarySw.Stop();
        stageStatuses.Add(new StageStatusInfo(
            "ResultSummary",
            "结果整理与汇总",
            ScanStageState.Completed,
            $"已整理 {explainedCandidates.Length} 项候选与 {mergedLarge.Count} 项大体积条目。",
            ProcessedCount: explainedCandidates.Length,
            DurationMs: summarySw.ElapsedMilliseconds));

        progress?.Report(new ScanProgressUpdate("Complete", 100, "扫描完成。")
        {
            FilesEnumerated = lastFiles,
            DirectoriesEnumerated = lastDirs,
            ScannedLogicalBytes = lastBytes,
            SkippedCount = lastSkipped
        });

        return new ScanReport(
            TimestampUtc: DateTime.UtcNow,
            TargetDriveRoot: targetDrive,
            DriveTotalBytes: driveTotalBytes,
            DriveFreeBytes: driveFreeBytes,
            IsElevated: env.IsElevated,
            SpaceSnifferFallbackUsed: spaceSnifferFallbackUsed,
            SpaceSnifferEntries: spaceSnifferEntries,
            SpaceSnifferSummary: spaceSnifferSummary,
            CleanupCandidates: explainedCandidates,
            LargeSuspiciousItems: mergedLarge.OrderByDescending(i => i.EstimatedBytes).ToArray(),
            UnknownPlugins: dupAndDead.UnknownPlugins,
            InstalledSoftware: installedApps,
            ProtectedPathsSummary: protectedSummary,
            DismStatus: dismStatus,
            DuplicateGroups: dupAndDead.DuplicateGroups,
            DeadFileCandidates: dupAndDead.DeadFileCandidates,
            ExternalTools: externalTools,
            Warnings: warnings.Distinct(StringComparer.Ordinal).ToArray(),
            Session: session,
            InventorySummary: inventoryResult?.Summary,
            SmallFileClusters: inventoryResult?.SmallFileClusters ?? [],
            DuplicateDirectories: dupDirs,
            StageStatuses: stageStatuses,
            SpaceAccounting: inventoryResult?.SpaceAccounting,
            SnapshotDiff: null,
            AppBreakdowns: inventoryResult?.AppBreakdowns ?? [],
            IndexedEntries: inventoryResult?.IndexedEntries ?? []);
    }

    public async Task<ScanReport> RetrySpaceSnifferOnlyAsync(
        ScanReport existingReport,
        ScanEnvironmentContext env,
        string? scopedSubPath = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(existingReport);
        ArgumentNullException.ThrowIfNull(env);

        string target = string.IsNullOrWhiteSpace(scopedSubPath)
            ? ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot)
            : ProtectedPathCatalog.CanonicalizePath(scopedSubPath);

        string tempDir = Path.Combine(Path.GetTempPath(), "SpaceSnifferCleaner", Guid.NewGuid().ToString("N"));
        string tempExport = Path.Combine(tempDir, "grouped_by_folder.txt");
        var sw = System.Diagnostics.Stopwatch.StartNew();

        try
        {
            Directory.CreateDirectory(tempDir);
            TimeSpan timeout = TimeSpan.FromSeconds(Math.Max(15, env.Profile?.SpaceSnifferTimeoutSeconds ?? (int)SpaceSnifferTimeout.TotalSeconds));
            SpaceSnifferRunResult res = await _spaceSnifferRunner.RunExportAsync(
                target,
                env.SpaceSnifferFilter,
                SpaceSnifferExportParser.ConfigGroupedByFolder,
                tempExport,
                timeout,
                cancellationToken).ConfigureAwait(false);
            sw.Stop();

            var updatedStages = (existingReport.StageStatuses ?? [])
                .Where(s => !string.Equals(s.StageId, "SpaceSniffer", StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (res.Succeeded)
            {
                bool dirOnly = res.Entries.Count > 0 && res.Entries.All(e => e.IsDirectory);
                ScanStageState state = res.Entries.Count == 0
                    ? ScanStageState.EmptyResult
                    : dirOnly ? ScanStageState.PartialCompleted : ScanStageState.Completed;
                updatedStages.Add(new StageStatusInfo("SpaceSniffer", "外部空间分布 (SpaceSniffer)", state,
                    $"重试完成 ({res.Entries.Count} 条)。", CanRetry: state != ScanStageState.Completed,
                    ProcessedCount: res.Entries.Count, DurationMs: sw.ElapsedMilliseconds));

                IReadOnlyList<ScanCandidateItem> mergedLarge = BuildLargeSuspiciousItems(
                    res.Entries, existingReport.IndexedEntries ?? [], env, existingReport.InstalledSoftware,
                    existingReport.CleanupCandidates, env.Profile ?? ScanProfile.CreateDeep());

                return existingReport with
                {
                    SpaceSnifferFallbackUsed = false,
                    SpaceSnifferEntries = res.Entries,
                    SpaceSnifferSummary = res.Summary,
                    LargeSuspiciousItems = mergedLarge,
                    StageStatuses = updatedStages
                };
            }

            updatedStages.Add(new StageStatusInfo("SpaceSniffer", "外部空间分布 (SpaceSniffer)",
                res.TimedOut ? ScanStageState.TimedOut : ScanStageState.Failed,
                res.ErrorMessage ?? "重试未完成。", CanRetry: true, DurationMs: sw.ElapsedMilliseconds));

            return existingReport with
            {
                SpaceSnifferFallbackUsed = true,
                StageStatuses = updatedStages
            };
        }
        finally
        {
            TryDeleteTempDirectory(tempDir);
        }
    }

    private async Task<ScanCandidateItem?> EvaluateCatalogTargetAsync(
        ResolvedCleanupTarget target,
        PathGuardResult guardResult,
        ScanEnvironmentContext env,
        DismComponentStoreStatus? dismStatus,
        CancellationToken cancellationToken,
        Action onAccessDenied,
        Action<string>? onHeartbeat = null)
    {
        CleanupRule rule = target.Rule;
        string normPath = guardResult.NormalizedPath;
        string longPath = guardResult.LongIoPath;

        if (rule.SpecialHandler == SpecialHandlerKind.DismComponentStore)
        {
            if (dismStatus == null || !dismStatus.SupportedOnTargetDrive)
            {
                return null;
            }

            long est = 0L;
            string note;
            if (dismStatus.ElevationRequired)
            {
                note = "需管理员权限分析 WinSxS 可回收空间（绝不使用 /ResetBase）";
            }
            else if (dismStatus.Succeeded)
            {
                est = (dismStatus.BackupsAndDisabledFeaturesBytes ?? 0L) + (dismStatus.CacheAndTempBytes ?? 0L);
                note = dismStatus.CleanupRecommended
                    ? $"DISM 建议清理（可回收包: {dismStatus.ReclaimablePackages}；仅执行 /StartComponentCleanup）"
                    : "当前 DISM 未强制建议清理（仅在勾选确认后执行 /StartComponentCleanup）";
            }
            else
            {
                note = "DISM 状态未能解析，仍可手动选择安全清理 (/StartComponentCleanup)";
            }

            return new ScanCandidateItem(
                Id: $"rule:{rule.RuleId}:{normPath.ToLowerInvariant()}",
                Origin: TargetOrigin.CatalogRule,
                Kind: rule.Kind,
                SpecialHandler: rule.SpecialHandler,
                Tier: rule.Tier,
                Category: rule.Category,
                DisplayName: rule.DisplayName,
                TargetPath: normPath,
                FilePattern: rule.FilePattern,
                EstimatedBytes: est,
                IsSelectedByDefault: rule.IsSelectedByDefault,
                RequiresExplicitSelection: rule.RequiresExplicitSelection,
                IsDeletable: true,
                RequiresElevation: true,
                RemoveContainerIfEmpty: false,
                Evidence: dismStatus.LastCleanupDate != null
                    ? $"上次清理: {dismStatus.LastCleanupDate}"
                    : "WinSxS Component Store",
                StatusNote: note,
                RuleId: rule.RuleId,
                IsRebuildable: false);
        }

        if (rule.SpecialHandler == SpecialHandlerKind.VssShadowStorage)
        {
            return await EvaluateVssTargetAsync(rule, normPath, env, cancellationToken).ConfigureAwait(false);
        }

        if (rule.SpecialHandler == SpecialHandlerKind.WindowsOld)
        {
            if (!Directory.Exists(longPath))
            {
                return null;
            }

            (long bytes, bool denied) = ComputeDirectorySizeWithAccessCheck(normPath, null, cancellationToken, onHeartbeat);
            if (denied) onAccessDenied();

            return new ScanCandidateItem(
                Id: $"rule:{rule.RuleId}:{normPath.ToLowerInvariant()}",
                Origin: TargetOrigin.CatalogRule,
                Kind: rule.Kind,
                SpecialHandler: rule.SpecialHandler,
                Tier: rule.Tier,
                Category: rule.Category,
                DisplayName: rule.DisplayName,
                TargetPath: normPath,
                FilePattern: null,
                EstimatedBytes: bytes,
                IsSelectedByDefault: false,
                RequiresExplicitSelection: true,
                IsDeletable: true,
                RequiresElevation: true,
                RemoveContainerIfEmpty: false,
                Evidence: "Windows.old 旧系统备份目录",
                StatusNote: "将引导打开 cleanmgr.exe / 存储感知（绝不修改注册表或强制 rd /s）",
                RuleId: rule.RuleId,
                IsRebuildable: false);
        }

        if (rule.SpecialHandler == SpecialHandlerKind.RecycleBin)
        {
            if (!Directory.Exists(longPath))
            {
                return null;
            }

            (long bytes, bool denied) = ComputeDirectorySizeWithAccessCheck(normPath, null, cancellationToken, onHeartbeat);
            if (denied) onAccessDenied();
            if (bytes <= 0 && !denied)
            {
                return null;
            }

            return new ScanCandidateItem(
                Id: $"rule:{rule.RuleId}:{normPath.ToLowerInvariant()}",
                Origin: TargetOrigin.CatalogRule,
                Kind: rule.Kind,
                SpecialHandler: rule.SpecialHandler,
                Tier: rule.Tier,
                Category: rule.Category,
                DisplayName: rule.DisplayName,
                TargetPath: normPath,
                FilePattern: null,
                EstimatedBytes: bytes,
                IsSelectedByDefault: false,
                RequiresExplicitSelection: true,
                IsDeletable: true,
                RequiresElevation: false,
                RemoveContainerIfEmpty: false,
                Evidence: $"仅限目标盘 {env.TargetDriveRoot} 回收站",
                StatusNote: denied ? "部分回收站子项需管理员权限读取" : "需人工勾选确认后清空",
                RuleId: rule.RuleId,
                IsRebuildable: false);
        }

        if (string.Equals(rule.RuleId, CleanupRuleCatalog.BoostInterprocessRuleId, StringComparison.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(longPath))
            {
                return null;
            }

            long bytes = ComputeBoostInterprocessStaleBytes(normPath, env.LastBootUpTimeUtc);
            if (bytes <= 0)
            {
                return null;
            }

            return new ScanCandidateItem(
                Id: $"rule:{rule.RuleId}:{normPath.ToLowerInvariant()}",
                Origin: TargetOrigin.CatalogRule,
                Kind: rule.Kind,
                SpecialHandler: rule.SpecialHandler,
                Tier: rule.Tier,
                Category: rule.Category,
                DisplayName: rule.DisplayName,
                TargetPath: normPath,
                FilePattern: null,
                EstimatedBytes: bytes,
                IsSelectedByDefault: rule.IsSelectedByDefault,
                RequiresExplicitSelection: rule.RequiresExplicitSelection,
                IsDeletable: true,
                RequiresElevation: rule.RequiresElevation,
                RemoveContainerIfEmpty: false,
                Evidence: $"早于上次开机时间 {env.LastBootUpTimeUtc:yyyy-MM-dd HH:mm:ss} UTC 的遗留条目",
                StatusNote: "已校验时间戳早于本次开机",
                RuleId: rule.RuleId,
                IsRebuildable: rule.IsRebuildable);
        }

        if (rule.Kind == TargetKind.SingleFile)
        {
            if (!File.Exists(longPath) || DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(longPath))
            {
                return null;
            }

            long len;
            try
            {
                len = new FileInfo(longPath).Length;
            }
            catch (UnauthorizedAccessException)
            {
                onAccessDenied();
                return null;
            }
            catch
            {
                return null;
            }

            if (len <= 0)
            {
                return null;
            }

            return new ScanCandidateItem(
                Id: $"rule:{rule.RuleId}:{normPath.ToLowerInvariant()}",
                Origin: TargetOrigin.CatalogRule,
                Kind: rule.Kind,
                SpecialHandler: rule.SpecialHandler,
                Tier: rule.Tier,
                Category: rule.Category,
                DisplayName: rule.DisplayName,
                TargetPath: normPath,
                FilePattern: rule.FilePattern,
                EstimatedBytes: len,
                IsSelectedByDefault: rule.IsSelectedByDefault,
                RequiresExplicitSelection: rule.RequiresExplicitSelection,
                IsDeletable: true,
                RequiresElevation: rule.RequiresElevation,
                RemoveContainerIfEmpty: false,
                Evidence: target.VersionEvidence ?? $"规则 {rule.RuleId}",
                StatusNote: rule.RequiresElevation && !env.IsElevated ? "建议以管理员身份清理" : "就绪",
                RuleId: rule.RuleId,
                IsRebuildable: rule.IsRebuildable);
        }

        if (!Directory.Exists(longPath))
        {
            return null;
        }

        (long dirBytes, bool accessDenied) = ComputeDirectorySizeWithAccessCheck(normPath, rule.FilePattern, cancellationToken, onHeartbeat);
        if (accessDenied)
        {
            onAccessDenied();
        }

        if (dirBytes <= 0 && !accessDenied)
        {
            return null;
        }

        return new ScanCandidateItem(
            Id: $"rule:{rule.RuleId}:{normPath.ToLowerInvariant()}",
            Origin: TargetOrigin.CatalogRule,
            Kind: rule.Kind,
            SpecialHandler: rule.SpecialHandler,
            Tier: rule.Tier,
            Category: rule.Category,
            DisplayName: rule.DisplayName,
            TargetPath: normPath,
            FilePattern: rule.FilePattern,
            EstimatedBytes: dirBytes,
            IsSelectedByDefault: rule.IsSelectedByDefault,
            RequiresExplicitSelection: rule.RequiresExplicitSelection,
            IsDeletable: true,
            RequiresElevation: rule.RequiresElevation || accessDenied,
            RemoveContainerIfEmpty: rule.RemoveContainerIfEmpty,
            Evidence: target.VersionEvidence ?? $"规则 {rule.RuleId}",
            StatusNote: accessDenied
                ? "部分子目录受权限限制（可能需要管理员权限）"
                : rule.RequiresExplicitSelection ? "需人工勾选确认" : "就绪",
            RuleId: rule.RuleId,
            IsRebuildable: rule.IsRebuildable);
    }

    private async Task<ScanCandidateItem?> EvaluateVssTargetAsync(
        CleanupRule rule,
        string normPath,
        ScanEnvironmentContext env,
        CancellationToken cancellationToken)
    {
        if (!env.IsElevated)
        {
            return new ScanCandidateItem(
                Id: $"rule:{rule.RuleId}:{normPath.ToLowerInvariant()}",
                Origin: TargetOrigin.CatalogRule,
                Kind: rule.Kind,
                SpecialHandler: rule.SpecialHandler,
                Tier: rule.Tier,
                Category: rule.Category,
                DisplayName: rule.DisplayName,
                TargetPath: normPath,
                FilePattern: null,
                EstimatedBytes: 0L,
                IsSelectedByDefault: false,
                RequiresExplicitSelection: true,
                IsDeletable: true,
                RequiresElevation: true,
                RemoveContainerIfEmpty: false,
                Evidence: $"目标盘 {env.TargetDriveRoot} 卷影副本",
                StatusNote: "需管理员权限读取并删除最旧还原点 (/oldest)",
                RuleId: rule.RuleId);
        }

        char driveLetter = normPath.Length >= 1 ? char.ToUpperInvariant(normPath[0]) : 'C';
        string vssExe = Path.Combine(env.WindowsRoot, "System32", "vssadmin.exe");
        if (!File.Exists(vssExe))
        {
            vssExe = "vssadmin.exe";
        }

        CommandExecutionResult res = await _commandRunner.RunAsync(
            vssExe,
            $"list shadowstorage /for={driveLetter}:",
            TimeSpan.FromSeconds(30),
            cancellationToken).ConfigureAwait(false);

        string output = (res.StandardOutput + Environment.NewLine + res.StandardError).Trim();
        long? usedBytes = ParseVssShadowStorageUsedBytes(output);

        if (usedBytes is null or <= 0)
        {
            return null;
        }

        return new ScanCandidateItem(
            Id: $"rule:{rule.RuleId}:{normPath.ToLowerInvariant()}",
            Origin: TargetOrigin.CatalogRule,
            Kind: rule.Kind,
            SpecialHandler: rule.SpecialHandler,
            Tier: rule.Tier,
            Category: rule.Category,
            DisplayName: rule.DisplayName,
            TargetPath: normPath,
            FilePattern: null,
            EstimatedBytes: usedBytes.Value,
            IsSelectedByDefault: false,
            RequiresExplicitSelection: true,
            IsDeletable: true,
            RequiresElevation: true,
            RemoveContainerIfEmpty: false,
            Evidence: $"vssadmin list shadowstorage ({driveLetter}:)",
            StatusNote: "仅在确认后删除最旧卷影副本 (/oldest，绝不使用 /all)",
            RuleId: rule.RuleId);
    }

    public static long? ParseVssShadowStorageUsedBytes(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return null;
        }

        long total = 0L;
        bool matchedAny = false;
        foreach (Match m in VssUsedRegex.Matches(output))
        {
            if (SpaceSnifferExportParser.TryParseSizeBytes(m.Groups["val"].Value, out long bytes))
            {
                total += bytes;
                matchedAny = true;
            }
        }

        return matchedAny ? total : null;
    }

    private IReadOnlyList<ScanCandidateItem> BuildLargeSuspiciousItems(
        IReadOnlyList<SpaceSnifferEntry> spaceSnifferEntries,
        IReadOnlyList<IndexedVolumeEntry> indexedEntries,
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        IReadOnlyList<ScanCandidateItem> existingCandidates,
        ScanProfile profile)
    {
        var existingPaths = new HashSet<string>(
            existingCandidates.Select(c => ProtectedPathCatalog.CanonicalizePath(c.TargetPath)),
            StringComparer.OrdinalIgnoreCase);

        var items = new List<ScanCandidateItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long fileThreshold = Math.Min(LargeSuspiciousThresholdBytes, profile.LargeFileMinBytes);
        long dirThreshold = Math.Min(LargeSuspiciousThresholdBytes, profile.LargeDirectoryMinBytes);
        if (profile.Kind == ScanProfileKind.Quick)
        {
            fileThreshold = LargeSuspiciousThresholdBytes;
            dirThreshold = LargeSuspiciousThresholdBytes;
        }

        void TryAddEntry(string rawPath, long logicalBytes, long? allocatedBytes, bool isDir, string source, string? ownerApp, string? evidenceNote, bool isSparse)
        {
            long threshold = isDir ? dirThreshold : fileThreshold;
            if (logicalBytes < threshold) return;

            string norm = ProtectedPathCatalog.CanonicalizePath(rawPath);
            if (string.IsNullOrEmpty(norm) || norm.Length <= 3 || !seen.Add(norm)) return;
            if (existingPaths.Contains(norm) || CleanupRuleCatalog.FindMatchingRule(norm, env) != null) return;

            PathGuardResult guard = _pathGuard.EvaluateTarget(
                new PathGuardRequest(norm, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
                installedApps,
                env);
            if (guard.Decision != PathGuardDecision.Allowed) return;

            // P0-02 & B04: Unclassified large DIRECTORIES, virtual disks, AI models, partial downloads, and sparse files are strictly read-only!
            ReadOnlyAssetClassification roClass = ReadOnlyAssetPolicy.Classify(norm, logicalBytes, isDir, isSparse);
            bool readOnlyLocate = roClass.IsReadOnly;
            string extraSparse = isSparse && allocatedBytes.HasValue
                ? $"（逻辑 {Execution.AuditReportWriter.FormatBytes(logicalBytes)} / 实际分配 {Execution.AuditReportWriter.FormatBytes(allocatedBytes.Value)}）"
                : string.Empty;
            string itemCategory = roClass.IsReadOnly && !isDir && !isSparse ? roClass.Category : "LargeSuspiciousItem";
            string effectiveOwner = !string.IsNullOrWhiteSpace(ownerApp) ? ownerApp!
                : roClass.IsReadOnly && !string.IsNullOrWhiteSpace(roClass.OwnerApp) ? roClass.OwnerApp : ownerApp ?? string.Empty;

            items.Add(new ScanCandidateItem(
                Id: $"large:{norm.ToLowerInvariant()}",
                Origin: TargetOrigin.ManualHeuristicCandidate,
                Kind: isDir ? TargetKind.DirectoryContents : TargetKind.SingleFile,
                SpecialHandler: SpecialHandlerKind.None,
                Tier: readOnlyLocate ? RiskTier.L0_ReadOnly : RiskTier.L2_SystemOrConfirm,
                Category: itemCategory,
                DisplayName: $"{(isDir ? "大体积目录" : "大体积文件")} ({Path.GetFileName(norm)}){extraSparse}",
                TargetPath: norm,
                FilePattern: null,
                EstimatedBytes: logicalBytes,
                IsSelectedByDefault: false,
                RequiresExplicitSelection: true,
                IsDeletable: !readOnlyLocate,
                RequiresElevation: false,
                RemoveContainerIfEmpty: false,
                Evidence: !string.IsNullOrWhiteSpace(evidenceNote)
                    ? evidenceNote!
                    : $"{source} 发现 >= {Execution.AuditReportWriter.FormatBytes(threshold)}，未归入已知规则",
                StatusNote: readOnlyLocate
                    ? (!string.IsNullOrWhiteSpace(roClass.ManagementHint) ? roClass.ManagementHint : "仅只读定位/下钻查看（禁止直接清理）")
                    : "需人工核实用途（默认不勾选，建议移至回收站）",
                OwnerApp: string.IsNullOrWhiteSpace(effectiveOwner) ? null : effectiveOwner,
                DataSource: source,
                AllocatedBytes: allocatedBytes));
        }

        // First add built-in inventory entries (no 50/300 truncation!)
        foreach (IndexedVolumeEntry idx in indexedEntries.OrderByDescending(e => e.LogicalBytes))
        {
            TryAddEntry(idx.CanonicalPath, idx.LogicalBytes, idx.IsAllocatedKnown ? idx.AllocatedBytes : null,
                idx.IsDirectory, "BuiltInInventory", idx.OwnerApp, idx.OwnerEvidence, idx.IsSparse);
        }

        // Merge SpaceSniffer entries (retaining distinct DataSource attribution)
        foreach (SpaceSnifferEntry entry in spaceSnifferEntries.OrderByDescending(e => e.DiskSizeBytes))
        {
            TryAddEntry(entry.Path, entry.DiskSizeBytes, entry.DiskSizeBytes,
                entry.IsDirectory, "SpaceSniffer", null, null, isSparse: false);
        }

        return items.OrderByDescending(i => i.EstimatedBytes).ToArray();
    }

    private IReadOnlyList<string> BuildProtectedPathsSummary(
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> apps)
    {
        var list = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        ProtectedPathSet set = ProtectedPathCatalog.Build(env, apps);

        foreach (string p in env.PersonalProtectedRoots)
        {
            list.Add(p);
        }

        string winRoot = ProtectedPathCatalog.CanonicalizePath(env.WindowsRoot);
        if (!string.IsNullOrEmpty(winRoot))
        {
            list.Add(Path.Combine(winRoot, "System32"));
            list.Add(Path.Combine(winRoot, "SysWOW64"));
            list.Add(Path.Combine(winRoot, "WinSxS"));
            list.Add(Path.Combine(winRoot, "Installer"));
            list.Add(Path.Combine(winRoot, "Boot"));
        }

        string progData = ProtectedPathCatalog.CanonicalizePath(env.ProgramDataRoot);
        if (!string.IsNullOrEmpty(progData))
        {
            list.Add(Path.Combine(progData, "Package Cache"));
            list.Add(Path.Combine(progData, "Microsoft", "Windows Defender"));
        }

        foreach (string p in set.RecursiveProtectedSubtrees)
        {
            if (list.Count >= 300)
            {
                break;
            }

            list.Add(p);
        }

        foreach (string p in _softwareInventory.GetProtectedInstallDirectories(apps, env))
        {
            if (list.Count >= 500)
            {
                break;
            }

            list.Add(p);
        }

        return list.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static (long Bytes, bool AccessDenied) ComputeDirectorySizeWithAccessCheck(
        string directoryPath,
        string? filePattern,
        CancellationToken cancellationToken,
        Action<string>? onHeartbeat = null)
    {
        long total = 0L;
        bool denied = false;
        int fileCounter = 0;
        var stack = new Stack<string>();
        stack.Push(ProtectedPathCatalog.CanonicalizePath(directoryPath));

        while (stack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string current = stack.Pop();
            if (string.IsNullOrEmpty(current))
            {
                continue;
            }

            onHeartbeat?.Invoke(current);

            string longDir = ProtectedPathCatalog.ToLongIoPath(current);
            if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(longDir))
            {
                continue;
            }

            try
            {
                IEnumerable<string> files = string.IsNullOrWhiteSpace(filePattern)
                    ? Directory.EnumerateFiles(longDir)
                    : Directory.EnumerateFiles(longDir, filePattern);

                foreach (string file in files)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if ((++fileCounter & 63) == 0)
                    {
                        onHeartbeat?.Invoke(current);
                    }
                    if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(file))
                    {
                        continue;
                    }

                    try
                    {
                        total += new FileInfo(file).Length;
                    }
                    catch (UnauthorizedAccessException)
                    {
                        denied = true;
                    }
                    catch
                    {
                        // Ignore transient IO
                    }
                }

                foreach (string sub in Directory.EnumerateDirectories(longDir))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (!DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(sub))
                    {
                        stack.Push(ProtectedPathCatalog.CanonicalizePath(sub));
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (UnauthorizedAccessException)
            {
                denied = true;
            }
            catch
            {
                // Ignore transient IO
            }
        }

        return (total, denied);
    }

    private sealed class InlineProgress<T>(Action<T> onReport) : IProgress<T>
    {
        public void Report(T value) => onReport(value);
    }

    private static long ComputeBoostInterprocessStaleBytes(string boostDir, DateTime lastBootUtc)
    {
        long total = 0L;
        string longRoot = ProtectedPathCatalog.ToLongIoPath(boostDir);
        if (!Directory.Exists(longRoot))
        {
            return 0L;
        }

        try
        {
            foreach (string entry in Directory.EnumerateFileSystemEntries(longRoot))
            {
                if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(entry))
                {
                    continue;
                }

                try
                {
                    if (Directory.Exists(entry))
                    {
                        DateTime lw = Directory.GetLastWriteTimeUtc(entry);
                        if (lw < lastBootUtc)
                        {
                            total += DuplicateAndDeadFileAnalyzer.ComputeDirectorySizeSafe(entry);
                        }
                    }
                    else if (File.Exists(entry))
                    {
                        var fi = new FileInfo(entry);
                        if (fi.LastWriteTimeUtc < lastBootUtc)
                        {
                            total += fi.Length;
                        }
                    }
                }
                catch
                {
                    // Skip inaccessible entry
                }
            }
        }
        catch
        {
            // Skip inaccessible boost_interprocess root
        }

        return total;
    }

    private static (long TotalBytes, long FreeBytes) TryGetDriveSpace(string targetDriveRoot)
    {
        try
        {
            string root = ProtectedPathCatalog.GetDriveRoot(targetDriveRoot);
            if (string.IsNullOrEmpty(root))
            {
                return (0L, 0L);
            }

            var drive = new DriveInfo(root);
            if (!drive.IsReady)
            {
                return (0L, 0L);
            }

            return (drive.TotalSize, drive.AvailableFreeSpace);
        }
        catch
        {
            return (0L, 0L);
        }
    }

    private static void TryDeleteTempDirectory(string dir)
    {
        try
        {
            string longDir = ProtectedPathCatalog.ToLongIoPath(dir);
            if (Directory.Exists(longDir))
            {
                Directory.Delete(longDir, recursive: true);
            }
        }
        catch
        {
            // Best-effort temp cleanup
        }
    }
}

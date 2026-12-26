using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Execution;

public sealed record CleanupProgressUpdate(int CompletedItems, int TotalItems, string CurrentItemName);

public sealed class CleanupExecutor
{
    private readonly IPathGuard _pathGuard;
    private readonly IRecycleBinService _recycleBinService;
    private readonly SpecialCleanupHandlers _specialHandlers;
    private readonly AuditReportWriter _auditWriter;
    private readonly IVolumeIdentityProvider? _volumeIdentityProvider;
    private readonly IFileMetadataProvider _fileMetadataProvider;
    private readonly Func<string, (long TotalBytes, long FreeBytes)>? _driveSpaceReader;

    public CleanupExecutor(
        IPathGuard? pathGuard = null,
        IRecycleBinService? recycleBinService = null,
        ICommandRunner? commandRunner = null,
        SpecialCleanupHandlers? specialHandlers = null,
        AuditReportWriter? auditWriter = null,
        IVolumeIdentityProvider? volumeIdentityProvider = null,
        IFileMetadataProvider? fileMetadataProvider = null,
        Func<string, (long TotalBytes, long FreeBytes)>? driveSpaceReader = null)
    {
        _pathGuard = pathGuard ?? new PathGuard();
        _recycleBinService = recycleBinService ?? new RecycleBinService();
        ICommandRunner runner = commandRunner ?? new ProcessCommandRunner();
        _specialHandlers = specialHandlers ?? new SpecialCleanupHandlers(runner);
        _auditWriter = auditWriter ?? new AuditReportWriter();
        _volumeIdentityProvider = volumeIdentityProvider;
        _fileMetadataProvider = fileMetadataProvider ?? new WindowsFileMetadataProvider();
        _driveSpaceReader = driveSpaceReader;
    }

    public CleanupAuditReport? LastAuditReport { get; private set; }

    public async Task<CleanupAuditReport> ExecuteAsync(
        CleanupExecutionRequest request,
        IProgress<CleanupProgressUpdate>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(request.Environment);

        IReadOnlyList<ScanCandidateItem> items = request.SelectedItems ?? [];
        IReadOnlyList<InstalledSoftwareEntry> apps = request.InstalledSoftware ?? [];
        string envDriveRoot = ProtectedPathCatalog.CanonicalizePath(request.Environment.TargetDriveRoot);
        string activeDriveRoot = string.IsNullOrWhiteSpace(request.ActiveTargetDriveRoot)
            ? envDriveRoot
            : ProtectedPathCatalog.CanonicalizePath(request.ActiveTargetDriveRoot);
        string? activeVolumeId = !string.IsNullOrWhiteSpace(request.ActiveVolumeId)
            ? request.ActiveVolumeId
            : request.Environment.VolumeId;

        (long driveTotalBytes, long driveFreeBefore) = _driveSpaceReader != null
            ? _driveSpaceReader(envDriveRoot)
            : TryGetDriveSpace(envDriveRoot);

        // P0-01: Independent executor-level validation of session, drive root, and LIVE volume identity
        string? sessionMismatchMsg = null;
        if (!string.Equals(envDriveRoot, activeDriveRoot, StringComparison.OrdinalIgnoreCase))
        {
            sessionMismatchMsg = $"执行器拒绝：报告目标盘 ({envDriveRoot}) 与当前选定盘 ({activeDriveRoot}) 不一致，请重新扫描。";
        }
        else if (request.Session != null)
        {
            string sessionRoot = ProtectedPathCatalog.CanonicalizePath(request.Session.CanonicalRoot);
            if (!string.Equals(sessionRoot, activeDriveRoot, StringComparison.OrdinalIgnoreCase))
            {
                sessionMismatchMsg = $"执行器拒绝：扫描会话目标 ({sessionRoot}) 与当前目标 ({activeDriveRoot}) 不一致。";
            }
            else if (!string.IsNullOrWhiteSpace(activeVolumeId) &&
                     !string.Equals(request.Session.Volume.CompositeId, activeVolumeId, StringComparison.OrdinalIgnoreCase))
            {
                sessionMismatchMsg = $"执行器拒绝：卷标识已变更（可能同盘符更换了移动磁盘），旧计划已失效。";
            }
            else if (_volumeIdentityProvider != null ||
                     (envDriveRoot.Length == 3 && envDriveRoot[1] == ':' && envDriveRoot[2] == '\\'))
            {
                IVolumeIdentityProvider provider = _volumeIdentityProvider ?? new WindowsVolumeIdentityProvider();
                VolumeIdentity liveVol = provider.GetVolumeIdentity(envDriveRoot);
                if (!string.IsNullOrWhiteSpace(request.Session.Volume.VolumeGuid) &&
                    !string.Equals(liveVol.CompositeId, request.Session.Volume.CompositeId, StringComparison.OrdinalIgnoreCase))
                {
                    sessionMismatchMsg = $"执行器拒绝：实时读取的卷标识 ({liveVol.CompositeId}) 与扫描会话 ({request.Session.Volume.CompositeId}) 不一致。";
                }
            }
        }

        if (sessionMismatchMsg != null)
        {
            var mismatchResults = items.Select(item => new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier,
                ResolveEffectiveDeletionMode(item, request),
                Math.Max(0L, item.EstimatedBytes), Math.Max(0L, item.EstimatedBytes), 0L, 0, 0,
                "BlockedDriveMismatch", sessionMismatchMsg)).ToArray();

            return FinalizeAndWriteReport(
                request, mismatchResults, driveTotalBytes, driveFreeBefore, driveFreeBefore,
                estimatedReclaimBytes: 0L, actualItemReclaimedBytes: 0L,
                totalDeletedFiles: 0, totalSkippedItems: 0, totalBlockedItems: mismatchResults.Length,
                totalNotStartedItems: 0, totalGuidedItems: 0,
                plannedRecycleBytes: 0L, plannedImmediateReleaseBytes: 0L,
                actualRecycledBytes: 0L, actualPermanentDeletedBytes: 0L,
                rawSelectedBytes: items.Sum(i => Math.Max(0L, i.EstimatedBytes)),
                anyRecycled: false, anyWindowsOldGuided: false, wasCancelled: false,
                extraGuidance: [sessionMismatchMsg]);
        }

        // P0-04: Reject mixed MoveToRecycleBin + Empty Recycle Bin on same drive before ANY execution
        bool hasEmptyRecycleBin = items.Any(i => i.SpecialHandler == SpecialHandlerKind.RecycleBin);
        bool hasMoveToRecycleBin = items.Any(i =>
            i.SpecialHandler == SpecialHandlerKind.None &&
            i.IsDeletable &&
            i.Tier is not (RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden) &&
            ResolveEffectiveDeletionMode(i, request) == DeletionMode.MoveToRecycleBin);

        if (hasEmptyRecycleBin && hasMoveToRecycleBin)
        {
            const string conflictMsg = "执行器拒绝：同一批次不能同时包含“移至回收站”和“清空回收站”。请单独核实并分步执行。";
            var conflictResults = items.Select(item => new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier,
                ResolveEffectiveDeletionMode(item, request),
                Math.Max(0L, item.EstimatedBytes), Math.Max(0L, item.EstimatedBytes), 0L, 0, 0,
                "BlockedConflict", conflictMsg)).ToArray();

            return FinalizeAndWriteReport(
                request, conflictResults, driveTotalBytes, driveFreeBefore, driveFreeBefore,
                estimatedReclaimBytes: 0L, actualItemReclaimedBytes: 0L,
                totalDeletedFiles: 0, totalSkippedItems: 0, totalBlockedItems: conflictResults.Length,
                totalNotStartedItems: 0, totalGuidedItems: 0,
                plannedRecycleBytes: 0L, plannedImmediateReleaseBytes: 0L,
                actualRecycledBytes: 0L, actualPermanentDeletedBytes: 0L,
                rawSelectedBytes: items.Sum(i => Math.Max(0L, i.EstimatedBytes)),
                anyRecycled: false, anyWindowsOldGuided: false, wasCancelled: false,
                extraGuidance: [conflictMsg]);
        }

        // B01 + B02: Freeze manifest plan when not supplied; when supplied, apply latest exclusions & policy WITHOUT re-expanding!
        var planBuilder = new CleanupPlanBuilder(_pathGuard);
        CleanupPlan plan = request.ApprovedPlan != null
            ? planBuilder.ApplyConfirmedPolicyToFrozenPlan(
                request.ApprovedPlan,
                request.Environment,
                items,
                apps,
                request.L1DeletionMode,
                request.L2DeletionMode,
                request.ExplicitHighRiskConfirmed,
                request.PermanentDeleteVerifiedRebuildableOnly,
                request.DuplicateGroups)
            : planBuilder.BuildPlan(
                env: request.Environment,
                selectedItems: items,
                installedApps: apps,
                l1DeletionMode: request.L1DeletionMode,
                l2DeletionMode: request.L2DeletionMode,
                explicitHighRiskConfirmed: request.ExplicitHighRiskConfirmed,
                session: request.Session,
                activeTargetDriveRoot: activeDriveRoot,
                activeVolumeId: activeVolumeId,
                duplicateGroups: request.DuplicateGroups,
                utcNowOverride: null,
                cancellationToken: cancellationToken);

        var dupRetainedByPath = BuildDuplicateRetainedSnapshotMap(plan.RetainedDuplicates, request.DuplicateGroups, request.RetainedCopyOverrides);
        var planItemsById = plan.Items.ToDictionary(p => p.ItemId, StringComparer.OrdinalIgnoreCase);

        var results = new List<CleanupExecutionItemResult>(items.Count);
        long rawSelectedBytes = plan.RawSelectedUniqueBytes;
        long estimatedReclaimBytes = plan.ExecutableUniqueBytes; // P1-05: Only executable bytes!
        long actualItemReclaimedBytes = 0L;
        long actualRecycledBytes = 0L;
        long actualPermanentDeletedBytes = 0L;
        int totalDeletedFiles = 0;
        int totalSkippedItems = 0;
        int totalBlockedItems = 0;
        int totalNotStartedItems = 0;
        int totalGuidedItems = 0;
        bool anyRecycled = false;
        bool anyWindowsOldGuided = false;
        bool wasCancelled = false;

        try
        {
            for (int idx = 0; idx < items.Count; idx++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                ScanCandidateItem item = items[idx];
                progress?.Report(new CleanupProgressUpdate(idx, items.Count, item.DisplayName));

                DeletionMode effectiveMode = ResolveEffectiveDeletionMode(item, request);

                // 1. Basic deletability & risk tier gate
                if (!item.IsDeletable || item.Tier is RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden)
                {
                    totalBlockedItems++;
                    results.Add(new CleanupExecutionItemResult(
                        item.Id, item.Category, item.TargetPath, item.Tier, effectiveMode,
                        item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 0,
                        "Blocked", $"Item tier '{item.Tier}' or IsDeletable=false cannot be executed."));
                    continue;
                }

                // 2. Explicit high-risk confirmation gate
                if (item.RequiresExplicitSelection && !request.ExplicitHighRiskConfirmed)
                {
                    totalBlockedItems++;
                    results.Add(new CleanupExecutionItemResult(
                        item.Id, item.Category, item.TargetPath, item.Tier, effectiveMode,
                        item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 0,
                        "Blocked", "High-risk or manual-selection item requires ExplicitHighRiskConfirmed=true."));
                    continue;
                }

                // 3. Elevation gate
                if (item.RequiresElevation && !request.Environment.IsElevated)
                {
                    totalSkippedItems++;
                    results.Add(new CleanupExecutionItemResult(
                        item.Id, item.Category, item.TargetPath, item.Tier, effectiveMode,
                        item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 1,
                        "SkippedElevationRequired", "Administrator elevation is required for this item."));
                    continue;
                }

                // 4. Authoritative PathGuard validation
                CleanupRule? catalogRule = null;
                if (!string.IsNullOrWhiteSpace(item.RuleId))
                {
                    CleanupRuleCatalog.TryGetRule(item.RuleId, out catalogRule);
                }

                bool explicitConfirmed = request.ExplicitHighRiskConfirmed || item.Origin == TargetOrigin.CatalogRule;
                PathGuardResult guard = _pathGuard.EvaluateTarget(
                    new PathGuardRequest(item.TargetPath, item.Origin, catalogRule, explicitConfirmed),
                    apps,
                    request.Environment);

                if (guard.Decision != PathGuardDecision.Allowed)
                {
                    totalBlockedItems++;
                    results.Add(new CleanupExecutionItemResult(
                        item.Id, item.Category, item.TargetPath, item.Tier, effectiveMode,
                        item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 0,
                        "Blocked", $"PathGuard blocked ({guard.Decision}): {guard.Reason}"));
                    continue;
                }

                // P0-03 & B03: Block if duplicate retained copy is missing, aliased to same physical file, or tampered with
                planItemsById.TryGetValue(item.Id, out PlannedItemSummary? plannedItem);
                if (plannedItem != null && plannedItem.Disposition == PlannedItemDisposition.Blocked)
                {
                    totalBlockedItems++;
                    results.Add(new CleanupExecutionItemResult(
                        item.Id, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                        item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 0,
                        "Blocked", plannedItem.Reason));
                    continue;
                }

                if (dupRetainedByPath.TryGetValue(guard.NormalizedPath, out RetainedDuplicateSnapshot? retainedSnap) &&
                    !string.Equals(retainedSnap.RetainedCanonicalPath, guard.NormalizedPath, StringComparison.OrdinalIgnoreCase))
                {
                    (bool retainedValid, string? invalidStatus, string? invalidMsg) = VerifyRetainedDuplicateCopy(
                        guard.NormalizedPath, retainedSnap, _fileMetadataProvider);
                    if (!retainedValid)
                    {
                        totalSkippedItems++;
                        results.Add(new CleanupExecutionItemResult(
                            item.Id, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                            item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 1,
                            invalidStatus!, invalidMsg!));
                        continue;
                    }
                }

                long beforeBytes = item.SpecialHandler != SpecialHandlerKind.None
                    ? MeasureCurrentItemBytes(item, guard.NormalizedPath, request.Environment)
                    : (plannedItem?.ExecutableBytes ?? MeasureCurrentItemBytes(item, guard.NormalizedPath, request.Environment));

                // 5. Dry-Run short-circuit (zero disk modification)
                if (request.IsDryRun)
                {
                    string dryNote = plannedItem != null
                        ? $"Dry-run simulation ({effectiveMode}): {plannedItem.Reason}"
                        : $"Dry-run simulation: would process via {effectiveMode}.";
                    results.Add(new CleanupExecutionItemResult(
                        item.Id, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                        beforeBytes, beforeBytes, 0L, 0, 0,
                        "DryRun", dryNote));
                    continue;
                }

                // 6. Execute Special Handlers
                if (item.SpecialHandler != SpecialHandlerKind.None)
                {
                    CleanupExecutionItemResult specialRes = await _specialHandlers.ExecuteAsync(
                        item with { TargetPath = guard.NormalizedPath },
                        request,
                        beforeBytes,
                        cancellationToken).ConfigureAwait(false);

                    if (item.SpecialHandler == SpecialHandlerKind.WindowsOld)
                    {
                        anyWindowsOldGuided = true;
                        totalGuidedItems++;
                    }

                    actualItemReclaimedBytes += specialRes.ReclaimedBytes;
                    actualPermanentDeletedBytes += specialRes.ReclaimedBytes;
                    totalDeletedFiles += specialRes.DeletedFiles;
                    totalSkippedItems += specialRes.SkippedLockedItems;
                    results.Add(specialRes);
                    continue;
                }

                // 7. Execute from authoritative per-file manifest (B01, B02, B03, P0-02, P0-03, P1-06)
                IReadOnlyList<PlannedFileEntry> manifestFiles = plannedItem?.ExpandedFiles ?? [];
                (CleanupExecutionItemResult manifestRes, long recycledBytes, long permBytes) = ExecutePlannedFileManifest(
                    item,
                    guard.NormalizedPath,
                    effectiveMode,
                    beforeBytes,
                    manifestFiles,
                    request,
                    dupRetainedByPath,
                    cancellationToken);

                if (recycledBytes > 0)
                {
                    anyRecycled = true;
                    actualRecycledBytes += recycledBytes;
                }
                if (permBytes > 0)
                {
                    actualPermanentDeletedBytes += permBytes;
                }

                actualItemReclaimedBytes += manifestRes.ReclaimedBytes;
                totalDeletedFiles += manifestRes.DeletedFiles;
                totalSkippedItems += manifestRes.SkippedLockedItems;
                results.Add(manifestRes);
            }

            progress?.Report(new CleanupProgressUpdate(items.Count, items.Count, "正在生成审计报告..."));
        }
        catch (OperationCanceledException)
        {
            wasCancelled = true;
            // P1-08: Record every item that was not yet started so partial audit report is complete
            var processedIds = results.Select(r => r.ItemId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (ScanCandidateItem pending in items)
            {
                if (processedIds.Contains(pending.Id)) continue;
                totalNotStartedItems++;
                results.Add(new CleanupExecutionItemResult(
                    pending.Id, pending.Category, pending.TargetPath, pending.Tier,
                    ResolveEffectiveDeletionMode(pending, request),
                    Math.Max(0L, pending.EstimatedBytes), Math.Max(0L, pending.EstimatedBytes), 0L, 0, 0,
                    "NotStarted", "操作已取消，此项尚未开始处理。"));
            }

            (_, long cancelFreeAfter) = _driveSpaceReader != null
                ? _driveSpaceReader(envDriveRoot)
                : TryGetDriveSpace(envDriveRoot);
            FinalizeAndWriteReport(
                request, results, driveTotalBytes, driveFreeBefore, cancelFreeAfter,
                estimatedReclaimBytes, actualItemReclaimedBytes,
                totalDeletedFiles, totalSkippedItems, totalBlockedItems,
                totalNotStartedItems, totalGuidedItems,
                plan.PlannedRecycleBytes, plan.PlannedImmediateReleaseBytes,
                actualRecycledBytes, actualPermanentDeletedBytes,
                rawSelectedBytes, anyRecycled, anyWindowsOldGuided, wasCancelled: true,
                extraGuidance: ["任务在中途被取消；已处理项目不会自动回滚，请根据明细及回收站状态核实。"]);

            throw;
        }

        (_, long driveFreeAfter) = _driveSpaceReader != null
            ? _driveSpaceReader(envDriveRoot)
            : TryGetDriveSpace(envDriveRoot);
        return FinalizeAndWriteReport(
            request, results, driveTotalBytes, driveFreeBefore, driveFreeAfter,
            estimatedReclaimBytes, actualItemReclaimedBytes,
            totalDeletedFiles, totalSkippedItems, totalBlockedItems,
            totalNotStartedItems, totalGuidedItems,
            plan.PlannedRecycleBytes, plan.PlannedImmediateReleaseBytes,
            actualRecycledBytes, actualPermanentDeletedBytes,
            rawSelectedBytes, anyRecycled, anyWindowsOldGuided, wasCancelled,
            extraGuidance: null);
    }

    private CleanupAuditReport FinalizeAndWriteReport(
        CleanupExecutionRequest request,
        IReadOnlyList<CleanupExecutionItemResult> results,
        long driveTotalBytes,
        long driveFreeBefore,
        long driveFreeAfter,
        long estimatedReclaimBytes,
        long actualItemReclaimedBytes,
        int totalDeletedFiles,
        int totalSkippedItems,
        int totalBlockedItems,
        int totalNotStartedItems,
        int totalGuidedItems,
        long plannedRecycleBytes,
        long plannedImmediateReleaseBytes,
        long actualRecycledBytes,
        long actualPermanentDeletedBytes,
        long rawSelectedBytes,
        bool anyRecycled,
        bool anyWindowsOldGuided,
        bool wasCancelled,
        IReadOnlyList<string>? extraGuidance)
    {
        long driveDelta = (driveFreeBefore > 0 || driveFreeAfter > 0)
            ? driveFreeAfter - driveFreeBefore
            : 0L;

        var recoveryGuidance = new List<string>();
        if (extraGuidance != null)
        {
            recoveryGuidance.AddRange(extraGuidance);
        }

        if (request.IsDryRun)
        {
            recoveryGuidance.Add("本次为只读预览，未删除任何文件或修改系统设置。");
        }
        else
        {
            if (anyRecycled)
            {
                recoveryGuidance.Add("通过“移至回收站”清理的项目可从 Windows 回收站 (shell:RecycleBinFolder) 还原。移入回收站不会立即增加本卷可用空间。");
            }

            if (anyWindowsOldGuided)
            {
                recoveryGuidance.Add("Windows.old 已引导通过系统自带 cleanmgr.exe / 存储感知清理，未修改注册表或强制删除。");
            }

            recoveryGuidance.Add("安全边界：未修改系统注册表、未卸载常规软件、未运行 DISM /ResetBase、个人目录与已注册 InstallLocation 均未受影响。");
        }

        var draftReport = new CleanupAuditReport(
            TimestampUtc: DateTime.UtcNow,
            TargetDriveRoot: ProtectedPathCatalog.CanonicalizePath(request.Environment.TargetDriveRoot),
            IsDryRun: request.IsDryRun,
            IsElevated: request.Environment.IsElevated,
            L1DeletionMode: request.L1DeletionMode,
            L2DeletionMode: request.L2DeletionMode,
            DriveTotalBytes: driveTotalBytes,
            DriveFreeBytesBefore: driveFreeBefore,
            DriveFreeBytesAfter: driveFreeAfter,
            EstimatedReclaimBytes: estimatedReclaimBytes,
            ActualItemReclaimedBytes: actualItemReclaimedBytes,
            ActualDriveDeltaBytes: driveDelta,
            TotalDeletedFiles: totalDeletedFiles,
            TotalSkippedItems: totalSkippedItems,
            TotalBlockedItems: totalBlockedItems,
            Items: results,
            RecoveryGuidance: recoveryGuidance,
            JsonReportPath: null,
            MarkdownReportPath: null,
            WasCancelled: wasCancelled,
            TotalNotStartedItems: totalNotStartedItems,
            TotalGuidedItems: totalGuidedItems,
            PlannedRecycleBytes: plannedRecycleBytes,
            PlannedImmediateReleaseBytes: plannedImmediateReleaseBytes,
            ActualRecycledBytes: actualRecycledBytes,
            ActualPermanentDeletedBytes: actualPermanentDeletedBytes,
            SessionId: request.Session?.SessionId,
            VolumeId: request.ActiveVolumeId ?? request.Session?.Volume.CompositeId,
            RawSelectedBytes: rawSelectedBytes);

        (string jsonPath, string mdPath) = _auditWriter.Write(draftReport, request.AuditOutputDirectory);

        CleanupAuditReport finalized = draftReport with
        {
            JsonReportPath = jsonPath,
            MarkdownReportPath = mdPath
        };
        LastAuditReport = finalized;
        return finalized;
    }

    private (CleanupExecutionItemResult Result, long RecycledBytes, long PermanentBytes) ExecutePlannedFileManifest(
        ScanCandidateItem item,
        string normalizedTarget,
        DeletionMode effectiveMode,
        long beforeBytes,
        IReadOnlyList<PlannedFileEntry> manifestFiles,
        CleanupExecutionRequest request,
        Dictionary<string, RetainedDuplicateSnapshot> dupRetainedByPath,
        CancellationToken cancellationToken)
    {
        if (manifestFiles.Count == 0)
        {
            return (new CleanupExecutionItemResult(
                item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
                beforeBytes, beforeBytes, 0L, 0, 0,
                "SkippedEmptyOrRetained", "展开清单中无可处理文件（可能均受保护、在保留期内或已消失）。"), 0L, 0L);
        }

        var validatedFiles = new List<PlannedFileEntry>(manifestFiles.Count);
        int skipped = 0;
        var notes = new List<string>();
        ProtectedPathSet protectedSet = ProtectedPathCatalog.Build(request.Environment, request.InstalledSoftware ?? []);
        CleanupRule? rule = null;
        if (!string.IsNullOrWhiteSpace(item.RuleId))
        {
            CleanupRuleCatalog.TryGetRule(item.RuleId, out rule);
        }
        bool isExplicitSubException = rule?.IsExplicitSubException == true &&
                                      ProtectedPathCatalog.MatchesExplicitSubException(normalizedTarget, request.Environment);

        // Pre-execution TOCTOU + content hash + active-lock + exclusion check on EVERY single file in manifest
        foreach (PlannedFileEntry f in manifestFiles)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string longPath = ProtectedPathCatalog.ToLongIoPath(f.CanonicalPath);

            if (PathGuard.GetReparsePointState(longPath) != ReparsePointState.Normal)
            {
                skipped++;
                continue;
            }

            if (FileManifestExpander.IsExcludedOrProtectedForPruning(
                f.CanonicalPath, isExplicitSubException, request.Environment, request.InstalledSoftware ?? [], protectedSet, out _))
            {
                skipped++;
                notes.Add($"命中排除或受保护规则，已跳过: {Path.GetFileName(f.CanonicalPath)}");
                continue;
            }

            if (ReadOnlyAssetPolicy.IsProtectedReadOnlyAssetFile(f.CanonicalPath, f.SizeBytes))
            {
                skipped++;
                notes.Add($"只读资产类型不可处理，已跳过: {Path.GetFileName(f.CanonicalPath)}");
                continue;
            }

            if (!File.Exists(longPath))
            {
                skipped++;
                continue;
            }

            // Risk 3: Strict size + write-time + physical-id + partial-hash TOCTOU check
            try
            {
                var fi = new FileInfo(longPath);
                if (fi.Length != f.SizeBytes || Math.Abs((fi.LastWriteTimeUtc - f.LastWriteTimeUtc).TotalMilliseconds) > 2000.0)
                {
                    skipped++;
                    notes.Add($"计划后文件已变化，已跳过: {Path.GetFileName(f.CanonicalPath)}");
                    continue;
                }

                if (!string.IsNullOrEmpty(f.PhysicalFileId))
                {
                    FileMetadataSnapshot? liveMeta = _fileMetadataProvider.GetFileMetadata(f.CanonicalPath, isDirectory: false);
                    if (liveMeta == null || !string.Equals(liveMeta.PhysicalFileId, f.PhysicalFileId, StringComparison.OrdinalIgnoreCase))
                    {
                        skipped++;
                        notes.Add($"文件物理身份已变化（可能被替换），已跳过: {Path.GetFileName(f.CanonicalPath)}");
                        continue;
                    }
                }

                if (!string.IsNullOrEmpty(f.PartialContentHash))
                {
                    string? livePartial = FileManifestExpander.ComputePartialHashSync(f.CanonicalPath, fi.Length);
                    if (livePartial == null || !string.Equals(livePartial, f.PartialContentHash, StringComparison.Ordinal))
                    {
                        skipped++;
                        notes.Add($"文件内容校验已变化（同大小改写），已跳过: {Path.GetFileName(f.CanonicalPath)}");
                        continue;
                    }
                }
            }
            catch
            {
                skipped++;
                continue;
            }

            // B03: Re-verify duplicate retained copy integrity (existence, distinct physical ID, size, timestamp, content hash!)
            if (dupRetainedByPath.TryGetValue(f.CanonicalPath, out RetainedDuplicateSnapshot? retainedSnap) &&
                !string.Equals(retainedSnap.RetainedCanonicalPath, f.CanonicalPath, StringComparison.OrdinalIgnoreCase))
            {
                (bool retainedOk, _, string? retainedErr) = VerifyRetainedDuplicateCopy(
                    f.CanonicalPath, retainedSnap, _fileMetadataProvider);
                if (!retainedOk)
                {
                    skipped++;
                    notes.Add(retainedErr ?? $"保留副本校验失败，已跳过: {Path.GetFileName(f.CanonicalPath)}");
                    continue;
                }
            }

            validatedFiles.Add(f);
        }

        if (validatedFiles.Count == 0)
        {
            return (new CleanupExecutionItemResult(
                item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
                beforeBytes, beforeBytes, 0L, 0, skipped,
                "SkippedModifiedOrLocked", notes.Count > 0 ? string.Join("; ", notes.Take(3)) : "All files in manifest were skipped or changed."), 0L, 0L);
        }

        // Risk 2: Dispatch strictly PER-FILE EffectiveMode so PermanentDeleteVerifiedRebuildableOnly never leaks to non-verified files!
        var toRecycle = validatedFiles.Where(f => f.EffectiveMode == DeletionMode.MoveToRecycleBin).ToList();
        var toPermanent = validatedFiles.Where(f => f.EffectiveMode == DeletionMode.PermanentDelete).ToList();

        int deleted = 0;
        long recycledBytes = 0L;
        long permanentBytes = 0L;

        if (toRecycle.Count > 0)
        {
            var shellEligible = new List<PlannedFileEntry>();
            var longPaths = new List<PlannedFileEntry>();
            foreach (PlannedFileEntry f in toRecycle)
            {
                if (f.CanonicalPath.Length > RecycleBinService.ShellMaxPath)
                    longPaths.Add(f);
                else
                    shellEligible.Add(f);
            }

            if (shellEligible.Count > 0)
            {
                RecycleOperationResult res = _recycleBinService.MoveFilesToRecycleBin(
                    shellEligible.Select(f => f.CanonicalPath).ToArray(),
                    cancellationToken);
                deleted += res.MovedCount;
                skipped += res.FailedCount;
                var failedSet = res.FailedPaths.ToHashSet(StringComparer.OrdinalIgnoreCase);
                recycledBytes += shellEligible
                    .Where(f => !failedSet.Contains(f.CanonicalPath))
                    .Sum(f => Math.Max(0L, f.SizeBytes));
                if (!res.Succeeded) notes.Add(res.Message);
            }

            if (longPaths.Count > 0)
            {
                if (request.AllowPermanentFallbackForLongPaths)
                {
                    int permDel = 0;
                    foreach (PlannedFileEntry lp in longPaths)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (TryDeleteSingleFilePermanently(lp.CanonicalPath))
                        {
                            permDel++;
                            permanentBytes += Math.Max(0L, lp.SizeBytes);
                        }
                        else
                        {
                            skipped++;
                        }
                    }
                    deleted += permDel;
                    notes.Add($"Permanently deleted {permDel}/{longPaths.Count} path(s) exceeding 259 chars (fallback authorized).");
                }
                else
                {
                    skipped += longPaths.Count;
                    notes.Add($"Skipped {longPaths.Count} path(s) exceeding 259-char Recycle Bin limit (AllowPermanentFallbackForLongPaths=false).");
                }
            }
        }

        if (toPermanent.Count > 0)
        {
            foreach (PlannedFileEntry f in toPermanent)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (TryDeleteSingleFilePermanently(f.CanonicalPath))
                {
                    deleted++;
                    permanentBytes += Math.Max(0L, f.SizeBytes);
                }
                else
                {
                    skipped++;
                }
            }
        }

        long reclaimedBytes = recycledBytes + permanentBytes;
        if (item.Kind is TargetKind.DirectoryContents or TargetKind.SupersededDirectory &&
            Directory.Exists(ProtectedPathCatalog.ToLongIoPath(normalizedTarget)))
        {
            bool removeRoot = item.RemoveContainerIfEmpty && item.Kind == TargetKind.SupersededDirectory;
            RemoveEmptySubdirectoriesSafe(normalizedTarget, removeRoot: removeRoot);
        }

        long afterBytes = Math.Max(0L, beforeBytes - reclaimedBytes);
        DeletionMode reportedMode = toRecycle.Count > 0 && toPermanent.Count == 0
            ? DeletionMode.MoveToRecycleBin
            : toPermanent.Count > 0 && toRecycle.Count == 0
                ? DeletionMode.PermanentDelete
                : effectiveMode;

        string status = reportedMode == DeletionMode.MoveToRecycleBin
            ? (skipped > 0 && deleted == 0 ? "RecycleFailedOrSkipped" : skipped > 0 ? "PartialCleaned" : "Recycled")
            : (skipped > 0 && deleted == 0 ? "SkippedLocked" : skipped > 0 ? "PartialCleaned" : "Cleaned");

        string message = notes.Count > 0
            ? string.Join(" ", notes.Take(3))
            : reportedMode == DeletionMode.MoveToRecycleBin
                ? $"Moved {deleted} file(s) to Recycle Bin."
                : $"Deleted {deleted} file(s).";

        return (new CleanupExecutionItemResult(
            item.Id, item.Category, normalizedTarget, item.Tier, reportedMode,
            beforeBytes, afterBytes, reclaimedBytes, deleted, skipped, status, message), recycledBytes, permanentBytes);
    }

    private static (bool IsValid, string? Status, string? Message) VerifyRetainedDuplicateCopy(
        string candidatePath,
        RetainedDuplicateSnapshot retained,
        IFileMetadataProvider metadataProvider)
    {
        string retainedLong = ProtectedPathCatalog.ToLongIoPath(retained.RetainedCanonicalPath);
        if (!File.Exists(retainedLong))
        {
            return (false, "SkippedRetainedCopyMissing", $"保留副本已不存在 ({retained.RetainedCanonicalPath})，已安全跳过以防止丢失唯一副本。");
        }

        if (PathGuard.GetReparsePointState(retainedLong) != ReparsePointState.Normal)
        {
            return (false, "SkippedRetainedCopyChanged", $"保留副本变为重解析点或属性未知 ({retained.RetainedCanonicalPath})，已暂停整组。");
        }

        try
        {
            var rfi = new FileInfo(retainedLong);
            if (rfi.Length != retained.ExpectedSizeBytes)
            {
                return (false, "SkippedRetainedCopyChanged",
                    $"保留副本大小已改变（预期 {retained.ExpectedSizeBytes} B，实际 {rfi.Length} B），已暂停整组。");
            }

            if (retained.ExpectedLastWriteTimeUtc != DateTime.MinValue &&
                Math.Abs((rfi.LastWriteTimeUtc - retained.ExpectedLastWriteTimeUtc).TotalMilliseconds) > 2000.0)
            {
                return (false, "SkippedRetainedCopyChanged",
                    $"保留副本修改时间已改变 ({retained.RetainedCanonicalPath})，已暂停整组。");
            }

            // Reject hard-link alias acting as its own retained backup!
            FileMetadataSnapshot? rMeta = metadataProvider.GetFileMetadata(retained.RetainedCanonicalPath, isDirectory: false);
            FileMetadataSnapshot? cMeta = metadataProvider.GetFileMetadata(candidatePath, isDirectory: false);
            if (!string.IsNullOrEmpty(rMeta?.PhysicalFileId) &&
                string.Equals(rMeta.PhysicalFileId, cMeta?.PhysicalFileId, StringComparison.OrdinalIgnoreCase))
            {
                return (false, "SkippedRetainedCopyChanged", "保留副本与待删文件指向同一物理文件（硬链接别名），不可作为独立备份。");
            }

            if (!string.IsNullOrEmpty(retained.PhysicalFileId) &&
                !string.Equals(rMeta?.PhysicalFileId, retained.PhysicalFileId, StringComparison.OrdinalIgnoreCase))
            {
                return (false, "SkippedRetainedCopyChanged", "保留副本物理文件标识已改变，已暂停整组。");
            }

            if (!string.IsNullOrEmpty(retained.ExpectedPartialHash))
            {
                string? livePartial = FileManifestExpander.ComputePartialHashSync(retained.RetainedCanonicalPath, rfi.Length);
                if (livePartial == null || !string.Equals(livePartial, retained.ExpectedPartialHash, StringComparison.Ordinal))
                {
                    return (false, "SkippedRetainedCopyChanged", "保留副本内容校验已变化（头尾哈希不匹配），已暂停整组。");
                }
            }

            if (!string.IsNullOrEmpty(retained.ExpectedFullSha256))
            {
                string? liveRetainedFull = FileManifestExpander.ComputeFullSha256Sync(retained.RetainedCanonicalPath);
                string? liveCandFull = FileManifestExpander.ComputeFullSha256Sync(candidatePath);
                if (liveRetainedFull == null || liveCandFull == null ||
                    !string.Equals(liveRetainedFull, retained.ExpectedFullSha256, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(liveRetainedFull, liveCandFull, StringComparison.OrdinalIgnoreCase))
                {
                    return (false, "SkippedRetainedCopyChanged", "保留副本完整内容哈希已变化或与待删项不一致，已暂停整组。");
                }
            }
        }
        catch (Exception ex)
        {
            return (false, "SkippedRetainedCopyChanged", $"无法校验保留副本 ({ex.Message})，已暂停整组。");
        }

        return (true, null, null);
    }

    private static Dictionary<string, RetainedDuplicateSnapshot> BuildDuplicateRetainedSnapshotMap(
        IReadOnlyDictionary<string, RetainedDuplicateSnapshot>? planSnapshots,
        IReadOnlyList<DuplicateGroup>? duplicateGroups,
        IReadOnlyDictionary<string, string>? retainedCopyOverrides)
    {
        var map = new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);
        if (duplicateGroups == null) return map;

        IReadOnlyDictionary<string, RetainedDuplicateSnapshot> source =
            planSnapshots != null && planSnapshots.Count > 0
                ? planSnapshots
                : CleanupPlanBuilder.BuildRetainedDuplicateSnapshots(duplicateGroups, retainedCopyOverrides);

        foreach (DuplicateGroup g in duplicateGroups)
        {
            if (g.Files.Count == 0) continue;
            RetainedDuplicateSnapshot snap = source.TryGetValue(g.Sha256, out var s)
                ? s
                : new RetainedDuplicateSnapshot(g.Sha256, ProtectedPathCatalog.CanonicalizePath(g.Files[0].FullPath),
                    g.FileSizeBytes, g.Files[0].LastWriteTimeUtc, g.Files[0].PhysicalFileId, null, g.Sha256);
            foreach (DuplicateFileEntry f in g.Files)
            {
                map[ProtectedPathCatalog.CanonicalizePath(f.FullPath)] = snap;
            }
        }

        return map;
    }

    private static DeletionMode ResolveEffectiveDeletionMode(ScanCandidateItem item, CleanupExecutionRequest request)
    {
        if (item.SpecialHandler != SpecialHandlerKind.None)
        {
            return DeletionMode.PermanentDelete;
        }

        return item.Tier == RiskTier.L1_SafeCleanup
            ? request.L1DeletionMode
            : request.L2DeletionMode;
    }

    private CleanupExecutionItemResult ExecuteStandardItemCleanup(
        ScanCandidateItem item,
        string normalizedTarget,
        DeletionMode effectiveMode,
        long beforeBytes,
        CleanupExecutionRequest request,
        CancellationToken cancellationToken)
    {
        string longTarget = ProtectedPathCatalog.ToLongIoPath(normalizedTarget);

        if (item.Kind == TargetKind.SingleFile)
        {
            if (!File.Exists(longTarget))
            {
                return new CleanupExecutionItemResult(
                    item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
                    beforeBytes, 0L, 0L, 0, 0, "SkippedMissing", "Target file no longer exists.");
            }

            if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(longTarget))
            {
                return new CleanupExecutionItemResult(
                    item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
                    beforeBytes, beforeBytes, 0L, 0, 1, "Blocked", "Target file is a reparse point.");
            }

            if (effectiveMode == DeletionMode.MoveToRecycleBin)
            {
                return ExecuteRecycleFiles(
                    item,
                    normalizedTarget,
                    [normalizedTarget],
                    beforeBytes,
                    removeEmptySubdirs: false,
                    removeRootContainer: false,
                    request.AllowPermanentFallbackForLongPaths,
                    request.Environment,
                    cancellationToken);
            }

            (int del, int skip) = TryDeleteSingleFilePermanently(normalizedTarget) ? (1, 0) : (0, 1);
            long afterSingle = File.Exists(longTarget) ? GetFileSizeSafe(longTarget) : 0L;
            long reclaimedSingle = Math.Max(0L, beforeBytes - afterSingle);
            return new CleanupExecutionItemResult(
                item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
                beforeBytes, afterSingle, reclaimedSingle, del, skip,
                del > 0 ? "Cleaned" : "SkippedLocked",
                del > 0 ? "Deleted file permanently." : "Target file is locked or inaccessible.");
        }

        if (!Directory.Exists(longTarget))
        {
            return new CleanupExecutionItemResult(
                item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
                beforeBytes, 0L, 0L, 0, 0, "SkippedMissing", "Target directory no longer exists.");
        }

        if (effectiveMode == DeletionMode.MoveToRecycleBin)
        {
            List<string> filesToRecycle = CollectNonReparseFiles(normalizedTarget, item.FilePattern, cancellationToken);
            return ExecuteRecycleFiles(
                item,
                normalizedTarget,
                filesToRecycle,
                beforeBytes,
                removeEmptySubdirs: item.Kind is TargetKind.DirectoryContents or TargetKind.SupersededDirectory,
                removeRootContainer: item.RemoveContainerIfEmpty && item.Kind == TargetKind.SupersededDirectory,
                request.AllowPermanentFallbackForLongPaths,
                request.Environment,
                cancellationToken);
        }

        (int deleted, int skipped) = DeleteDirectoryContentsPermanently(
            normalizedTarget,
            item.FilePattern,
            removeEmptySubdirs: item.Kind is TargetKind.DirectoryContents or TargetKind.SupersededDirectory,
            removeRootContainer: item.RemoveContainerIfEmpty && item.Kind == TargetKind.SupersededDirectory,
            cancellationToken);

        long afterBytes = Directory.Exists(longTarget) ? MeasureCurrentItemBytes(item, normalizedTarget, request.Environment) : 0L;
        long reclaimed = Math.Max(0L, beforeBytes - afterBytes);

        string status = skipped > 0 && deleted == 0
            ? "SkippedLocked"
            : skipped > 0 ? "PartialCleaned" : "Cleaned";
        string msg = skipped > 0
            ? $"Deleted {deleted} file(s); skipped {skipped} locked/reparse item(s)."
            : $"Deleted {deleted} file(s).";

        return new CleanupExecutionItemResult(
            item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
            beforeBytes, afterBytes, reclaimed, deleted, skipped, status, msg);
    }

    private CleanupExecutionItemResult ExecuteBoostInterprocessCleanup(
        ScanCandidateItem item,
        string normalizedTarget,
        DeletionMode effectiveMode,
        long beforeBytes,
        CleanupExecutionRequest request,
        CancellationToken cancellationToken)
    {
        string longRoot = ProtectedPathCatalog.ToLongIoPath(normalizedTarget);
        if (!Directory.Exists(longRoot))
        {
            return new CleanupExecutionItemResult(
                item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
                beforeBytes, 0L, 0L, 0, 0, "SkippedMissing", "boost_interprocess directory does not exist.");
        }

        var staleFiles = new List<string>();
        var staleDirs = new List<string>();
        int skipped = 0;

        try
        {
            foreach (string entry in Directory.EnumerateFileSystemEntries(longRoot))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(entry))
                {
                    skipped++;
                    continue;
                }

                try
                {
                    string normEntry = ProtectedPathCatalog.CanonicalizePath(entry);
                    if (Directory.Exists(entry))
                    {
                        if (Directory.GetLastWriteTimeUtc(entry) < request.Environment.LastBootUpTimeUtc)
                        {
                            staleDirs.Add(normEntry);
                            staleFiles.AddRange(CollectNonReparseFiles(normEntry, null, cancellationToken));
                        }
                    }
                    else if (File.Exists(entry))
                    {
                        if (File.GetLastWriteTimeUtc(entry) < request.Environment.LastBootUpTimeUtc)
                        {
                            staleFiles.Add(normEntry);
                        }
                    }
                }
                catch
                {
                    skipped++;
                }
            }
        }
        catch
        {
            skipped++;
        }

        int deleted = 0;
        if (effectiveMode == DeletionMode.MoveToRecycleBin)
        {
            CleanupExecutionItemResult recycleRes = ExecuteRecycleFiles(
                item,
                normalizedTarget,
                staleFiles,
                beforeBytes,
                removeEmptySubdirs: false,
                removeRootContainer: false,
                request.AllowPermanentFallbackForLongPaths,
                request.Environment,
                cancellationToken);

            foreach (string staleDir in staleDirs)
            {
                RemoveEmptySubdirectoriesSafe(staleDir, removeRoot: true);
            }

            return recycleRes with
            {
                SkippedLockedItems = recycleRes.SkippedLockedItems + skipped
            };
        }

        foreach (string file in staleFiles)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (TryDeleteSingleFilePermanently(file))
            {
                deleted++;
            }
            else
            {
                skipped++;
            }
        }

        foreach (string staleDir in staleDirs)
        {
            RemoveEmptySubdirectoriesSafe(staleDir, removeRoot: true);
        }

        long afterBytes = MeasureCurrentItemBytes(item, normalizedTarget, request.Environment);
        long reclaimed = Math.Max(0L, beforeBytes - afterBytes);

        return new CleanupExecutionItemResult(
            item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
            beforeBytes, afterBytes, reclaimed, deleted, skipped,
            skipped > 0 && deleted == 0 ? "SkippedLocked" : "Cleaned",
            $"Cleaned {deleted} stale boost_interprocess file(s) older than LastBootUpTime; skipped {skipped}.");
    }

    private CleanupExecutionItemResult ExecuteRecycleFiles(
        ScanCandidateItem item,
        string normalizedTarget,
        IReadOnlyList<string> candidateFiles,
        long beforeBytes,
        bool removeEmptySubdirs,
        bool removeRootContainer,
        bool allowPermanentFallbackForLongPaths,
        ScanEnvironmentContext env,
        CancellationToken cancellationToken)
    {
        var shellEligible = new List<string>();
        var longPaths = new List<string>();

        foreach (string f in candidateFiles)
        {
            if (f.Length > RecycleBinService.ShellMaxPath)
            {
                longPaths.Add(f);
            }
            else
            {
                shellEligible.Add(f);
            }
        }

        int deleted = 0;
        int skipped = 0;
        var notes = new List<string>();

        if (shellEligible.Count > 0)
        {
            RecycleOperationResult recycleRes = _recycleBinService.MoveFilesToRecycleBin(shellEligible, cancellationToken);
            deleted += recycleRes.MovedCount;
            skipped += recycleRes.FailedCount;
            if (!recycleRes.Succeeded)
            {
                notes.Add(recycleRes.Message);
            }
        }

        if (longPaths.Count > 0)
        {
            if (allowPermanentFallbackForLongPaths)
            {
                int permDeleted = 0;
                foreach (string lp in longPaths)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (TryDeleteSingleFilePermanently(lp))
                    {
                        permDeleted++;
                    }
                    else
                    {
                        skipped++;
                    }
                }

                deleted += permDeleted;
                notes.Add($"Permanently deleted {permDeleted}/{longPaths.Count} path(s) exceeding 259 chars (fallback authorized).");
            }
            else
            {
                skipped += longPaths.Count;
                notes.Add($"Skipped {longPaths.Count} path(s) exceeding 259-char Recycle Bin limit (AllowPermanentFallbackForLongPaths=false).");
            }
        }

        if (removeEmptySubdirs && Directory.Exists(ProtectedPathCatalog.ToLongIoPath(normalizedTarget)))
        {
            RemoveEmptySubdirectoriesSafe(normalizedTarget, removeRoot: removeRootContainer);
        }

        long afterBytes = MeasureCurrentItemBytes(item, normalizedTarget, env);
        long reclaimed = Math.Max(0L, beforeBytes - afterBytes);

        string status = skipped > 0 && deleted == 0
            ? "RecycleFailedOrSkipped"
            : skipped > 0 ? "PartialCleaned" : "Recycled";

        string message = notes.Count > 0
            ? string.Join(" ", notes)
            : $"Moved {deleted} file(s) to Recycle Bin.";

        return new CleanupExecutionItemResult(
            item.Id, item.Category, normalizedTarget, item.Tier, DeletionMode.MoveToRecycleBin,
            beforeBytes, afterBytes, reclaimed, deleted, skipped, status, message);
    }

    internal static (int Deleted, int Skipped) DeleteDirectoryContentsPermanently(
        string directoryPath,
        string? filePattern,
        bool removeEmptySubdirs,
        bool removeRootContainer,
        CancellationToken cancellationToken)
    {
        int deleted = 0;
        int skipped = 0;

        string normRoot = ProtectedPathCatalog.CanonicalizePath(directoryPath);
        string longRoot = ProtectedPathCatalog.ToLongIoPath(normRoot);
        if (string.IsNullOrEmpty(normRoot) || !Directory.Exists(longRoot) || DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(longRoot))
        {
            return (0, 0);
        }

        var dirsPostOrder = new List<string>();
        var stack = new Stack<string>();
        stack.Push(normRoot);

        while (stack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string curr = stack.Pop();
            string longCurr = ProtectedPathCatalog.ToLongIoPath(curr);

            if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(longCurr))
            {
                skipped++;
                continue;
            }

            try
            {
                IEnumerable<string> subDirs = Directory.EnumerateDirectories(longCurr);
                foreach (string sub in subDirs)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(sub))
                    {
                        skipped++;
                        continue;
                    }

                    string normSub = ProtectedPathCatalog.CanonicalizePath(sub);
                    stack.Push(normSub);
                    dirsPostOrder.Add(normSub);
                }
            }
            catch
            {
                skipped++;
            }

            IEnumerable<string> files;
            try
            {
                files = string.IsNullOrWhiteSpace(filePattern)
                    ? Directory.EnumerateFiles(longCurr)
                    : Directory.EnumerateFiles(longCurr, filePattern);
            }
            catch
            {
                skipped++;
                continue;
            }

            foreach (string rawFile in files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(rawFile))
                {
                    skipped++;
                    continue;
                }

                if (TryDeleteSingleFilePermanently(rawFile))
                {
                    deleted++;
                }
                else
                {
                    skipped++;
                }
            }
        }

        if (removeEmptySubdirs)
        {
            for (int i = dirsPostOrder.Count - 1; i >= 0; i--)
            {
                TryDeleteEmptyDirectory(dirsPostOrder[i]);
            }

            if (removeRootContainer)
            {
                TryDeleteEmptyDirectory(normRoot);
            }
        }

        return (deleted, skipped);
    }

    private static List<string> CollectNonReparseFiles(
        string directoryPath,
        string? filePattern,
        CancellationToken cancellationToken)
    {
        var files = new List<string>();
        string normRoot = ProtectedPathCatalog.CanonicalizePath(directoryPath);
        var stack = new Stack<string>();
        stack.Push(normRoot);

        while (stack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string curr = stack.Pop();
            string longCurr = ProtectedPathCatalog.ToLongIoPath(curr);
            if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(longCurr))
            {
                continue;
            }

            try
            {
                foreach (string sub in Directory.EnumerateDirectories(longCurr))
                {
                    if (!DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(sub))
                    {
                        stack.Push(ProtectedPathCatalog.CanonicalizePath(sub));
                    }
                }

                IEnumerable<string> matched = string.IsNullOrWhiteSpace(filePattern)
                    ? Directory.EnumerateFiles(longCurr)
                    : Directory.EnumerateFiles(longCurr, filePattern);

                foreach (string f in matched)
                {
                    if (!DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(f))
                    {
                        files.Add(ProtectedPathCatalog.CanonicalizePath(f));
                    }
                }
            }
            catch
            {
                // Skip inaccessible folder
            }
        }

        return files;
    }

    private static void RemoveEmptySubdirectoriesSafe(string directoryPath, bool removeRoot)
    {
        string normRoot = ProtectedPathCatalog.CanonicalizePath(directoryPath);
        string longRoot = ProtectedPathCatalog.ToLongIoPath(normRoot);
        if (string.IsNullOrEmpty(normRoot) || !Directory.Exists(longRoot) || DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(longRoot))
        {
            return;
        }

        var postOrder = new List<string>();
        var stack = new Stack<string>();
        stack.Push(normRoot);

        while (stack.Count > 0)
        {
            string curr = stack.Pop();
            string longCurr = ProtectedPathCatalog.ToLongIoPath(curr);
            try
            {
                foreach (string sub in Directory.EnumerateDirectories(longCurr))
                {
                    if (!DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(sub))
                    {
                        string normSub = ProtectedPathCatalog.CanonicalizePath(sub);
                        stack.Push(normSub);
                        postOrder.Add(normSub);
                    }
                }
            }
            catch
            {
                // Ignore
            }
        }

        for (int i = postOrder.Count - 1; i >= 0; i--)
        {
            TryDeleteEmptyDirectory(postOrder[i]);
        }

        if (removeRoot)
        {
            TryDeleteEmptyDirectory(normRoot);
        }
    }

    private static bool TryDeleteSingleFilePermanently(string filePath)
    {
        string longPath = ProtectedPathCatalog.ToLongIoPath(filePath);
        try
        {
            if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(longPath))
            {
                return false;
            }

            FileAttributes attrs = File.GetAttributes(longPath);
            // Active lock / sharing check before permanent delete
            using (var probe = new FileStream(longPath, FileMode.Open, FileAccess.Read, FileShare.None))
            {
            }

            if ((attrs & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(longPath, attrs & ~FileAttributes.ReadOnly);
            }

            File.Delete(longPath);
            return true;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static void TryDeleteEmptyDirectory(string dirPath)
    {
        string longPath = ProtectedPathCatalog.ToLongIoPath(dirPath);
        try
        {
            if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(longPath))
            {
                return;
            }

            if (!Directory.EnumerateFileSystemEntries(longPath).Any())
            {
                FileAttributes attrs = File.GetAttributes(longPath);
                if ((attrs & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(longPath, attrs & ~FileAttributes.ReadOnly);
                }

                Directory.Delete(longPath, recursive: false);
            }
        }
        catch
        {
            // Ignore non-empty or locked directory
        }
    }

    private static long MeasureCurrentItemBytes(
        ScanCandidateItem item,
        string normalizedTarget,
        ScanEnvironmentContext? env)
    {
        if (item.SpecialHandler is SpecialHandlerKind.VssShadowStorage or SpecialHandlerKind.DismComponentStore)
        {
            return item.EstimatedBytes;
        }

        string longTarget = ProtectedPathCatalog.ToLongIoPath(normalizedTarget);
        if (item.Kind == TargetKind.SingleFile)
        {
            return File.Exists(longTarget) ? GetFileSizeSafe(longTarget) : 0L;
        }

        if (!Directory.Exists(longTarget))
        {
            return 0L;
        }

        if (string.IsNullOrWhiteSpace(item.FilePattern))
        {
            if (env != null && string.Equals(item.RuleId, CleanupRuleCatalog.BoostInterprocessRuleId, StringComparison.OrdinalIgnoreCase))
            {
                long boostTotal = 0L;
                try
                {
                    foreach (string entry in Directory.EnumerateFileSystemEntries(longTarget))
                    {
                        if (DuplicateAndDeadFileAnalyzer.IsReparsePointSafe(entry)) continue;
                        if (Directory.Exists(entry) && Directory.GetLastWriteTimeUtc(entry) < env.LastBootUpTimeUtc)
                        {
                            boostTotal += DuplicateAndDeadFileAnalyzer.ComputeDirectorySizeSafe(entry);
                        }
                        else if (File.Exists(entry) && File.GetLastWriteTimeUtc(entry) < env.LastBootUpTimeUtc)
                        {
                            boostTotal += GetFileSizeSafe(entry);
                        }
                    }
                }
                catch
                {
                    // Ignore
                }

                return boostTotal;
            }

            return DuplicateAndDeadFileAnalyzer.ComputeDirectorySizeSafe(normalizedTarget);
        }

        long patternTotal = 0L;
        foreach (string f in CollectNonReparseFiles(normalizedTarget, item.FilePattern, CancellationToken.None))
        {
            patternTotal += GetFileSizeSafe(ProtectedPathCatalog.ToLongIoPath(f));
        }

        return patternTotal;
    }

    private static long GetFileSizeSafe(string longPath)
    {
        try
        {
            return new FileInfo(longPath).Length;
        }
        catch
        {
            return 0L;
        }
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
            return drive.IsReady ? (drive.TotalSize, drive.AvailableFreeSpace) : (0L, 0L);
        }
        catch
        {
            return (0L, 0L);
        }
    }
}

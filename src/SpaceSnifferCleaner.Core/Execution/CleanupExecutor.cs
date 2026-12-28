using System.Runtime.ExceptionServices;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Execution;

public sealed class CleanupItemCancelledException : OperationCanceledException
{
    public CleanupItemCancelledException(
        CleanupExecutionItemResult itemResult,
        long recycledBytes,
        long permanentBytes,
        IReadOnlyList<string> recoveryWarnings,
        Exception? innerException = null)
        : base("Cleanup item cancelled after partial processing.", innerException)
    {
        ItemResult = itemResult;
        RecycledBytes = recycledBytes;
        PermanentBytes = permanentBytes;
        RecoveryWarnings = recoveryWarnings;
    }

    public CleanupExecutionItemResult ItemResult { get; }
    public long RecycledBytes { get; }
    public long PermanentBytes { get; }
    public IReadOnlyList<string> RecoveryWarnings { get; }
}

public sealed class CleanupItemFaultedException : Exception
{
    public CleanupItemFaultedException(
        CleanupExecutionItemResult itemResult,
        long recycledBytes,
        long permanentBytes,
        IReadOnlyList<string> recoveryWarnings,
        Exception innerException)
        : base($"Cleanup item faulted after partial processing: {innerException.Message}", innerException)
    {
        ItemResult = itemResult;
        RecycledBytes = recycledBytes;
        PermanentBytes = permanentBytes;
        RecoveryWarnings = recoveryWarnings;
    }

    public CleanupExecutionItemResult ItemResult { get; }
    public long RecycledBytes { get; }
    public long PermanentBytes { get; }
    public IReadOnlyList<string> RecoveryWarnings { get; }
}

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
    private readonly bool _enforceReadOnlyDiagnosticMode;

    public CleanupExecutor(
        IPathGuard? pathGuard = null,
        IRecycleBinService? recycleBinService = null,
        ICommandRunner? commandRunner = null,
        SpecialCleanupHandlers? specialHandlers = null,
        AuditReportWriter? auditWriter = null,
        IVolumeIdentityProvider? volumeIdentityProvider = null,
        IFileMetadataProvider? fileMetadataProvider = null,
        Func<string, (long TotalBytes, long FreeBytes)>? driveSpaceReader = null,
        bool enforceReadOnlyDiagnosticMode = false)
    {
        _pathGuard = pathGuard ?? new PathGuard();
        _recycleBinService = recycleBinService ?? new RecycleBinService();
        ICommandRunner runner = commandRunner ?? new ProcessCommandRunner();
        _specialHandlers = specialHandlers ?? new SpecialCleanupHandlers(runner, enforceReadOnlyDiagnosticMode: enforceReadOnlyDiagnosticMode);
        _auditWriter = auditWriter ?? new AuditReportWriter();
        _volumeIdentityProvider = volumeIdentityProvider;
        _fileMetadataProvider = fileMetadataProvider ?? new WindowsFileMetadataProvider();
        _driveSpaceReader = driveSpaceReader;
        _enforceReadOnlyDiagnosticMode = enforceReadOnlyDiagnosticMode;
    }

    public bool IsReadOnlyDiagnosticMode => ProductBuildPolicy.IsReadOnlyDiagnosticBuild || _enforceReadOnlyDiagnosticMode;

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

        // G0 Hard Read-Only Diagnostic Candidate Gate: zero commands, zero recycle, zero permanent deletes!
        if (IsReadOnlyDiagnosticMode && !request.IsDryRun)
        {
            const string roMsg = "当前版本为只读诊断候选版，执行层已硬性阻断所有实际清理与系统维护操作（零命令、零写入）。";
            var roResults = items.Select(item => new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier,
                ResolveEffectiveDeletionMode(item, request),
                Math.Max(0L, item.EstimatedBytes), Math.Max(0L, item.EstimatedBytes), 0L, 0, 0,
                "BlockedReadOnlyDiagnosticBuild", roMsg)).ToArray();

            return FinalizeAndWriteReport(
                request, roResults, driveTotalBytes, driveFreeBefore, driveFreeBefore,
                estimatedReclaimBytes: 0L, actualItemReclaimedBytes: 0L,
                totalDeletedFiles: 0, totalSkippedItems: 0, totalBlockedItems: roResults.Length,
                totalNotStartedItems: 0, totalGuidedItems: 0,
                plannedRecycleBytes: 0L, plannedImmediateReleaseBytes: 0L,
                actualRecycledBytes: 0L, actualPermanentDeletedBytes: 0L,
                rawSelectedBytes: items.Sum(i => Math.Max(0L, i.EstimatedBytes)),
                anyRecycled: false, anyWindowsOldGuided: false, wasCancelled: false,
                extraGuidance: [roMsg]);
        }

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

        // P0-04 & v2.3 batch isolation: Reject mixed MoveToRecycleBin + irreversible maintenance before ANY execution
        bool hasEmptyRecycleBin = items.Any(i => i.SpecialHandler == SpecialHandlerKind.RecycleBin);
        bool hasOtherIrreversibleMaintenance = items.Any(i =>
            i.SpecialHandler != SpecialHandlerKind.None &&
            i.SpecialHandler != SpecialHandlerKind.RecycleBin &&
            CleanupPlanBuilder.IsIrreversibleSpecialHandler(i.SpecialHandler) &&
            (!i.RequiresElevation || request.Environment.IsElevated));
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

        if (hasOtherIrreversibleMaintenance && hasMoveToRecycleBin)
        {
            const string mixMsg = "执行器拒绝：普通回收清理与不可恢复系统维护必须分批核对和执行，请取消其中一类后分别处理。";
            var mixResults = items.Select(item => new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier,
                ResolveEffectiveDeletionMode(item, request),
                Math.Max(0L, item.EstimatedBytes), Math.Max(0L, item.EstimatedBytes), 0L, 0, 0,
                "BlockedConflict", mixMsg)).ToArray();

            return FinalizeAndWriteReport(
                request, mixResults, driveTotalBytes, driveFreeBefore, driveFreeBefore,
                estimatedReclaimBytes: 0L, actualItemReclaimedBytes: 0L,
                totalDeletedFiles: 0, totalSkippedItems: 0, totalBlockedItems: mixResults.Length,
                totalNotStartedItems: 0, totalGuidedItems: 0,
                plannedRecycleBytes: 0L, plannedImmediateReleaseBytes: 0L,
                actualRecycledBytes: 0L, actualPermanentDeletedBytes: 0L,
                rawSelectedBytes: items.Sum(i => Math.Max(0L, i.EstimatedBytes)),
                anyRecycled: false, anyWindowsOldGuided: false, wasCancelled: false,
                extraGuidance: [mixMsg]);
        }

        // v2.5.1: Live execution REQUIRES a FinalApproved ApprovedPlan (never fall back to ad-hoc BuildPlan on live writes!)
        if (!request.IsDryRun && request.ApprovedPlan == null)
        {
            const string noPlanMsg = "执行器拒绝：实际执行必须附带最终批准计划（ApprovedPlan 不可为空），整批已取消（零命令）。";
            var noPlanResults = items.Select(item => new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier,
                ResolveEffectiveDeletionMode(item, request),
                Math.Max(0L, item.EstimatedBytes), Math.Max(0L, item.EstimatedBytes), 0L, 0, 0,
                "BlockedNoApprovedPlan", noPlanMsg)).ToArray();

            return FinalizeAndWriteReport(
                request, noPlanResults, driveTotalBytes, driveFreeBefore, driveFreeBefore,
                estimatedReclaimBytes: 0L, actualItemReclaimedBytes: 0L,
                totalDeletedFiles: 0, totalSkippedItems: 0, totalBlockedItems: noPlanResults.Length,
                totalNotStartedItems: 0, totalGuidedItems: 0,
                plannedRecycleBytes: 0L, plannedImmediateReleaseBytes: 0L,
                actualRecycledBytes: 0L, actualPermanentDeletedBytes: 0L,
                rawSelectedBytes: items.Sum(i => Math.Max(0L, i.EstimatedBytes)),
                anyRecycled: false, anyWindowsOldGuided: false, wasCancelled: false,
                extraGuidance: [noPlanMsg]);
        }

        // B01 / v2.4 Batch 1: Strict item-by-item validation of request against approved plan BEFORE ANY command or recycle call
        if (request.ApprovedPlan != null)
        {
            (bool planMatchOk, string? planMismatchCode, string? planMismatchMsg) =
                CleanupPlanBuilder.ValidateExecutionRequestAgainstApprovedPlan(request.ApprovedPlan, request);
            if (!planMatchOk)
            {
                string statusCode = planMismatchCode ?? "BlockedPlanMismatch";
                string msg = planMismatchMsg ?? "实际请求与已批准计划不一致，整批已拒绝（零命令）。";
                var mismatchResults = items.Select(item => new CleanupExecutionItemResult(
                    item.Id, item.Category, item.TargetPath, item.Tier,
                    ResolveEffectiveDeletionMode(item, request),
                    Math.Max(0L, item.EstimatedBytes), Math.Max(0L, item.EstimatedBytes), 0L, 0, 0,
                    statusCode, msg)).ToArray();

                return FinalizeAndWriteReport(
                    request, mismatchResults, driveTotalBytes, driveFreeBefore, driveFreeBefore,
                    estimatedReclaimBytes: 0L, actualItemReclaimedBytes: 0L,
                    totalDeletedFiles: 0, totalSkippedItems: 0, totalBlockedItems: mismatchResults.Length,
                    totalNotStartedItems: 0, totalGuidedItems: 0,
                    plannedRecycleBytes: 0L, plannedImmediateReleaseBytes: 0L,
                    actualRecycledBytes: 0L, actualPermanentDeletedBytes: 0L,
                    rawSelectedBytes: items.Sum(i => Math.Max(0L, i.EstimatedBytes)),
                    anyRecycled: false, anyWindowsOldGuided: false, wasCancelled: false,
                    extraGuidance: [msg]);
            }
        }

        // B01 + B02: Freeze manifest plan when not supplied; when supplied, strictly SHRINK ONLY from approved plan!
        var planBuilder = new CleanupPlanBuilder(_pathGuard, _fileMetadataProvider);
        CleanupPlan plan = request.ApprovedPlan != null
            ? planBuilder.ShrinkApprovedPlanForExecution(
                request.ApprovedPlan,
                request.Environment,
                items,
                apps,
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
                cancellationToken: cancellationToken,
                retainedCopyOverrides: request.RetainedCopyOverrides,
                allowPermanentFallbackForLongPaths: request.AllowPermanentFallbackForLongPaths);

        if (!plan.IsValid)
        {
            string rejectStatus = plan.HasRecycleAndEmptyConflict ? "BlockedConflict" : "Blocked";
            string rejectMsg = plan.RejectionMessage ?? "计划无效，已拒绝执行。";
            var rejectResults = items.Select(item => new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier,
                ResolveEffectiveDeletionMode(item, request),
                Math.Max(0L, item.EstimatedBytes), Math.Max(0L, item.EstimatedBytes), 0L, 0, 0,
                rejectStatus, rejectMsg)).ToArray();

            return FinalizeAndWriteReport(
                request, rejectResults, driveTotalBytes, driveFreeBefore, driveFreeBefore,
                estimatedReclaimBytes: 0L, actualItemReclaimedBytes: 0L,
                totalDeletedFiles: 0, totalSkippedItems: 0, totalBlockedItems: rejectResults.Length,
                totalNotStartedItems: 0, totalGuidedItems: 0,
                plannedRecycleBytes: 0L, plannedImmediateReleaseBytes: 0L,
                actualRecycledBytes: 0L, actualPermanentDeletedBytes: 0L,
                rawSelectedBytes: items.Sum(i => Math.Max(0L, i.EstimatedBytes)),
                anyRecycled: false, anyWindowsOldGuided: false, wasCancelled: false,
                extraGuidance: [rejectMsg]);
        }

        // Pre-flight audit destination check BEFORE any write or system command!
        if (!request.IsDryRun)
        {
            (bool auditWritable, string? auditWriteErr) = AuditReportWriter.ValidateDestinationWritable(request.AuditOutputDirectory);
            if (!auditWritable)
            {
                string blockedMsg = $"审计目录不可写，已阻止执行（未改动任何文件）：{auditWriteErr}";
                var blockedResults = items.Select(item => new CleanupExecutionItemResult(
                    item.Id, item.Category, item.TargetPath, item.Tier,
                    ResolveEffectiveDeletionMode(item, request),
                    Math.Max(0L, item.EstimatedBytes), Math.Max(0L, item.EstimatedBytes), 0L, 0, 0,
                    "BlockedAuditDestinationUnavailable", blockedMsg)).ToArray();

                DateTime nowUtc = DateTime.UtcNow;
                string blockedBatchId = AuditReportWriter.GenerateBatchId(nowUtc);
                var blockedReport = new CleanupAuditReport(
                    TimestampUtc: nowUtc,
                    TargetDriveRoot: ProtectedPathCatalog.CanonicalizePath(request.Environment.TargetDriveRoot),
                    IsDryRun: false,
                    IsElevated: request.Environment.IsElevated,
                    L1DeletionMode: request.L1DeletionMode,
                    L2DeletionMode: request.L2DeletionMode,
                    DriveTotalBytes: driveTotalBytes,
                    DriveFreeBytesBefore: driveFreeBefore,
                    DriveFreeBytesAfter: driveFreeBefore,
                    EstimatedReclaimBytes: 0L,
                    ActualItemReclaimedBytes: 0L,
                    ActualDriveDeltaBytes: 0L,
                    TotalDeletedFiles: 0,
                    TotalSkippedItems: 0,
                    TotalBlockedItems: blockedResults.Length,
                    Items: blockedResults,
                    RecoveryGuidance: [blockedMsg, "请检查日志目录权限或路径冲突后重新执行（未删除任何文件）。"],
                    JsonReportPath: null,
                    MarkdownReportPath: null,
                    WasCancelled: false,
                    TotalNotStartedItems: 0,
                    TotalGuidedItems: 0,
                    PlannedRecycleBytes: 0L,
                    PlannedImmediateReleaseBytes: 0L,
                    ActualRecycledBytes: 0L,
                    ActualPermanentDeletedBytes: 0L,
                    SessionId: request.Session?.SessionId,
                    VolumeId: request.ActiveVolumeId ?? request.Session?.Volume.CompositeId,
                    RawSelectedBytes: items.Sum(i => Math.Max(0L, i.EstimatedBytes)),
                    AuditBatchId: blockedBatchId,
                    AuditPersistenceFailed: true,
                    AuditPersistenceError: auditWriteErr,
                    ApprovedL1DeletionMode: request.ApprovedPlan?.ApprovedL1DeletionMode,
                    ApprovedL2DeletionMode: request.ApprovedPlan?.ApprovedL2DeletionMode);

                LastAuditReport = blockedReport;
                return blockedReport;
            }
        }

        var (retainedByPath, retainedByPhysId, dupRetainedByPath, dupRetainedByPhysId, dupRetainedByGroupId) =
            BuildDuplicateRetainedLookupTables(plan.RetainedDuplicates, request.DuplicateGroups, request.RetainedCopyOverrides, _fileMetadataProvider);
        var pausedGroupIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var submittedFileKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var planItemsById = plan.Items.ToDictionary(p => p.ItemId, StringComparer.OrdinalIgnoreCase);
        var extraGuidance = new List<string>();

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

                // 2. Explicit high-risk / maintenance confirmation gate (independent of UI!)
                if ((item.RequiresExplicitSelection || item.SpecialHandler != SpecialHandlerKind.None) && !request.ExplicitHighRiskConfirmed)
                {
                    totalBlockedItems++;
                    results.Add(new CleanupExecutionItemResult(
                        item.Id, item.Category, item.TargetPath, item.Tier, effectiveMode,
                        item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 0,
                        "Blocked", "不可恢复系统维护或人工确认项目必须获得明确授权 (ExplicitHighRiskConfirmed=true)。"));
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

                // P0-03 & B03: Independent hard block on retained copies & live verification of retained copy BEFORE generic Blocked disposition
                if (!planItemsById.TryGetValue(item.Id, out PlannedItemSummary? plannedItem))
                {
                    totalBlockedItems++;
                    results.Add(new CleanupExecutionItemResult(
                        item.Id, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                        item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 0,
                        "BlockedPlanItemMismatch", $"执行器拒绝：条目 '{item.Id}' 未命中已批准计划，已跳过执行。"));
                    continue;
                }
                if (item.SpecialHandler == SpecialHandlerKind.None &&
                    item.Kind == TargetKind.SingleFile &&
                    retainedByPath.ContainsKey(guard.NormalizedPath))
                {
                    totalBlockedItems++;
                    results.Add(new CleanupExecutionItemResult(
                        item.Id, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                        item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 0,
                        "Blocked", "该文件为重复组指定保留副本，不可执行清理。"));
                    continue;
                }

                if (item.SpecialHandler == SpecialHandlerKind.None &&
                    dupRetainedByPath.TryGetValue(guard.NormalizedPath, out RetainedDuplicateSnapshot? retainedSnap) &&
                    !string.Equals(ProtectedPathCatalog.CanonicalizePath(retainedSnap.RetainedCanonicalPath), guard.NormalizedPath, StringComparison.OrdinalIgnoreCase))
                {
                    if (pausedGroupIds.Contains(retainedSnap.GroupId))
                    {
                        totalSkippedItems++;
                        results.Add(new CleanupExecutionItemResult(
                            item.Id, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                            item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 1,
                            "SkippedRetainedCopyChanged", "同组保留副本校验失败，已暂停整组。"));
                        continue;
                    }

                    (bool retainedValid, string? invalidStatus, string? invalidMsg) = VerifyRetainedDuplicateCopy(
                        guard.NormalizedPath, retainedSnap, _fileMetadataProvider);
                    if (!retainedValid)
                    {
                        pausedGroupIds.Add(retainedSnap.GroupId);
                        totalSkippedItems++;
                        results.Add(new CleanupExecutionItemResult(
                            item.Id, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                            item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 1,
                            invalidStatus!, invalidMsg!));
                        continue;
                    }
                }

                if (plannedItem != null &&
                    plannedItem.Disposition is PlannedItemDisposition.Blocked
                        or PlannedItemDisposition.PendingConfirmation
                        or PlannedItemDisposition.ElevationRequired &&
                    !request.IsDryRun)
                {
                    totalBlockedItems++;
                    string blockCode = plannedItem.Disposition switch
                    {
                        PlannedItemDisposition.PendingConfirmation => "BlockedPlanPendingConfirmation",
                        PlannedItemDisposition.ElevationRequired => "BlockedPlanElevationChanged",
                        _ => "Blocked"
                    };
                    results.Add(new CleanupExecutionItemResult(
                        item.Id, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                        item.EstimatedBytes, item.EstimatedBytes, 0L, 0, 0,
                        blockCode, plannedItem.Reason));
                    continue;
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

                // 6. Execute Special Handlers (WindowsUpdateDownload MUST execute strictly from frozen manifest!)
                if (item.SpecialHandler != SpecialHandlerKind.None)
                {
                    // Fail closed if an unfilterable whole-cache API intersects any user exclusion path
                    IReadOnlyList<string> exConflicts = CleanupPlanBuilder.FindUnfilterableMaintenanceExclusionConflicts(
                        item, guard.NormalizedPath, request.Environment);
                    if (exConflicts.Count > 0)
                    {
                        totalBlockedItems++;
                        string conflictMsg = $"系统维护 API 无法按子路径过滤，与用户排除路径冲突已阻断（零命令）：{string.Join("；", exConflicts)}";
                        extraGuidance.Add(conflictMsg);
                        results.Add(new CleanupExecutionItemResult(
                            item.Id, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                            beforeBytes, beforeBytes, 0L, 0, 0,
                            "BlockedExclusionConflict", conflictMsg));
                        continue;
                    }

                    Func<CancellationToken, Task<CleanupExecutionItemResult>>? frozenCallback = null;
                    if (item.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload)
                    {
                        IReadOnlyList<PlannedFileEntry> wuFiles = plannedItem?.ExpandedFiles ?? [];
                        // Empty or non-executable update manifest MUST exit before touching wuauserv!
                        if (plannedItem == null ||
                            plannedItem.Disposition != PlannedItemDisposition.ReadyToExecute ||
                            wuFiles.Count == 0)
                        {
                            int skippedCount = Math.Max(1,
                                (plannedItem?.SkippedInaccessibleCount ?? 0) + (plannedItem?.SkippedLongPathCount ?? 0));
                            string skipStatus = (plannedItem?.SkippedInaccessibleCount ?? 0) > 0
                                ? "SkippedLocked"
                                : (plannedItem?.SkippedLongPathCount ?? 0) > 0
                                    ? "SkippedLongPath"
                                    : "SkippedEmptyOrRetained";
                            totalSkippedItems += skippedCount;
                            results.Add(new CleanupExecutionItemResult(
                                item.Id, item.Category, guard.NormalizedPath, item.Tier, DeletionMode.PermanentDelete,
                                beforeBytes, beforeBytes, 0L, 0, skippedCount,
                                skipStatus,
                                "更新缓存冻结清单无可处理文件，未操作 wuauserv 服务。"));
                            continue;
                        }

                        frozenCallback = ct =>
                        {
                            (CleanupExecutionItemResult r, _, _) = ExecutePlannedFileManifest(
                                item,
                                guard.NormalizedPath,
                                DeletionMode.PermanentDelete,
                                beforeBytes,
                                wuFiles,
                                plannedItem,
                                request,
                                retainedByPath,
                                retainedByPhysId,
                                dupRetainedByPath,
                                dupRetainedByPhysId,
                                dupRetainedByGroupId,
                                pausedGroupIds,
                                submittedFileKeys,
                                ct);
                            return Task.FromResult(r);
                        };
                    }

                    CleanupExecutionItemResult specialRes = await _specialHandlers.ExecuteAsync(
                        item with { TargetPath = guard.NormalizedPath },
                        request,
                        beforeBytes,
                        cancellationToken,
                        frozenCallback).ConfigureAwait(false);

                    if (item.SpecialHandler == SpecialHandlerKind.WindowsOld)
                    {
                        anyWindowsOldGuided = true;
                        totalGuidedItems++;
                    }

                    if (specialRes.Status.Contains("RestoreWarning", StringComparison.OrdinalIgnoreCase) ||
                        specialRes.Status.Contains("FailedServiceRestore", StringComparison.OrdinalIgnoreCase))
                    {
                        extraGuidance.Add(specialRes.Message);
                    }

                    if (specialRes.IsReclaimedBytesUnknown)
                    {
                        extraGuidance.Add($"维护项 '{item.DisplayName}' 执行后空间查询失败/超时，释放量未知（未计入已确认永久释放字节）。");
                    }
                    else
                    {
                        actualItemReclaimedBytes += specialRes.ReclaimedBytes;
                        actualPermanentDeletedBytes += specialRes.ReclaimedBytes;
                    }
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
                    plannedItem,
                    request,
                    retainedByPath,
                    retainedByPhysId,
                    dupRetainedByPath,
                    dupRetainedByPhysId,
                    dupRetainedByGroupId,
                    pausedGroupIds,
                    submittedFileKeys,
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
        catch (OperationCanceledException ex)
        {
            wasCancelled = true;
            if (ex is CleanupItemCancelledException itemCancelled)
            {
                results.Add(itemCancelled.ItemResult);
                if (itemCancelled.RecycledBytes > 0)
                {
                    anyRecycled = true;
                    actualRecycledBytes += itemCancelled.RecycledBytes;
                }
                if (itemCancelled.PermanentBytes > 0)
                {
                    actualPermanentDeletedBytes += itemCancelled.PermanentBytes;
                }
                if (!itemCancelled.ItemResult.IsReclaimedBytesUnknown)
                {
                    actualItemReclaimedBytes += itemCancelled.ItemResult.ReclaimedBytes;
                }
                totalDeletedFiles += itemCancelled.ItemResult.DeletedFiles;
                totalSkippedItems += itemCancelled.ItemResult.SkippedLockedItems;
                foreach (string w in itemCancelled.RecoveryWarnings)
                {
                    if (!string.IsNullOrWhiteSpace(w))
                    {
                        extraGuidance.Add(w);
                    }
                }
            }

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

            extraGuidance.Add("任务在中途被取消；已处理项目不会自动回滚，请根据明细及回收站状态核实。");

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
                extraGuidance: extraGuidance);

            throw;
        }
        catch (Exception ex)
        {
            if (ex is CleanupItemFaultedException itemFaulted)
            {
                results.Add(itemFaulted.ItemResult);
                if (itemFaulted.RecycledBytes > 0)
                {
                    anyRecycled = true;
                    actualRecycledBytes += itemFaulted.RecycledBytes;
                }
                if (itemFaulted.PermanentBytes > 0)
                {
                    actualPermanentDeletedBytes += itemFaulted.PermanentBytes;
                }
                if (!itemFaulted.ItemResult.IsReclaimedBytesUnknown)
                {
                    actualItemReclaimedBytes += itemFaulted.ItemResult.ReclaimedBytes;
                }
                totalDeletedFiles += itemFaulted.ItemResult.DeletedFiles;
                totalSkippedItems += itemFaulted.ItemResult.SkippedLockedItems;
                foreach (string w in itemFaulted.RecoveryWarnings)
                {
                    if (!string.IsNullOrWhiteSpace(w))
                    {
                        extraGuidance.Add(w);
                    }
                }
            }
            else
            {
                var seenIds = results.Select(r => r.ItemId).ToHashSet(StringComparer.OrdinalIgnoreCase);
                ScanCandidateItem? activeItem = items.FirstOrDefault(i => !seenIds.Contains(i.Id));
                if (activeItem != null)
                {
                    totalSkippedItems++;
                    results.Add(new CleanupExecutionItemResult(
                        activeItem.Id, activeItem.Category, activeItem.TargetPath, activeItem.Tier,
                        ResolveEffectiveDeletionMode(activeItem, request),
                        Math.Max(0L, activeItem.EstimatedBytes), Math.Max(0L, activeItem.EstimatedBytes), 0L, 0, 1,
                        "Failed", $"执行期间发生异常：{ex.Message}"));
                }
                extraGuidance.Add($"执行过程中发生异常（{ex.Message}）；已处理结果已保留，请先核实审计报告，切勿盲目重试。");
            }

            var processedIds = results.Select(r => r.ItemId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (ScanCandidateItem pending in items)
            {
                if (processedIds.Contains(pending.Id)) continue;
                totalNotStartedItems++;
                results.Add(new CleanupExecutionItemResult(
                    pending.Id, pending.Category, pending.TargetPath, pending.Tier,
                    ResolveEffectiveDeletionMode(pending, request),
                    Math.Max(0L, pending.EstimatedBytes), Math.Max(0L, pending.EstimatedBytes), 0L, 0, 0,
                    "NotStarted", "前序项发生异常，此项尚未开始处理。"));
            }

            (_, long faultFreeAfter) = _driveSpaceReader != null
                ? _driveSpaceReader(envDriveRoot)
                : TryGetDriveSpace(envDriveRoot);
            FinalizeAndWriteReport(
                request, results, driveTotalBytes, driveFreeBefore, faultFreeAfter,
                estimatedReclaimBytes, actualItemReclaimedBytes,
                totalDeletedFiles, totalSkippedItems, totalBlockedItems,
                totalNotStartedItems, totalGuidedItems,
                plan.PlannedRecycleBytes, plan.PlannedImmediateReleaseBytes,
                actualRecycledBytes, actualPermanentDeletedBytes,
                rawSelectedBytes, anyRecycled, anyWindowsOldGuided, wasCancelled: false,
                extraGuidance: extraGuidance);

            if (ex is CleanupItemFaultedException faulted && faulted.InnerException != null)
            {
                ExceptionDispatchInfo.Capture(faulted.InnerException).Throw();
            }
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
            extraGuidance: extraGuidance.Count > 0 ? extraGuidance : null);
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

        DateTime nowUtc = DateTime.UtcNow;
        string batchId = AuditReportWriter.GenerateBatchId(nowUtc);
        var inMemoryReport = new CleanupAuditReport(
            TimestampUtc: nowUtc,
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
            RawSelectedBytes: rawSelectedBytes,
            AuditBatchId: batchId,
            ApprovedL1DeletionMode: request.ApprovedPlan?.ApprovedL1DeletionMode,
            ApprovedL2DeletionMode: request.ApprovedPlan?.ApprovedL2DeletionMode);

        // Store in-memory FIRST so completed execution facts NEVER disappear if disk persistence fails
        LastAuditReport = inMemoryReport;

        try
        {
            (string jsonPath, string mdPath) = _auditWriter.Write(inMemoryReport, request.AuditOutputDirectory);
            string fileStem = Path.GetFileNameWithoutExtension(jsonPath);
            string persistedBatchId = fileStem.StartsWith("audit_", StringComparison.OrdinalIgnoreCase)
                ? fileStem["audit_".Length..]
                : fileStem;

            CleanupAuditReport finalized = inMemoryReport with
            {
                JsonReportPath = jsonPath,
                MarkdownReportPath = mdPath,
                AuditBatchId = persistedBatchId,
                AuditPersistenceFailed = false,
                AuditPersistenceError = null
            };
            LastAuditReport = finalized;
            return finalized;
        }
        catch (Exception writeEx)
        {
            var updatedGuidance = new List<string>(recoveryGuidance)
            {
                $"警告：审计报告落盘失败（{writeEx.Message}），本次已执行结果已保留在内存中；请使用「补存审计报告」另存至可写目录，切勿重复清理。"
            };
            CleanupAuditReport memFallback = inMemoryReport with
            {
                RecoveryGuidance = updatedGuidance,
                AuditPersistenceFailed = true,
                AuditPersistenceError = writeEx.Message
            };
            LastAuditReport = memFallback;
            return memFallback;
        }
    }

    private (CleanupExecutionItemResult Result, long RecycledBytes, long PermanentBytes) ExecutePlannedFileManifest(
        ScanCandidateItem item,
        string normalizedTarget,
        DeletionMode effectiveMode,
        long beforeBytes,
        IReadOnlyList<PlannedFileEntry> manifestFiles,
        PlannedItemSummary? plannedItem,
        CleanupExecutionRequest request,
        Dictionary<string, RetainedDuplicateSnapshot> retainedByPath,
        Dictionary<string, RetainedDuplicateSnapshot> retainedByPhysId,
        Dictionary<string, RetainedDuplicateSnapshot> dupRetainedByPath,
        Dictionary<string, RetainedDuplicateSnapshot> dupRetainedByPhysId,
        Dictionary<string, RetainedDuplicateSnapshot> dupRetainedByGroupId,
        HashSet<string> pausedGroupIds,
        HashSet<string> submittedFileKeys,
        CancellationToken cancellationToken)
    {
        int plannedLongPathSkipped = plannedItem?.SkippedLongPathCount ?? 0;
        int plannedInaccessibleSkipped = plannedItem?.SkippedInaccessibleCount ?? 0;
        int skipped = plannedLongPathSkipped + plannedInaccessibleSkipped;

        if (manifestFiles.Count == 0)
        {
            string emptyStatus = plannedLongPathSkipped > 0
                ? "SkippedLongPath"
                : plannedInaccessibleSkipped > 0
                    ? "SkippedLocked"
                    : "SkippedEmptyOrRetained";
            string emptyMsg = plannedLongPathSkipped > 0
                ? $"计划阶段已跳过 {plannedLongPathSkipped} 个超过 259 字符回收站上限的文件（未静默永久删除）。"
                : plannedInaccessibleSkipped > 0
                    ? $"核对阶段有 {plannedInaccessibleSkipped} 个文件被占用或不可读，已安全跳过。"
                    : "展开清单中无可处理文件（可能均受保护、为保留副本、在保留期内或已消失）。";
            return (new CleanupExecutionItemResult(
                item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
                beforeBytes, beforeBytes, 0L, 0, skipped,
                emptyStatus, emptyMsg), 0L, 0L);
        }

        int retainedFailureCount = 0;
        int runtimeSkipped = 0;
        string? firstRetainedFailureStatus = null;
        var notes = new List<string>();
        if (plannedLongPathSkipped > 0)
        {
            notes.Add($"计划阶段已跳过 {plannedLongPathSkipped} 个超过 259 字符路径。");
        }
        if (plannedInaccessibleSkipped > 0)
        {
            notes.Add($"核对阶段已跳过 {plannedInaccessibleSkipped} 个不可读/锁定文件。");
        }

        string envDriveRoot = ProtectedPathCatalog.CanonicalizePath(request.Environment.TargetDriveRoot);
        var retainedPhysIdSet = retainedByPhysId.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
        ProtectedPathSet protectedSet = ProtectedPathCatalog.Build(request.Environment, request.InstalledSoftware ?? []);
        CleanupRule? rule = null;
        if (!string.IsNullOrWhiteSpace(item.RuleId))
        {
            CleanupRuleCatalog.TryGetRule(item.RuleId, out rule);
        }
        bool isExplicitSubException = rule?.IsExplicitSubException == true &&
                                      ProtectedPathCatalog.MatchesExplicitSubException(normalizedTarget, request.Environment);

        int deleted = 0;
        int recycledCount = 0;
        int permanentCount = 0;
        long recycledBytes = 0L;
        long permanentBytes = 0L;
        bool dispatchedRecycle = false;
        bool dispatchedPermanent = false;
        var fileDetails = new List<CleanupFileActionDetail>();

        // Just-in-time per-file verification and immediate dispatch:
        // Always execute recoverable MoveToRecycleBin entries BEFORE irreversible PermanentDelete entries,
        // so failures or cancellations during the recoverable phase avoid unnecessary permanent deletion.
        // Note on OS API boundary: Windows Shell IFileOperation accepts IShellItem/path rather than an
        // exclusive SafeFileHandle, so RecycleBin cannot atomically prevent a swap between check and
        // Shell submit; per-file JIT verification minimizes that window. PermanentDelete uses
        // HandleBoundFileDeleter exclusively on a single locked kernel handle (fail-closed if unsupported).
        try
        {
            IEnumerable<PlannedFileEntry> orderedManifestFiles = manifestFiles
                .OrderBy(entry => entry.EffectiveMode == DeletionMode.MoveToRecycleBin ? 0 : 1);
            foreach (PlannedFileEntry f in orderedManifestFiles)
            {
                cancellationToken.ThrowIfCancellationRequested();
            string normFile = ProtectedPathCatalog.CanonicalizePath(f.CanonicalPath);
            string longPath = ProtectedPathCatalog.ToLongIoPath(normFile);

            // 1. Hard block designated retained copy path before touching anything
            if (retainedByPath.ContainsKey(normFile))
            {
                skipped++;
                notes.Add($"命中指定保留副本，已拒绝提交: {Path.GetFileName(normFile)}");
                continue;
            }

            if (PathGuard.GetReparsePointState(longPath) != ReparsePointState.Normal)
            {
                skipped++;
                runtimeSkipped++;
                continue;
            }

            if (FileManifestExpander.IsExcludedOrProtectedForPruning(
                normFile, isExplicitSubException, request.Environment, request.InstalledSoftware ?? [], protectedSet, out _))
            {
                skipped++;
                notes.Add($"命中排除或受保护规则，已跳过: {Path.GetFileName(normFile)}");
                continue;
            }

            if (ReadOnlyAssetPolicy.IsProtectedReadOnlyAssetFile(normFile, f.SizeBytes))
            {
                skipped++;
                notes.Add($"只读资产类型不可处理，已跳过: {Path.GetFileName(normFile)}");
                continue;
            }

            // Determine dispatch route for THIS file
            bool routeToPermanent = f.EffectiveMode == DeletionMode.PermanentDelete;
            if (!routeToPermanent && normFile.Length > RecycleBinService.ShellMaxPath)
            {
                if (request.AllowPermanentFallbackForLongPaths)
                {
                    routeToPermanent = true;
                }
                else
                {
                    skipped++;
                    notes.Add($"跳过超过 259 字符回收站上限的文件（AllowPermanentFallbackForLongPaths=false）: {Path.GetFileName(normFile)}");
                    continue;
                }
            }

            // In-batch pre-dedup guard by planned path/physical ID
            if (submittedFileKeys.Contains($"PATH:{normFile.ToUpperInvariant()}") ||
                (!string.IsNullOrEmpty(f.PhysicalFileId) && submittedFileKeys.Contains($"PHY:{f.PhysicalFileId.ToUpperInvariant()}")))
            {
                skipped++;
                continue;
            }

            // 2. PermanentDelete: handle-bound atomic verify & delete on ONE exclusive kernel handle
            if (routeToPermanent)
            {
                RetainedDuplicateSnapshot? permRetainedSnap = null;
                if (dupRetainedByPath.TryGetValue(normFile, out var permByPath))
                    permRetainedSnap = permByPath;
                else if (!string.IsNullOrEmpty(f.DuplicateGroupId) && dupRetainedByGroupId.TryGetValue(f.DuplicateGroupId, out var permByGrp))
                    permRetainedSnap = permByGrp;
                else if (!string.IsNullOrEmpty(f.PhysicalFileId) && dupRetainedByPhysId.TryGetValue(f.PhysicalFileId, out var permByPhys))
                    permRetainedSnap = permByPhys;

                if (permRetainedSnap != null &&
                    string.Equals(ProtectedPathCatalog.CanonicalizePath(permRetainedSnap.RetainedCanonicalPath), normFile, StringComparison.OrdinalIgnoreCase))
                {
                    skipped++;
                    notes.Add($"命中指定保留副本，已拒绝提交: {Path.GetFileName(normFile)}");
                    continue;
                }

                if (permRetainedSnap != null && pausedGroupIds.Contains(permRetainedSnap.GroupId))
                {
                    skipped++;
                    runtimeSkipped++;
                    retainedFailureCount++;
                    firstRetainedFailureStatus ??= "SkippedRetainedCopyChanged";
                    notes.Add($"同组保留副本校验失败，已暂停整组: {Path.GetFileName(normFile)}");
                    continue;
                }

                HandleBoundDeleteResult delRes = HandleBoundFileDeleter.VerifyAndDeletePermanentlyByHandle(
                    f,
                    envDriveRoot,
                    retainedPhysIdSet,
                    livePhysId =>
                    {
                        RetainedDuplicateSnapshot? snap = permRetainedSnap;
                        if (snap == null && dupRetainedByPhysId.TryGetValue(livePhysId, out var foundByLive))
                            snap = foundByLive;
                        if (snap == null) return (true, null, null);
                        if (pausedGroupIds.Contains(snap.GroupId))
                            return (false, "SkippedRetainedCopyChanged", $"同组保留副本校验失败，已暂停整组: {Path.GetFileName(normFile)}");

                        (bool ok, string? status, string? msg) = VerifyRetainedDuplicateCopy(normFile, snap, _fileMetadataProvider);
                        if (!ok)
                        {
                            pausedGroupIds.Add(snap.GroupId);
                        }
                        return (ok, status, msg);
                    });

                if (delRes.Deleted)
                {
                    submittedFileKeys.Add($"PATH:{normFile.ToUpperInvariant()}");
                    string? usedPhys = delRes.LivePhysicalFileId ?? f.PhysicalFileId;
                    if (!string.IsNullOrEmpty(usedPhys))
                    {
                        submittedFileKeys.Add($"PHY:{usedPhys.ToUpperInvariant()}");
                    }
                    dispatchedPermanent = true;
                    deleted++;
                    permanentCount++;
                    long fileSize = Math.Max(0L, f.SizeBytes);
                    permanentBytes += fileSize;
                    fileDetails.Add(new CleanupFileActionDetail(
                        normFile, DeletionMode.PermanentDelete, fileSize, "PermanentDeleted", IsRecoverable: false));
                }
                else
                {
                    skipped++;
                    runtimeSkipped++;
                    if (delRes.FailureCode.StartsWith("SkippedRetainedCopy", StringComparison.Ordinal) ||
                        delRes.FailureCode == "RetainedHardLinkAlias")
                    {
                        retainedFailureCount++;
                        firstRetainedFailureStatus ??= delRes.FailureCode == "RetainedHardLinkAlias"
                            ? "SkippedRetainedCopyChanged"
                            : delRes.FailureCode;
                    }
                    notes.Add(delRes.Message);
                }

                continue;
            }

            // 3. MoveToRecycleBin: JIT verification right before per-file Shell recycle submission
            if (!File.Exists(longPath))
            {
                skipped++;
                runtimeSkipped++;
                continue;
            }

            string? effectivePhysId = f.PhysicalFileId;
            try
            {
                var fi = new FileInfo(longPath);
                if (fi.Length != f.SizeBytes || fi.LastWriteTimeUtc != f.LastWriteTimeUtc)
                {
                    skipped++;
                    runtimeSkipped++;
                    notes.Add($"计划后文件已变化，已跳过: {Path.GetFileName(normFile)}");
                    continue;
                }

                if (string.IsNullOrEmpty(f.PartialContentHash) && string.IsNullOrEmpty(f.FullContentHash))
                {
                    skipped++;
                    runtimeSkipped++;
                    notes.Add($"核对阶段缺少内容校验摘要，已跳过: {Path.GetFileName(normFile)}");
                    continue;
                }

                FileMetadataSnapshot? liveMeta = _fileMetadataProvider.GetFileMetadata(normFile, isDirectory: false);
                if (!string.IsNullOrEmpty(f.PhysicalFileId))
                {
                    if (liveMeta == null || !string.Equals(liveMeta.PhysicalFileId, f.PhysicalFileId, StringComparison.OrdinalIgnoreCase))
                    {
                        skipped++;
                        runtimeSkipped++;
                        notes.Add($"文件物理身份已变化（可能被替换），已跳过: {Path.GetFileName(normFile)}");
                        continue;
                    }
                }

                effectivePhysId = liveMeta?.PhysicalFileId ?? f.PhysicalFileId;
                if ((!string.IsNullOrEmpty(f.PhysicalFileId) && retainedByPhysId.ContainsKey(f.PhysicalFileId)) ||
                    (!string.IsNullOrEmpty(liveMeta?.PhysicalFileId) && retainedByPhysId.ContainsKey(liveMeta.PhysicalFileId)))
                {
                    skipped++;
                    runtimeSkipped++;
                    retainedFailureCount++;
                    firstRetainedFailureStatus ??= "SkippedRetainedCopyChanged";
                    notes.Add($"命中保留副本的物理硬链接别名，已拒绝提交: {Path.GetFileName(normFile)}");
                    continue;
                }

                if (!string.IsNullOrEmpty(f.FullContentHash))
                {
                    string? liveFull = FileManifestExpander.ComputeFullSha256Sync(normFile);
                    if (liveFull == null || !string.Equals(liveFull, f.FullContentHash, StringComparison.OrdinalIgnoreCase))
                    {
                        skipped++;
                        runtimeSkipped++;
                        notes.Add($"文件完整内容哈希已变化，已跳过: {Path.GetFileName(normFile)}");
                        continue;
                    }
                }
                else
                {
                    string? livePartial = FileManifestExpander.ComputePartialHashSync(normFile, fi.Length);
                    if (livePartial == null || !string.Equals(livePartial, f.PartialContentHash, StringComparison.Ordinal))
                    {
                        skipped++;
                        runtimeSkipped++;
                        notes.Add($"文件内容校验已变化，已跳过: {Path.GetFileName(normFile)}");
                        continue;
                    }
                }

                // B03: Re-verify duplicate retained copy integrity right before submitting
                RetainedDuplicateSnapshot? retainedSnap = null;
                if (dupRetainedByPath.TryGetValue(normFile, out var byPath))
                    retainedSnap = byPath;
                else if (!string.IsNullOrEmpty(f.DuplicateGroupId) && dupRetainedByGroupId.TryGetValue(f.DuplicateGroupId, out var byGrp))
                    retainedSnap = byGrp;
                else if (!string.IsNullOrEmpty(effectivePhysId) && dupRetainedByPhysId.TryGetValue(effectivePhysId, out var byPhys))
                    retainedSnap = byPhys;

                if (retainedSnap != null)
                {
                    if (string.Equals(ProtectedPathCatalog.CanonicalizePath(retainedSnap.RetainedCanonicalPath), normFile, StringComparison.OrdinalIgnoreCase))
                    {
                        skipped++;
                        notes.Add($"命中指定保留副本，已拒绝提交: {Path.GetFileName(normFile)}");
                        continue;
                    }

                    if (pausedGroupIds.Contains(retainedSnap.GroupId))
                    {
                        skipped++;
                        runtimeSkipped++;
                        retainedFailureCount++;
                        firstRetainedFailureStatus ??= "SkippedRetainedCopyChanged";
                        notes.Add($"同组保留副本校验失败，已暂停整组: {Path.GetFileName(normFile)}");
                        continue;
                    }

                    (bool retainedOk, string? retainedStatus, string? retainedErr) = VerifyRetainedDuplicateCopy(
                        normFile, retainedSnap, _fileMetadataProvider);
                    if (!retainedOk)
                    {
                        pausedGroupIds.Add(retainedSnap.GroupId);
                        skipped++;
                        runtimeSkipped++;
                        retainedFailureCount++;
                        firstRetainedFailureStatus ??= retainedStatus ?? "SkippedRetainedCopyChanged";
                        notes.Add(retainedErr ?? $"保留副本校验失败，已跳过: {Path.GetFileName(normFile)}");
                        continue;
                    }
                }

                string submitKey = !string.IsNullOrEmpty(effectivePhysId)
                    ? $"PHY:{effectivePhysId.ToUpperInvariant()}"
                    : $"PATH:{normFile.ToUpperInvariant()}";
                if (!submittedFileKeys.Add(submitKey))
                {
                    skipped++;
                    continue;
                }
                submittedFileKeys.Add($"PATH:{normFile.ToUpperInvariant()}");
            }
            catch
            {
                skipped++;
                runtimeSkipped++;
                continue;
            }

            RecycleOperationResult res = _recycleBinService.MoveFilesToRecycleBin([normFile], cancellationToken);
            deleted += res.MovedCount;
            skipped += res.FailedCount;
            bool movedOk = res.MovedCount > 0 && !res.FailedPaths.Any(p => string.Equals(p, normFile, StringComparison.OrdinalIgnoreCase));
            if (movedOk)
            {
                dispatchedRecycle = true;
                recycledCount++;
                long fileSize = Math.Max(0L, f.SizeBytes);
                recycledBytes += fileSize;
                fileDetails.Add(new CleanupFileActionDetail(
                    normFile, DeletionMode.MoveToRecycleBin, fileSize, "Recycled", IsRecoverable: true));
            }
                if (!res.Succeeded && !string.IsNullOrWhiteSpace(res.Message))
                {
                    notes.Add(res.Message);
                }
            }
        }
        catch (OperationCanceledException cancelEx)
        {
            if (deleted == 0 && !dispatchedRecycle && !dispatchedPermanent)
            {
                throw;
            }

            long partialReclaimed = recycledBytes + permanentBytes;
            long partialAfter = Math.Max(0L, beforeBytes - partialReclaimed);
            DeletionMode partialMode = dispatchedRecycle && !dispatchedPermanent
                ? DeletionMode.MoveToRecycleBin
                : dispatchedPermanent && !dispatchedRecycle
                    ? DeletionMode.PermanentDelete
                    : effectiveMode;
            string partialStatus = deleted > 0 ? "PartialCancelled" : "Cancelled";
            string partialMsg = deleted > 0
                ? $"任务中途取消：已确认处理 {deleted} 个文件（回收 {recycledCount} 个 / {AuditReportWriter.FormatBytes(recycledBytes)}，永久 {permanentCount} 个 / {AuditReportWriter.FormatBytes(permanentBytes)}），其余未处理。"
                : "任务在处理此项时取消（未确认完成任何文件）。";
            if (notes.Count > 0)
            {
                partialMsg = $"{partialMsg} {string.Join("; ", notes.Take(2))}".Trim();
            }

            var partialResult = new CleanupExecutionItemResult(
                item.Id, item.Category, normalizedTarget, item.Tier, partialMode,
                beforeBytes, partialAfter, partialReclaimed, deleted, skipped,
                partialStatus, partialMsg,
                RecycledFiles: recycledCount,
                RecycledBytes: recycledBytes,
                PermanentDeletedFiles: permanentCount,
                PermanentDeletedBytes: permanentBytes,
                FileDetails: fileDetails);
            throw new CleanupItemCancelledException(partialResult, recycledBytes, permanentBytes, [], cancelEx);
        }
        catch (Exception faultEx)
        {
            long partialReclaimed = recycledBytes + permanentBytes;
            long partialAfter = Math.Max(0L, beforeBytes - partialReclaimed);
            DeletionMode partialMode = dispatchedRecycle && !dispatchedPermanent
                ? DeletionMode.MoveToRecycleBin
                : dispatchedPermanent && !dispatchedRecycle
                    ? DeletionMode.PermanentDelete
                    : effectiveMode;
            string partialStatus = deleted > 0 ? "PartialFailed" : "Failed";
            string partialMsg = deleted > 0
                ? $"任务中途异常（{faultEx.Message}）：已确认处理 {deleted} 个文件（回收 {recycledCount} 个 / {AuditReportWriter.FormatBytes(recycledBytes)}，永久 {permanentCount} 个 / {AuditReportWriter.FormatBytes(permanentBytes)}），其余未处理。"
                : $"任务在处理此项时发生异常（{faultEx.Message}），未确认完成任何文件。";
            if (notes.Count > 0)
            {
                partialMsg = $"{partialMsg} {string.Join("; ", notes.Take(2))}".Trim();
            }

            var partialResult = new CleanupExecutionItemResult(
                item.Id, item.Category, normalizedTarget, item.Tier, partialMode,
                beforeBytes, partialAfter, partialReclaimed, deleted, skipped + 1,
                partialStatus, partialMsg,
                RecycledFiles: recycledCount,
                RecycledBytes: recycledBytes,
                PermanentDeletedFiles: permanentCount,
                PermanentDeletedBytes: permanentBytes,
                FileDetails: fileDetails);
            throw new CleanupItemFaultedException(
                partialResult,
                recycledBytes,
                permanentBytes,
                [$"清理过程发生异常（{faultEx.Message}）；已完成的 {deleted} 个文件操作已保留在审计明细中，切勿盲目重试。"],
                faultEx);
        }

        if (deleted == 0 && !dispatchedRecycle && !dispatchedPermanent)
        {
            string skipStatus = retainedFailureCount > 0 && retainedFailureCount == runtimeSkipped && firstRetainedFailureStatus != null
                ? firstRetainedFailureStatus
                : "SkippedModifiedOrLocked";
            return (new CleanupExecutionItemResult(
                item.Id, item.Category, normalizedTarget, item.Tier, effectiveMode,
                beforeBytes, beforeBytes, 0L, 0, skipped,
                skipStatus, notes.Count > 0 ? string.Join("; ", notes.Take(3)) : "All files in manifest were skipped or changed."), 0L, 0L);
        }

        long reclaimedBytes = recycledBytes + permanentBytes;
        if (item.Kind is TargetKind.DirectoryContents or TargetKind.SupersededDirectory ||
            item.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload)
        {
            bool removeRoot = item.RemoveContainerIfEmpty && item.Kind == TargetKind.SupersededDirectory;
            RemoveFrozenEmptyDirectoriesSafe(
                plannedItem?.FrozenRemovableDirectories,
                normalizedTarget,
                removeRoot,
                isExplicitSubException,
                request.Environment,
                request.InstalledSoftware ?? [],
                protectedSet);
        }

        long afterBytes = Math.Max(0L, beforeBytes - reclaimedBytes);
        DeletionMode reportedMode = dispatchedRecycle && !dispatchedPermanent
            ? DeletionMode.MoveToRecycleBin
            : dispatchedPermanent && !dispatchedRecycle
                ? DeletionMode.PermanentDelete
                : effectiveMode;

        bool isMixed = dispatchedRecycle && dispatchedPermanent;
        string status = isMixed
            ? (skipped > 0 ? "PartialMixedCleaned" : "MixedCleaned")
            : reportedMode == DeletionMode.MoveToRecycleBin
                ? (skipped > 0 && deleted == 0 ? "RecycleFailedOrSkipped" : skipped > 0 ? "PartialCleaned" : "Recycled")
                : (skipped > 0 && deleted == 0 ? "SkippedLocked" : skipped > 0 ? "PartialCleaned" : "Cleaned");

        string message;
        if (isMixed)
        {
            string baseMixed =
                $"混合处理完成：移入回收站（可还原）{recycledCount} 个文件 ({AuditReportWriter.FormatBytes(recycledBytes)})，" +
                $"永久删除（不可恢复）{permanentCount} 个文件 ({AuditReportWriter.FormatBytes(permanentBytes)})";
            message = notes.Count > 0
                ? $"{baseMixed}。{string.Join(" ", notes.Take(3))}"
                : $"{baseMixed}。";
        }
        else
        {
            message = notes.Count > 0
                ? string.Join(" ", notes.Take(3))
                : reportedMode == DeletionMode.MoveToRecycleBin
                    ? $"Moved {deleted} file(s) to Recycle Bin."
                    : $"Deleted {deleted} file(s).";
        }

        return (new CleanupExecutionItemResult(
            item.Id, item.Category, normalizedTarget, item.Tier, reportedMode,
            beforeBytes, afterBytes, reclaimedBytes, deleted, skipped, status, message,
            RecycledFiles: recycledCount,
            RecycledBytes: recycledBytes,
            PermanentDeletedFiles: permanentCount,
            PermanentDeletedBytes: permanentBytes,
            FileDetails: fileDetails), recycledBytes, permanentBytes);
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

        if (!retained.IsVerified)
        {
            return (false, "SkippedRetainedCopyChanged", retained.VerificationError ?? $"保留副本在计划阶段未通过校验 ({retained.RetainedCanonicalPath})，已暂停整组。");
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
                    return (false, "SkippedRetainedCopyChanged", "保留副本完整内容哈希已变化或无法读取，已暂停整组。");
                }
            }
        }
        catch (Exception ex)
        {
            return (false, "SkippedRetainedCopyChanged", $"无法校验保留副本 ({ex.Message})，已暂停整组。");
        }

        return (true, null, null);
    }

    private static (
        Dictionary<string, RetainedDuplicateSnapshot> RetainedByPath,
        Dictionary<string, RetainedDuplicateSnapshot> RetainedByPhysId,
        Dictionary<string, RetainedDuplicateSnapshot> MemberByPath,
        Dictionary<string, RetainedDuplicateSnapshot> MemberByPhysId,
        Dictionary<string, RetainedDuplicateSnapshot> MemberByGroupId)
        BuildDuplicateRetainedLookupTables(
            IReadOnlyDictionary<string, RetainedDuplicateSnapshot>? planSnapshots,
            IReadOnlyList<DuplicateGroup>? duplicateGroups,
            IReadOnlyDictionary<string, string>? retainedCopyOverrides,
            IFileMetadataProvider metadataProvider)
    {
        var retainedByPath = new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);
        var retainedByPhysId = new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);
        var memberByPath = new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);
        var memberByPhysId = new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);
        var memberByGroupId = new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);

        IReadOnlyDictionary<string, RetainedDuplicateSnapshot> source =
            planSnapshots != null && planSnapshots.Count > 0
                ? planSnapshots
                : CleanupPlanBuilder.BuildRetainedDuplicateSnapshots(duplicateGroups, retainedCopyOverrides, metadataProvider);

        foreach (RetainedDuplicateSnapshot snap in source.Values)
        {
            string normRetained = ProtectedPathCatalog.CanonicalizePath(snap.RetainedCanonicalPath);
            retainedByPath[normRetained] = snap;
            memberByGroupId[snap.GroupId] = snap;
            if (!string.IsNullOrEmpty(snap.PhysicalFileId))
            {
                retainedByPhysId[snap.PhysicalFileId] = snap;
            }
        }

        if (duplicateGroups != null)
        {
            foreach (DuplicateGroup g in duplicateGroups)
            {
                if (g.Files.Count == 0) continue;
                RetainedDuplicateSnapshot snap = source.TryGetValue(g.Sha256, out var s)
                    ? s
                    : new RetainedDuplicateSnapshot(g.Sha256, ProtectedPathCatalog.CanonicalizePath(g.Files[0].FullPath),
                        g.FileSizeBytes, g.Files[0].LastWriteTimeUtc, g.Files[0].PhysicalFileId, null, g.Sha256, IsVerified: true);

                string normRetained = ProtectedPathCatalog.CanonicalizePath(snap.RetainedCanonicalPath);
                retainedByPath.TryAdd(normRetained, snap);
                memberByGroupId.TryAdd(g.Sha256, snap);
                if (!string.IsNullOrEmpty(snap.PhysicalFileId))
                {
                    retainedByPhysId.TryAdd(snap.PhysicalFileId, snap);
                }

                foreach (DuplicateFileEntry f in g.Files)
                {
                    string normFile = ProtectedPathCatalog.CanonicalizePath(f.FullPath);
                    memberByPath[normFile] = snap;
                    if (!string.IsNullOrEmpty(f.PhysicalFileId))
                    {
                        memberByPhysId[f.PhysicalFileId] = snap;
                    }
                }
            }
        }

        return (retainedByPath, retainedByPhysId, memberByPath, memberByPhysId, memberByGroupId);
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

    private static void RemoveFrozenEmptyDirectoriesSafe(
        IReadOnlyList<string>? frozenSubdirs,
        string normalizedTarget,
        bool removeRoot,
        bool isExplicitSubException,
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> apps,
        ProtectedPathSet protectedSet)
    {
        // Only remove subdirectories explicitly frozen during plan review — NEVER re-enumerate disk!
        if (frozenSubdirs != null)
        {
            foreach (string rawDir in frozenSubdirs)
            {
                string normDir = ProtectedPathCatalog.CanonicalizePath(rawDir);
                if (string.IsNullOrEmpty(normDir) ||
                    string.Equals(normDir, normalizedTarget, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (FileManifestExpander.IsExcludedOrProtectedForPruning(
                    normDir, isExplicitSubException, env, apps, protectedSet, out _))
                {
                    continue;
                }

                TryDeleteEmptyDirectory(normDir);
            }
        }

        if (removeRoot &&
            !FileManifestExpander.IsExcludedOrProtectedForPruning(
                normalizedTarget, isExplicitSubException, env, apps, protectedSet, out _))
        {
            TryDeleteEmptyDirectory(normalizedTarget);
        }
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

namespace SpaceSnifferCleaner.Core.Models;

public sealed record CleanupRule(
    string RuleId,
    string Category,
    string DisplayName,
    RiskTier Tier,
    TargetKind Kind,
    SpecialHandlerKind SpecialHandler,
    string PathTemplate,
    string? FilePattern = null,
    bool RequiresElevation = false,
    bool RequiresVersionAssertion = false,
    bool RemoveContainerIfEmpty = false,
    bool IsSelectedByDefault = true,
    bool RequiresExplicitSelection = false,
    bool IsExplicitSubException = false,
    string RuleVersion = "2.0",
    string OwnerApp = "",
    string DiscoverySource = "StandardTemplate",
    int MinRetentionDays = 0,
    bool IsRebuildable = true,
    bool CanRecycle = true,
    string ImpactNote = "",
    bool IsActiveCheckRequired = false
);

public sealed record RuleInventoryRow(
    string RuleId,
    string RuleVersion,
    string OwnerApp,
    string Category,
    string DisplayName,
    string PathTemplate,
    RiskTier Tier,
    TargetKind Kind,
    SpecialHandlerKind SpecialHandler,
    int MinRetentionDays,
    bool IsRebuildable,
    bool CanRecycle,
    bool IsSelectedByDefault,
    bool RequiresExplicitSelection,
    string DiscoverySource
);

public sealed record PathGuardRequest(
    string CandidatePath,
    TargetOrigin Origin,
    CleanupRule? Rule,
    bool ExplicitUserConfirmed = false
);

public sealed record PathGuardResult(
    PathGuardDecision Decision,
    string NormalizedPath,
    string LongIoPath,
    string Reason
);

public sealed record PlannedFileEntry(
    string CanonicalPath,
    long SizeBytes,
    long AllocatedBytes,
    DateTime LastWriteTimeUtc,
    string? PhysicalFileId,
    int LinkCount,
    string? RuleId,
    string OwnerItemId,
    DeletionMode EffectiveMode,
    string? DuplicateGroupId = null,
    string? PartialContentHash = null,
    bool IsVerifiedRebuildableCache = false
);

public sealed record RetainedDuplicateSnapshot(
    string GroupId,
    string RetainedCanonicalPath,
    long ExpectedSizeBytes,
    DateTime ExpectedLastWriteTimeUtc,
    string? PhysicalFileId,
    string? ExpectedPartialHash,
    string? ExpectedFullSha256
);

public enum PlannedItemDisposition
{
    ReadyToExecute,
    PendingConfirmation,
    ElevationRequired,
    Blocked,
    SkippedRetention,
    SkippedProtectedSubtree
}

public sealed record PlannedItemSummary(
    string ItemId,
    string DisplayName,
    string Category,
    string TargetPath,
    RiskTier Tier,
    DeletionMode EffectiveMode,
    PlannedItemDisposition Disposition,
    long RawBytes,
    long ExecutableBytes,
    int FileCount,
    int PrunedProtectedCount,
    int SkippedRecentCount,
    string Reason,
    IReadOnlyList<PlannedFileEntry> ExpandedFiles,
    IReadOnlyList<string> PrunedProtectedPaths
);

public sealed record CleanupPlan(
    bool IsValid,
    string? RejectionCode,
    string? RejectionMessage,
    bool HasRecycleAndEmptyConflict,
    string TargetDriveRoot,
    string? VolumeId,
    string? SessionId,
    long Generation,
    DateTime CreatedUtc,
    IReadOnlyList<PlannedItemSummary> Items,
    long RawSelectedUniqueBytes,
    long ExecutableUniqueBytes,
    int PendingConfirmationCount,
    long PendingConfirmationBytes,
    int ElevationRequiredCount,
    long ElevationRequiredBytes,
    int BlockedCount,
    long BlockedBytes,
    long PlannedRecycleBytes,
    long PlannedImmediateReleaseBytes,
    long UncertainReleaseBytes,
    int TotalPrunedProtectedFiles,
    int TotalSkippedRecentFiles,
    IReadOnlyList<string> Warnings,
    string PlanId = "",
    long PlanRevision = 1,
    IReadOnlyDictionary<string, RetainedDuplicateSnapshot>? RetainedDuplicates = null
);

public sealed record CleanupExecutionRequest(
    ScanEnvironmentContext Environment,
    IReadOnlyList<ScanCandidateItem> SelectedItems,
    IReadOnlyList<InstalledSoftwareEntry> InstalledSoftware,
    DeletionMode L1DeletionMode,
    DeletionMode L2DeletionMode,
    bool AllowPermanentFallbackForLongPaths,
    bool ExplicitHighRiskConfirmed,
    bool IsDryRun,
    string? AuditOutputDirectory = null,
    ScanSessionInfo? Session = null,
    string? ActiveTargetDriveRoot = null,
    string? ActiveVolumeId = null,
    CleanupPlan? ApprovedPlan = null,
    IReadOnlyList<DuplicateGroup>? DuplicateGroups = null,
    bool PermanentDeleteVerifiedRebuildableOnly = false,
    IReadOnlyDictionary<string, string>? RetainedCopyOverrides = null
);

public sealed record CleanupExecutionItemResult(
    string ItemId,
    string Category,
    string TargetPath,
    RiskTier Tier,
    DeletionMode EffectiveMode,
    long BeforeBytes,
    long AfterBytes,
    long ReclaimedBytes,
    int DeletedFiles,
    int SkippedLockedItems,
    string Status,
    string Message
);

public sealed record CleanupAuditReport(
    DateTime TimestampUtc,
    string TargetDriveRoot,
    bool IsDryRun,
    bool IsElevated,
    DeletionMode L1DeletionMode,
    DeletionMode L2DeletionMode,
    long DriveTotalBytes,
    long DriveFreeBytesBefore,
    long DriveFreeBytesAfter,
    long EstimatedReclaimBytes,
    long ActualItemReclaimedBytes,
    long ActualDriveDeltaBytes,
    int TotalDeletedFiles,
    int TotalSkippedItems,
    int TotalBlockedItems,
    IReadOnlyList<CleanupExecutionItemResult> Items,
    IReadOnlyList<string> RecoveryGuidance,
    string? JsonReportPath,
    string? MarkdownReportPath,
    bool WasCancelled = false,
    int TotalNotStartedItems = 0,
    int TotalGuidedItems = 0,
    long PlannedRecycleBytes = 0,
    long PlannedImmediateReleaseBytes = 0,
    long ActualRecycledBytes = 0,
    long ActualPermanentDeletedBytes = 0,
    string? SessionId = null,
    string? VolumeId = null,
    long RawSelectedBytes = 0
);

namespace SpaceSnifferCleaner.Core.Models;

public sealed record ScanSessionInfo(
    string SessionId,
    long Generation,
    VolumeIdentity Volume,
    string CanonicalRoot,
    string ProfileName,
    long OptionsRevision,
    string RulesVersion,
    DateTime StartedUtc,
    bool IsElevated
);

public sealed record StageStatusInfo(
    string StageId,
    string DisplayName,
    ScanStageState State,
    string Message,
    bool CanRetry = false,
    int ProcessedCount = 0,
    int SkippedCount = 0,
    long DurationMs = 0
);

public sealed record SkippedRegion(
    string Path,
    string Reason,
    string Detail
);

public sealed record FileMetadataSnapshot(
    string CanonicalPath,
    long LogicalBytes,
    long AllocatedBytes,
    bool IsAllocatedKnown,
    DateTime LastWriteTimeUtc,
    DateTime LastAccessTimeUtc,
    FileAttributes Attributes,
    ReparsePointState ReparseState,
    string? VolumeSerial,
    string? FileIndex,
    int LinkCount,
    bool IsCloudPlaceholder,
    bool IsSparse,
    bool IsCompressed,
    bool IsDirectory = false
)
{
    public string? PhysicalFileId =>
        !string.IsNullOrEmpty(VolumeSerial) && !string.IsNullOrEmpty(FileIndex)
            ? $"{VolumeSerial}:{FileIndex}"
            : null;
}

public sealed record IndexedVolumeEntry(
    string CanonicalPath,
    string Name,
    string? ParentPath,
    bool IsDirectory,
    long LogicalBytes,
    long AllocatedBytes,
    bool IsAllocatedKnown,
    int FileCount,
    DateTime LastWriteTimeUtc,
    string? PhysicalFileId,
    int LinkCount,
    bool IsSparse,
    bool IsCompressed,
    bool IsCloudPlaceholder,
    string? OwnerApp,
    string OwnerEvidence,
    string DataSource,
    bool IsProtected,
    string? ProtectionReason,
    IReadOnlyList<string> Tags
);

public sealed record SmallFileCluster(
    string RootPath,
    string DisplayName,
    string OwnerApp,
    string OwnerEvidence,
    int FileCount,
    long LogicalBytes,
    long AllocatedBytes,
    bool IsAllocatedKnown,
    IReadOnlyList<string> TopExtensions,
    IReadOnlyList<string> SamplePaths,
    IReadOnlyDictionary<string, int> AgeBucketCounts,
    bool IsProtectedOrReadOnly,
    string Explanation
);

public sealed record DuplicateDirectoryGroup(
    string GroupId,
    string PrimaryPath,
    IReadOnlyList<string> MatchingPaths,
    bool IsExactMatch,
    int SharedFileCount,
    long SharedBytes,
    string OverlapSummary
);

public sealed record AppSpaceBreakdown(
    string AppName,
    long LogicalBytes,
    long AllocatedBytes,
    int ItemCount,
    string SourceCategory,
    IReadOnlyList<string> Roots,
    bool IsRelocatedOrCustom
);

public sealed record SpaceAccountingReport(
    long DriveTotalBytes,
    long DriveFreeBytes,
    long DriveUsedBytes,
    long ExplainedUniqueAllocatedBytes,
    long ExplainedLogicalBytes,
    long SparseSavingsBytes,
    long HardLinkDeduplicatedBytes,
    long CloudPlaceholderLogicalBytes,
    long KnownRecycleBinBytes,
    long KnownSystemReservedHintBytes,
    long UnexplainedBytes,
    double CoveragePercent,
    bool HasAccountingConflict,
    string? ConflictNote,
    int SkippedRegionCount,
    bool BudgetExceeded
);

public sealed record VolumeInventorySummary(
    int TotalFilesEnumerated,
    int TotalDirectoriesEnumerated,
    int SkippedRegionsCount,
    bool IsPartial,
    bool BudgetExceeded,
    long TotalLogicalBytes,
    long TotalUniqueAllocatedBytes,
    long DurationMs,
    IReadOnlyList<SkippedRegion> SkippedRegions,
    IReadOnlyDictionary<string, int> AgeBucketFileCounts,
    IReadOnlyDictionary<string, long> AgeBucketBytes
);

public sealed record SnapshotDiffEntry(
    string Path,
    string OwnerApp,
    string ChangeKind,
    long PreviousBytes,
    long CurrentBytes,
    long DeltaBytes,
    string Note
);

public sealed record SnapshotDiffReport(
    bool IsComparable,
    string? IncomparableReason,
    DateTime? BaselineTimestampUtc,
    string? BaselineVolumeId,
    IReadOnlyList<SnapshotDiffEntry> Entries,
    long TotalDeltaBytes
);

public sealed record FindingExplanation(
    string WhoOwnsIt,
    string WhyFlagged,
    string Impact,
    string SuggestedAction
);

public sealed record SpaceSnifferEntry(
    string Path,
    long DiskSizeBytes,
    bool IsDirectory,
    string? ParentPath
);

public sealed record SpaceSnifferSummary(
    long TotalSizeBytes,
    int FolderCount,
    int FileCount
);

public sealed record SpaceSnifferRunResult(
    bool Succeeded,
    bool TimedOut,
    string? ErrorMessage,
    IReadOnlyList<SpaceSnifferEntry> Entries,
    SpaceSnifferSummary? Summary
);

public sealed record DuplicateFileEntry(
    string FullPath,
    long SizeBytes,
    DateTime LastWriteTimeUtc,
    bool IsInProtectedPersonalPath,
    string? PhysicalFileId = null,
    int LinkCount = 1,
    IReadOnlyList<string>? HardLinkAliases = null
);

public sealed record DuplicateGroup(
    string Sha256,
    long FileSizeBytes,
    long WastedBytes,
    IReadOnlyList<DuplicateFileEntry> Files
);

public sealed record DeadFileCandidate(
    string FullPath,
    long SizeBytes,
    DateTime LastWriteTimeUtc,
    DateTime LastAccessTimeUtc,
    string Reason,
    bool IsDeletable,
    bool IsActiveOrGrowing = false,
    string? CategoryTag = null,
    string? PhysicalFileId = null
);

public sealed record ScanCandidateItem(
    string Id,
    TargetOrigin Origin,
    TargetKind Kind,
    SpecialHandlerKind SpecialHandler,
    RiskTier Tier,
    string Category,
    string DisplayName,
    string TargetPath,
    string? FilePattern,
    long EstimatedBytes,
    bool IsSelectedByDefault,
    bool RequiresExplicitSelection,
    bool IsDeletable,
    bool RequiresElevation,
    bool RemoveContainerIfEmpty,
    string Evidence,
    string StatusNote,
    string? RuleId = null,
    string? InventoryKey = null,
    string? DuplicateGroupId = null,
    bool IsRetainedDuplicateCopy = false,
    string? OwnerApp = null,
    string? ImpactSummary = null,
    string? SuggestedAction = null,
    bool IsRebuildable = false,
    int MinimumRetentionDays = 0,
    string DataSource = "CatalogRule",
    long? AllocatedBytes = null,
    FindingExplanation? Explanation = null,
    IReadOnlyList<string>? Reasons = null
);

public sealed record ScanReport(
    DateTime TimestampUtc,
    string TargetDriveRoot,
    long DriveTotalBytes,
    long DriveFreeBytes,
    bool IsElevated,
    bool SpaceSnifferFallbackUsed,
    IReadOnlyList<SpaceSnifferEntry> SpaceSnifferEntries,
    SpaceSnifferSummary? SpaceSnifferSummary,
    IReadOnlyList<ScanCandidateItem> CleanupCandidates,
    IReadOnlyList<ScanCandidateItem> LargeSuspiciousItems,
    IReadOnlyList<ScanCandidateItem> UnknownPlugins,
    IReadOnlyList<InstalledSoftwareEntry> InstalledSoftware,
    IReadOnlyList<string> ProtectedPathsSummary,
    DismComponentStoreStatus? DismStatus,
    IReadOnlyList<DuplicateGroup> DuplicateGroups,
    IReadOnlyList<DeadFileCandidate> DeadFileCandidates,
    IReadOnlyList<ExternalToolInfo> ExternalTools,
    IReadOnlyList<string> Warnings,
    ScanSessionInfo? Session = null,
    VolumeInventorySummary? InventorySummary = null,
    IReadOnlyList<SmallFileCluster>? SmallFileClusters = null,
    IReadOnlyList<DuplicateDirectoryGroup>? DuplicateDirectories = null,
    IReadOnlyList<StageStatusInfo>? StageStatuses = null,
    SpaceAccountingReport? SpaceAccounting = null,
    SnapshotDiffReport? SnapshotDiff = null,
    IReadOnlyList<AppSpaceBreakdown>? AppBreakdowns = null,
    IReadOnlyList<IndexedVolumeEntry>? IndexedEntries = null
);

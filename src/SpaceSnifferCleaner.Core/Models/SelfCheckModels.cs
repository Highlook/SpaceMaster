namespace SpaceSnifferCleaner.Core.Models;

public enum SelfCheckProfile
{
    Basic,
    StandardReadOnly,
    DeepPerformance
}

public enum SelfCheckItemStatus
{
    PASS,
    FAIL,
    WARNING,
    NOT_RUN,
    BLOCKED,
    MANUAL_REQUIRED
}

public enum SelfCheckSeverity
{
    INFO,
    WARNING,
    ERROR
}

public enum ManualCheckStatus
{
    Unchecked,
    Normal,
    Abnormal
}

public sealed record SelfCheckOptions(
    SelfCheckProfile Profile,
    string TargetDriveRoot,
    bool IncludeDeepScan = false,
    bool IncludeExhaustiveScan = false,
    bool IsSyntheticFixture = false,
    string? AppBaseDirectory = null,
    string? ExpectedManifestPath = null,
    double? ScreenWidthPx = null,
    double? ScreenHeightPx = null,
    double? DpiScalePercent = null,
    double? WindowWidthDip = null,
    double? WindowHeightDip = null,
    long? StartupDurationMs = null,
    Func<Task<double?>>? UiResponsivenessProbe = null
);

public sealed record SelfCheckTestResult(
    string TestId,
    string Name,
    SelfCheckItemStatus Status,
    string Expected,
    string Actual,
    DateTime StartedAtUtc,
    long DurationMs,
    IReadOnlyList<string> Evidence,
    string? ErrorCode = null,
    SelfCheckSeverity Severity = SelfCheckSeverity.INFO,
    bool RequiresManualReview = false
);

public sealed record ManualCheckItem(
    string Id,
    string Category,
    string Prompt,
    ManualCheckStatus Status = ManualCheckStatus.Unchecked,
    string Note = ""
);

public sealed record LoadedAssemblyFingerprint(
    string Name,
    string Version,
    string Sha256,
    bool? MatchesManifest
);

public sealed record SanitizedEnvironmentSnapshot(
    string SessionId,
    bool IsSyntheticFixture,
    DateTime CapturedAtUtc,
    string OsDescription,
    string OsVersion,
    string OsBuild,
    string ProcessArchitecture,
    string OsArchitecture,
    bool IsElevated,
    string AppVersion,
    string BuildType,
    bool ReadOnlyDiagnosticBuild,
    bool IsSelfContained,
    string RuntimeVersion,
    string TargetFramework,
    string CultureName,
    string UiCultureName,
    string DecimalSeparator,
    double? ScreenWidthPx,
    double? ScreenHeightPx,
    double? DpiScalePercent,
    double? WindowWidthDip,
    double? WindowHeightDip,
    int ProcessorCount,
    long? TotalPhysicalMemoryMb,
    string DriveRole,
    string? FileSystemType,
    long? DriveTotalBytes,
    long? DriveFreeBytes,
    bool IsSystemDrive,
    bool SpaceSnifferAvailable,
    string? SpaceSnifferVersion,
    string PackageManifestStatus,
    IReadOnlyList<LoadedAssemblyFingerprint> LoadedAssemblies
);

public sealed record StageTimingRecord(
    string Stage,
    long DurationMs,
    string Status
);

public sealed record SelfCheckPerformanceMetrics(
    int SamplingIntervalMs,
    string MeasurementMethod,
    long? StartupDurationMs,
    long TotalSelfCheckDurationMs,
    long? ScanDurationMs,
    IReadOnlyList<StageTimingRecord> StageTimings,
    long? ScannedFileCount,
    long? ScannedDirectoryCount,
    int? SkippedCount,
    int? AccessDeniedCount,
    int ExceptionCount,
    double? ScanThroughputFilesPerSec,
    double? ProcessCpuPercent,
    long CurrentWorkingSetBytes,
    long PeakWorkingSetBytes,
    double? UiResponsivenessDelayMs,
    long? MaxProgressIdleMs,
    long? CancelToStopLatencyMs,
    long? RepeatScanMemoryDeltaBytes,
    long? ExternalToolDurationMs,
    string? ExternalToolExitStatus
);

public sealed record SelfCheckEventEntry(
    DateTime TimestampUtc,
    int Seq,
    string Stage,
    string EventType,
    string? TestId,
    string Level,
    string Message
);

public sealed record SelfCheckErrorEntry(
    DateTime TimestampUtc,
    string Stage,
    string ErrorCode,
    string ErrorCategory,
    bool Recoverable,
    string SafeMessage
);

public sealed record SelfCheckPrivacyAudit(
    bool Passed,
    int CheckedFileCount,
    int ViolationCount,
    IReadOnlyList<string> Violations,
    IReadOnlyList<string> CheckedPatterns,
    bool Shareable
);

public sealed record SelfCheckProfileScanMetrics(
    string Profile,
    long DurationMs,
    long? ScannedFileCount,
    long? ScannedDirectoryCount,
    long CandidateCount,
    long? ExplainedUniqueAllocatedBytes,
    double? CoveragePercent,
    long? UnexplainedBytes,
    int? SkippedRegionCount,
    int? AccessDeniedCount,
    int DuplicateGroupCount,
    int DeadFileCandidateCount,
    bool SpaceSnifferFallbackUsed
);

public sealed record SelfCheckScanAggregate(
    bool ScanExecuted,
    string ProfileExecuted,
    long? ScannedFileCount,
    long? ScannedDirectoryCount,
    long? TotalCandidateCount,
    long? ExplainedUniqueAllocatedBytes,
    double? CoveragePercent,
    long? UnexplainedBytes,
    int? SkippedRegionCount,
    int? DuplicateGroupCount,
    int? DeadFileCandidateCount,
    bool? SpaceSnifferFallbackUsed,
    IReadOnlyList<SelfCheckProfileScanMetrics>? ProfileScans = null
);

public sealed record SelfCheckProtectionAggregate(
    int ProtectedRuleCount,
    int ProtectedReadOnlyAssetChecksPassed,
    int ProtectedDirectoryRuleCount,
    bool ReadOnlyBuildActive,
    bool LiveWriteBlockedVerified
);

public sealed record SelfCheckAuditAggregate(
    bool DryRunErrorRedactionVerified,
    bool RecoveryBatchSyncVerified,
    bool HistoricalErrorRedactionVerified,
    int RealRecycleCalls,
    int RealCommandCalls
);

public sealed record SelfCheckRunReport(
    string SessionId,
    bool IsSyntheticFixture,
    SelfCheckProfile Profile,
    string AppVersion,
    DateTime StartedAtUtc,
    DateTime RunCompletedAtUtc,
    SanitizedEnvironmentSnapshot Environment,
    IReadOnlyList<SelfCheckTestResult> Results,
    SelfCheckPerformanceMetrics Performance,
    SelfCheckScanAggregate ScanSummary,
    SelfCheckProtectionAggregate ProtectionSummary,
    SelfCheckAuditAggregate AuditSummary,
    IReadOnlyList<SelfCheckEventEntry> Events,
    IReadOnlyList<SelfCheckErrorEntry> Errors,
    IReadOnlyList<ManualCheckItem> ManualChecklist
);

public sealed record AiAcceptanceExportResult(
    bool Succeeded,
    string? ZipPath,
    string? ErrorMessage,
    SelfCheckPrivacyAudit? PrivacyAudit,
    bool RoundTripVerified,
    int VerifiedFileCount,
    SelfCheckRunReport? UpdatedReport = null,
    string? ZipSha256 = null
);

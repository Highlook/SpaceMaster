namespace SpaceSnifferCleaner.Core.Models;

public enum RiskTier
{
    L0_ReadOnly,
    L1_SafeCleanup,
    L2_SystemOrConfirm,
    L3_Forbidden
}

public enum DeletionMode
{
    MoveToRecycleBin,
    PermanentDelete
}

public enum TargetOrigin
{
    CatalogRule,
    ManualHeuristicCandidate
}

public enum TargetKind
{
    DirectoryContents,
    DirectoryFilePattern,
    SingleFile,
    SupersededDirectory,
    SpecialHandler
}

public enum SpecialHandlerKind
{
    None,
    WindowsUpdateDownload,
    DeliveryOptimization,
    VssShadowStorage,
    WindowsOld,
    RecycleBin,
    DismComponentStore
}

public enum ReparsePointState
{
    Normal,
    ReparsePoint,
    Unknown
}

public enum PathGuardDecision
{
    Allowed,
    BlockedWrongDrive,
    BlockedReparsePoint,
    BlockedBlacklist,
    BlockedInstallLocation,
    BlockedNotWhitelisted,
    BlockedVersionAssertionFailed,
    BlockedHighRiskManualOnly,
    BlockedUnknownReparseState,
    BlockedExcluded,
    BlockedRetentionPolicy,
    BlockedActiveOrModified,
    BlockedDriveOrSessionMismatch,
    BlockedRetainedDuplicateCopy,
    BlockedConflictingOperations
}

public enum ScanStageState
{
    NotEnabled,
    Running,
    Completed,
    PartialCompleted,
    EmptyResult,
    TimedOut,
    Failed,
    AccessDenied,
    Cancelled
}

public sealed record VolumeIdentity(
    string CanonicalRoot,
    string DriveLetter,
    string? VolumeGuid,
    string? VolumeSerial,
    string? VolumeLabel,
    string? FileSystem,
    bool IsVerified
)
{
    public string CompositeId =>
        !string.IsNullOrWhiteSpace(VolumeGuid)
            ? $"{VolumeGuid}|{VolumeSerial ?? string.Empty}"
            : !string.IsNullOrWhiteSpace(VolumeSerial)
                ? $"SER:{VolumeSerial}|{CanonicalRoot.ToUpperInvariant()}"
                : $"PATH:{CanonicalRoot.ToUpperInvariant()}";
}

public sealed record ScanEnvironmentContext(
    string TargetDriveRoot,
    string SystemDriveRoot,
    string WindowsRoot,
    string ProgramDataRoot,
    IReadOnlyList<string> UserProfileRoots,
    IReadOnlyList<string> PersonalProtectedRoots,
    DateTime LastBootUpTimeUtc,
    bool IsElevated,
    bool IncludeSpaceSniffer = true,
    bool IncludeDuplicates = true,
    bool IncludeDeadFiles = true,
    bool IncludeDism = true,
    long DuplicateMinBytes = 10L * 1024 * 1024,
    int DeadFileMinAgeDays = 180,
    string? SpaceSnifferFilter = null,
    ScanProfile? Profile = null,
    string? VolumeId = null,
    long OptionsRevision = 1,
    bool AllowPersonalContentHashing = false,
    IReadOnlyList<string>? ExcludedPaths = null
);

public sealed record InstalledSoftwareEntry(
    string DisplayName,
    string DisplayVersion,
    string Publisher,
    string? InstallLocation,
    string? FallbackInstallDir,
    string? UninstallString,
    string RegistrySource,
    bool IsSecurityOrCoreSystem
);

public sealed record DismComponentStoreStatus(
    bool SupportedOnTargetDrive,
    bool ElevationRequired,
    bool Succeeded,
    long? ExplorerReportedSizeBytes,
    long? ActualSizeBytes,
    long? SharedWithWindowsBytes,
    long? BackupsAndDisabledFeaturesBytes,
    long? CacheAndTempBytes,
    int ReclaimablePackages,
    bool CleanupRecommended,
    string? LastCleanupDate,
    string RawOutput
);

public sealed record ExternalToolInfo(
    string Id,
    string Name,
    bool IsInstalled,
    string? Version,
    string? InstallOrExecutablePath,
    string? LaunchUriOrCommand,
    bool SupportsHeadlessCli,
    string Note
);

public sealed record CommandExecutionResult(
    int ExitCode,
    string StandardOutput,
    string StandardError,
    bool TimedOut
);

public sealed record RecycleOperationResult(
    bool Succeeded,
    int HResult,
    int MovedCount,
    int FailedCount,
    IReadOnlyList<string> FailedPaths,
    string Message
);

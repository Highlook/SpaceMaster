namespace SpaceSnifferCleaner.Core.Models;

public enum ScanProfileKind
{
    Quick,
    Deep,
    Exhaustive
}

public sealed record ScanProfile(
    ScanProfileKind Kind,
    string ProfileVersion,
    string DisplayName,
    bool TraverseEntireDrive,
    bool IncludeSpaceSnifferByDefault,
    bool IncludeDuplicatesByDefault,
    bool IncludeDeadFilesByDefault,
    bool IncludeDismByDefault,
    bool IncludeNonStandardDiscovery,
    bool IncludeSmallFileClusters,
    bool IncludeDuplicateDirectories,
    bool IncludeVirtualizationAndAi,
    bool IncludeSnapshotDiff,
    long LargeFileMinBytes,
    long LargeDirectoryMinBytes,
    long SmallFileMaxBytes,
    long SmallFileClusterMinBytes,
    int SmallFileClusterMinCount,
    long DuplicateMinBytes,
    IReadOnlyList<int> AgeBucketsDays,
    int DefaultPageSize,
    int MaxIndexedFilesBudget,
    int SpaceSnifferTimeoutSeconds,
    int MaxConcurrentReadersHdd = 1,
    int MaxConcurrentReadersSsd = 2
)
{
    public const string CurrentVersion = "2.0";
    public const long MinAdjustableLargeFileBytes = 8L * 1024 * 1024;

    public static ScanProfile CreateQuick() => new(
        Kind: ScanProfileKind.Quick,
        ProfileVersion: CurrentVersion,
        DisplayName: "快速扫描",
        TraverseEntireDrive: false,
        IncludeSpaceSnifferByDefault: false,
        IncludeDuplicatesByDefault: false,
        IncludeDeadFilesByDefault: false,
        IncludeDismByDefault: false,
        IncludeNonStandardDiscovery: false,
        IncludeSmallFileClusters: false,
        IncludeDuplicateDirectories: false,
        IncludeVirtualizationAndAi: false,
        IncludeSnapshotDiff: false,
        LargeFileMinBytes: long.MaxValue,
        LargeDirectoryMinBytes: long.MaxValue,
        SmallFileMaxBytes: 1L * 1024 * 1024,
        SmallFileClusterMinBytes: long.MaxValue,
        SmallFileClusterMinCount: int.MaxValue,
        DuplicateMinBytes: long.MaxValue,
        AgeBucketsDays: [7, 30],
        DefaultPageSize: 100,
        MaxIndexedFilesBudget: 100_000,
        SpaceSnifferTimeoutSeconds: 60);

    public static ScanProfile CreateDeep() => new(
        Kind: ScanProfileKind.Deep,
        ProfileVersion: CurrentVersion,
        DisplayName: "深度分析",
        TraverseEntireDrive: true,
        IncludeSpaceSnifferByDefault: true,
        IncludeDuplicatesByDefault: true,
        IncludeDeadFilesByDefault: true,
        IncludeDismByDefault: false,
        IncludeNonStandardDiscovery: true,
        IncludeSmallFileClusters: true,
        IncludeDuplicateDirectories: false,
        IncludeVirtualizationAndAi: true,
        IncludeSnapshotDiff: true,
        LargeFileMinBytes: 128L * 1024 * 1024,
        LargeDirectoryMinBytes: 256L * 1024 * 1024,
        SmallFileMaxBytes: 1L * 1024 * 1024,
        SmallFileClusterMinBytes: 64L * 1024 * 1024,
        SmallFileClusterMinCount: 2_000,
        DuplicateMinBytes: 2L * 1024 * 1024,
        AgeBucketsDays: [30, 90, 180],
        DefaultPageSize: 100,
        MaxIndexedFilesBudget: 500_000,
        SpaceSnifferTimeoutSeconds: 120);

    public static ScanProfile CreateExhaustive() => new(
        Kind: ScanProfileKind.Exhaustive,
        ProfileVersion: CurrentVersion,
        DisplayName: "技师穷举",
        TraverseEntireDrive: true,
        IncludeSpaceSnifferByDefault: true,
        IncludeDuplicatesByDefault: true,
        IncludeDeadFilesByDefault: true,
        IncludeDismByDefault: false,
        IncludeNonStandardDiscovery: true,
        IncludeSmallFileClusters: true,
        IncludeDuplicateDirectories: true,
        IncludeVirtualizationAndAi: true,
        IncludeSnapshotDiff: true,
        LargeFileMinBytes: 32L * 1024 * 1024,
        LargeDirectoryMinBytes: 64L * 1024 * 1024,
        SmallFileMaxBytes: 1L * 1024 * 1024,
        SmallFileClusterMinBytes: 16L * 1024 * 1024,
        SmallFileClusterMinCount: 500,
        DuplicateMinBytes: 256L * 1024,
        AgeBucketsDays: [7, 30, 90, 180, 365],
        DefaultPageSize: 100,
        MaxIndexedFilesBudget: 1_500_000,
        SpaceSnifferTimeoutSeconds: 180);

    public static ScanProfile FromKind(ScanProfileKind kind) => kind switch
    {
        ScanProfileKind.Quick => CreateQuick(),
        ScanProfileKind.Deep => CreateDeep(),
        ScanProfileKind.Exhaustive => CreateExhaustive(),
        _ => CreateDeep()
    };
}

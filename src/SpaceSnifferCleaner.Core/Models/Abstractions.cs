namespace SpaceSnifferCleaner.Core.Models;

public interface IPathGuard
{
    PathGuardResult EvaluateTarget(
        PathGuardRequest request,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        ScanEnvironmentContext env);

    bool IsReparsePointOrInsideReparsePoint(string path, string stopAtRoot);

    ReparsePointState CheckReparsePointOrInside(string path, string stopAtRoot) =>
        IsReparsePointOrInsideReparsePoint(path, stopAtRoot)
            ? ReparsePointState.ReparsePoint
            : ReparsePointState.Normal;
}

public interface IVolumeIdentityProvider
{
    VolumeIdentity GetVolumeIdentity(string pathOrDriveRoot);
}

public interface IRecycleBinService
{
    RecycleOperationResult MoveFilesToRecycleBin(
        IReadOnlyList<string> filePaths,
        CancellationToken cancellationToken = default);
}

public interface IRegistryReader
{
    IReadOnlyList<InstalledSoftwareEntry> ReadInstalledSoftware();
    string? ReadStringValue(string hiveAndSubKey, string valueName);
    IReadOnlyList<string> EnumerateSubKeyNames(string hiveAndSubKey);
}

public interface ICommandRunner
{
    Task<CommandExecutionResult> RunAsync(
        string fileName,
        string arguments,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);
}

public interface ISpaceSnifferRunner
{
    string? ResolveExecutablePath(string? preferredPath = null);

    Task<SpaceSnifferRunResult> RunExportAsync(
        string targetPath,
        string? filterExpression,
        string exportConfigName,
        string outputFilePath,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    bool LaunchInteractive(string targetPath, string? filterExpression = null);
}

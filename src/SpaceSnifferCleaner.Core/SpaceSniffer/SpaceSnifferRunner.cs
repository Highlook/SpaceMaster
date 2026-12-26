using System.Diagnostics;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.SpaceSniffer;

public sealed class SpaceSnifferRunner : ISpaceSnifferRunner
{
    private static readonly HashSet<string> BuiltInExportConfigs = new(StringComparer.Ordinal)
    {
        SpaceSnifferExportParser.ConfigGroupedByFolder,
        SpaceSnifferExportParser.ConfigFirstLevelFolders,
        SpaceSnifferExportParser.ConfigSimpleFileList,
        SpaceSnifferExportParser.ConfigSummary
    };

    private readonly string? _preferredExecutablePath;

    public SpaceSnifferRunner(string? preferredExecutablePath = null)
    {
        _preferredExecutablePath = preferredExecutablePath;
    }

    public string? ResolveExecutablePath(string? preferredPath = null)
    {
        return SpaceSnifferLocator.Resolve(preferredPath ?? _preferredExecutablePath);
    }

    public async Task<SpaceSnifferRunResult> RunExportAsync(
        string targetPath,
        string? filterExpression,
        string exportConfigName,
        string outputFilePath,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        string? exePath = ResolveExecutablePath();
        if (string.IsNullOrEmpty(exePath))
        {
            return new SpaceSnifferRunResult(
                Succeeded: false,
                TimedOut: false,
                ErrorMessage: "SpaceSniffer.exe executable was not found.",
                Entries: [],
                Summary: null);
        }

        string effectiveConfig = NormalizeExportConfigName(exportConfigName);
        string scanTarget = NormalizeScanTargetForCli(targetPath);
        if (string.IsNullOrEmpty(scanTarget))
        {
            return new SpaceSnifferRunResult(
                Succeeded: false,
                TimedOut: false,
                ErrorMessage: "Target path for SpaceSniffer scan is invalid.",
                Entries: [],
                Summary: null);
        }

        string tempRoot = Path.Combine(Path.GetTempPath(), "SpaceSnifferCleaner", Guid.NewGuid().ToString("N"));
        string effectiveOutputFile;
        bool deleteTempRoot = false;
        bool deleteOutputFile = false;

        if (string.IsNullOrWhiteSpace(outputFilePath) || IsInsideToolDirectory(outputFilePath, exePath))
        {
            Directory.CreateDirectory(tempRoot);
            effectiveOutputFile = Path.Combine(tempRoot, "spacesniffer_export.txt");
            deleteTempRoot = true;
        }
        else
        {
            effectiveOutputFile = Path.GetFullPath(outputFilePath);
            string? outDir = Path.GetDirectoryName(effectiveOutputFile);
            if (!string.IsNullOrEmpty(outDir))
            {
                Directory.CreateDirectory(outDir);
            }

            if (IsUnderTempPath(effectiveOutputFile))
            {
                deleteOutputFile = true;
            }
        }

        using var process = new Process();
        process.StartInfo = BuildExportStartInfo(exePath, scanTarget, filterExpression, effectiveConfig, effectiveOutputFile);

        try
        {
            if (!process.Start())
            {
                return new SpaceSnifferRunResult(
                    Succeeded: false,
                    TimedOut: false,
                    ErrorMessage: "Failed to start SpaceSniffer.exe process.",
                    Entries: [],
                    Summary: null);
            }

            using var timeoutCts = timeout > TimeSpan.Zero && timeout != Timeout.InfiniteTimeSpan
                ? new CancellationTokenSource(timeout)
                : new CancellationTokenSource();
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

            try
            {
                await process.WaitForExitAsync(linkedCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                TryKillProcessTree(process);

                if (cancellationToken.IsCancellationRequested)
                {
                    return new SpaceSnifferRunResult(
                        Succeeded: false,
                        TimedOut: false,
                        ErrorMessage: "SpaceSniffer scan was cancelled.",
                        Entries: [],
                        Summary: null);
                }

                return new SpaceSnifferRunResult(
                    Succeeded: false,
                    TimedOut: true,
                    ErrorMessage: $"SpaceSniffer scan timed out after {timeout.TotalSeconds:F1}s.",
                    Entries: [],
                    Summary: null);
            }

            if (!File.Exists(ProtectedPathCatalog.ToLongIoPath(effectiveOutputFile)))
            {
                return new SpaceSnifferRunResult(
                    Succeeded: false,
                    TimedOut: false,
                    ErrorMessage: $"SpaceSniffer exited (code {process.ExitCode}) without producing an export file.",
                    Entries: [],
                    Summary: null);
            }

            string content = SpaceSnifferExportParser.ReadTextWithUtf8Fallback(effectiveOutputFile);
            (IReadOnlyList<SpaceSnifferEntry> entries, SpaceSnifferSummary? summary) =
                SpaceSnifferExportParser.ParseByConfigName(effectiveConfig, content);

            return new SpaceSnifferRunResult(
                Succeeded: true,
                TimedOut: false,
                ErrorMessage: null,
                Entries: entries,
                Summary: summary);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            TryKillProcessTree(process);
            return new SpaceSnifferRunResult(
                Succeeded: false,
                TimedOut: false,
                ErrorMessage: $"SpaceSniffer execution failed: {ex.Message}",
                Entries: [],
                Summary: null);
        }
        finally
        {
            if (deleteOutputFile)
            {
                TryDeleteFile(effectiveOutputFile);
            }

            if (deleteTempRoot)
            {
                TryDeleteDirectory(tempRoot);
            }
        }
    }

    public bool LaunchInteractive(string targetPath, string? filterExpression = null)
    {
        string? exePath = ResolveExecutablePath();
        if (string.IsNullOrEmpty(exePath))
        {
            return false;
        }

        string scanTarget = NormalizeScanTargetForCli(targetPath);
        if (string.IsNullOrEmpty(scanTarget))
        {
            return false;
        }

        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            WorkingDirectory = Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory
        };

        psi.ArgumentList.Add("scan");
        psi.ArgumentList.Add(scanTarget);

        if (!string.IsNullOrWhiteSpace(filterExpression))
        {
            psi.ArgumentList.Add("filter");
            psi.ArgumentList.Add(filterExpression.Trim());
        }

        try
        {
            using var proc = Process.Start(psi);
            return proc != null;
        }
        catch
        {
            return false;
        }
    }

    internal static ProcessStartInfo BuildExportStartInfo(
        string exePath,
        string scanTarget,
        string? filterExpression,
        string exportConfigName,
        string outputFilePath)
    {
        var psi = new ProcessStartInfo
        {
            FileName = exePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = Path.GetDirectoryName(exePath) ?? AppContext.BaseDirectory
        };

        psi.ArgumentList.Add("scan");
        psi.ArgumentList.Add(scanTarget);

        if (!string.IsNullOrWhiteSpace(filterExpression))
        {
            psi.ArgumentList.Add("filter");
            psi.ArgumentList.Add(filterExpression.Trim());
        }

        psi.ArgumentList.Add("export");
        psi.ArgumentList.Add(exportConfigName);
        psi.ArgumentList.Add(outputFilePath);
        psi.ArgumentList.Add("autoclose");

        return psi;
    }

    internal static string NormalizeExportConfigName(string? exportConfigName)
    {
        if (!string.IsNullOrWhiteSpace(exportConfigName))
        {
            foreach (string builtIn in BuiltInExportConfigs)
            {
                if (string.Equals(builtIn, exportConfigName.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    return builtIn;
                }
            }
        }

        return SpaceSnifferExportParser.ConfigGroupedByFolder;
    }

    internal static string NormalizeScanTargetForCli(string targetPath)
    {
        string canonical = ProtectedPathCatalog.CanonicalizePath(targetPath);
        if (string.IsNullOrEmpty(canonical))
        {
            return string.Empty;
        }

        return canonical;
    }

    private static bool IsInsideToolDirectory(string outputFilePath, string exePath)
    {
        string normOut = ProtectedPathCatalog.CanonicalizePath(outputFilePath);
        string normToolDir = ProtectedPathCatalog.CanonicalizePath(Path.GetDirectoryName(exePath));
        return !string.IsNullOrEmpty(normOut) &&
               !string.IsNullOrEmpty(normToolDir) &&
               ProtectedPathCatalog.IsEqualOrDescendant(normOut, normToolDir);
    }

    private static bool IsUnderTempPath(string path)
    {
        string normPath = ProtectedPathCatalog.CanonicalizePath(path);
        string normTemp = ProtectedPathCatalog.CanonicalizePath(Path.GetTempPath());
        return !string.IsNullOrEmpty(normPath) &&
               !string.IsNullOrEmpty(normTemp) &&
               ProtectedPathCatalog.IsEqualOrDescendant(normPath, normTemp);
    }

    private static void TryKillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch
        {
            // Process may have already exited
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            string longPath = ProtectedPathCatalog.ToLongIoPath(path);
            if (File.Exists(longPath))
            {
                File.Delete(longPath);
            }
        }
        catch
        {
            // Best effort cleanup
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            string longPath = ProtectedPathCatalog.ToLongIoPath(path);
            if (Directory.Exists(longPath))
            {
                Directory.Delete(longPath, recursive: true);
            }
        }
        catch
        {
            // Best effort cleanup
        }
    }
}

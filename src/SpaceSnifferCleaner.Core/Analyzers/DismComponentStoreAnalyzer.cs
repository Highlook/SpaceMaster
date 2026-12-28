using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;

namespace SpaceSnifferCleaner.Core.Analyzers;

public sealed class ProcessCommandRunner : ICommandRunner
{
    static ProcessCommandRunner()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    public async Task<CommandExecutionResult> RunAsync(
        string fileName,
        string arguments,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var process = new Process { StartInfo = psi };
        if (!process.Start())
        {
            return new CommandExecutionResult(-1, string.Empty, $"Failed to start '{fileName}'.", false);
        }

        Task<byte[]> stdOutTask = ReadAllBytesAsync(process.StandardOutput.BaseStream, CancellationToken.None);
        Task<byte[]> stdErrTask = ReadAllBytesAsync(process.StandardError.BaseStream, CancellationToken.None);

        using var timeoutCts = timeout > TimeSpan.Zero && timeout != Timeout.InfiniteTimeSpan
            ? new CancellationTokenSource(timeout)
            : new CancellationTokenSource();
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        bool timedOut = false;
        try
        {
            await process.WaitForExitAsync(linkedCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            TryKillTree(process);
            if (cancellationToken.IsCancellationRequested)
            {
                throw;
            }

            timedOut = true;
        }

        byte[] outBytes = await SafeAwaitBytes(stdOutTask).ConfigureAwait(false);
        byte[] errBytes = await SafeAwaitBytes(stdErrTask).ConfigureAwait(false);

        string stdOut = DecodeProcessOutput(outBytes);
        string stdErr = DecodeProcessOutput(errBytes);
        int exitCode = timedOut ? -1 : process.ExitCode;

        return new CommandExecutionResult(exitCode, stdOut, stdErr, timedOut);
    }

    public static string DecodeProcessOutput(byte[] bytes)
    {
        if (bytes.Length == 0)
        {
            return string.Empty;
        }

        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        }

        // Try strict UTF-8 first
        try
        {
            var strictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            return strictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            int oemCp = CultureInfo.CurrentCulture.TextInfo.OEMCodePage;
            try
            {
                return Encoding.GetEncoding(oemCp).GetString(bytes);
            }
            catch
            {
                try
                {
                    return Encoding.GetEncoding(936).GetString(bytes);
                }
                catch
                {
                    return Encoding.Default.GetString(bytes);
                }
            }
        }
    }

    private static async Task<byte[]> ReadAllBytesAsync(Stream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        await stream.CopyToAsync(ms, ct).ConfigureAwait(false);
        return ms.ToArray();
    }

    private static async Task<byte[]> SafeAwaitBytes(Task<byte[]> task)
    {
        try
        {
            return await task.ConfigureAwait(false);
        }
        catch
        {
            return [];
        }
    }

    private static void TryKillTree(Process process)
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
            // Ignore already exited
        }
    }
}

public sealed class DismComponentStoreAnalyzer
{
    private static readonly Regex ExplorerSizeRegex = new(
        @"(?:Windows\s+Explorer\s+Reported\s+Size\s+of\s+Component\s+Store|Windows\s*资源管理器报告的组件存储大小)\s*[:：]\s*(?<val>.+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ActualSizeRegex = new(
        @"(?:Actual\s+Size\s+of\s+Component\s+Store|组件存储的实际大小)\s*[:：]\s*(?<val>.+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex SharedSizeRegex = new(
        @"(?:Shared\s+with\s+Windows|已与\s*Windows\s*共享)\s*[:：]\s*(?<val>.+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex BackupsSizeRegex = new(
        @"(?:Backups\s+and\s+Disabled\s+Features|备份和已禁用的功能)\s*[:：]\s*(?<val>.+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex CacheSizeRegex = new(
        @"(?:Cache\s+and\s+Temporary\s+Data|缓存和临时数据)\s*[:：]\s*(?<val>.+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex LastCleanupRegex = new(
        @"(?:Date\s+of\s+Last\s+Cleanup|上次清理的日期)\s*[:：]\s*(?<val>.+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ReclaimablePackagesRegex = new(
        @"(?:Number\s+of\s+Reclaimable\s+Packages|可回收的程序包数)\s*[:：]\s*(?<num>\d+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex CleanupRecommendedRegex = new(
        @"(?:Component\s+Store\s+Cleanup\s+Recommended|(?:推荐|建议)(?:使用)?组件存储清理)\s*[:：]\s*(?<ans>Yes|No|是|否)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly ICommandRunner _commandRunner;

    public DismComponentStoreAnalyzer(ICommandRunner? commandRunner = null)
    {
        _commandRunner = commandRunner ?? new ProcessCommandRunner();
    }

    public static bool IsSupportedTargetDrive(ScanEnvironmentContext env)
    {
        string targetDrive = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot);
        string sysDrive = ProtectedPathCatalog.CanonicalizePath(env.SystemDriveRoot);
        if (string.IsNullOrEmpty(targetDrive))
        {
            return false;
        }

        return string.Equals(targetDrive, sysDrive, StringComparison.OrdinalIgnoreCase) ||
               ProtectedPathCatalog.IsEqualOrDescendant(env.WindowsRoot, targetDrive);
    }

    public async Task<DismComponentStoreStatus> AnalyzeAsync(
        ScanEnvironmentContext env,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(env);

        if (!IsSupportedTargetDrive(env))
        {
            return new DismComponentStoreStatus(
                SupportedOnTargetDrive: false,
                ElevationRequired: false,
                Succeeded: false,
                ExplorerReportedSizeBytes: null,
                ActualSizeBytes: null,
                SharedWithWindowsBytes: null,
                BackupsAndDisabledFeaturesBytes: null,
                CacheAndTempBytes: null,
                ReclaimablePackages: 0,
                CleanupRecommended: false,
                LastCleanupDate: null,
                RawOutput: "DISM /Online Component Store analysis is skipped because TargetDriveRoot is not the Windows system drive.");
        }

        if (!env.IsElevated)
        {
            return new DismComponentStoreStatus(
                SupportedOnTargetDrive: true,
                ElevationRequired: true,
                Succeeded: false,
                ExplorerReportedSizeBytes: null,
                ActualSizeBytes: null,
                SharedWithWindowsBytes: null,
                BackupsAndDisabledFeaturesBytes: null,
                CacheAndTempBytes: null,
                ReclaimablePackages: 0,
                CleanupRecommended: false,
                LastCleanupDate: null,
                RawOutput: "Administrator elevation is required to run DISM /Online /Cleanup-Image /AnalyzeComponentStore.");
        }

        string dismExe = ResolveDismExecutable(env);
        CommandExecutionResult result = await _commandRunner.RunAsync(
            dismExe,
            "/Online /Cleanup-Image /AnalyzeComponentStore",
            TimeSpan.FromMinutes(3),
            cancellationToken).ConfigureAwait(false);

        string combined = CombineOutput(result);
        if (result.TimedOut)
        {
            return new DismComponentStoreStatus(
                SupportedOnTargetDrive: true,
                ElevationRequired: false,
                Succeeded: false,
                ExplorerReportedSizeBytes: null,
                ActualSizeBytes: null,
                SharedWithWindowsBytes: null,
                BackupsAndDisabledFeaturesBytes: null,
                CacheAndTempBytes: null,
                ReclaimablePackages: 0,
                CleanupRecommended: false,
                LastCleanupDate: null,
                RawOutput: string.IsNullOrWhiteSpace(combined) ? "DISM /AnalyzeComponentStore timed out." : combined);
        }

        return ParseAnalyzeOutput(combined, result.ExitCode);
    }

    public async Task<CommandExecutionResult> ExecuteStartComponentCleanupAsync(
        ScanEnvironmentContext env,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(env);

        if (ProductBuildPolicy.IsReadOnlyDiagnosticBuild)
        {
            return new CommandExecutionResult(
                -1,
                string.Empty,
                "BlockedReadOnlyDiagnosticBuild: 只读诊断候选版禁止执行 DISM 清理。",
                false);
        }

        if (!IsSupportedTargetDrive(env))
        {
            return new CommandExecutionResult(
                -1,
                string.Empty,
                "DISM /Online /Cleanup-Image /StartComponentCleanup is only supported on the active Windows system drive.",
                false);
        }

        if (!env.IsElevated)
        {
            return new CommandExecutionResult(
                740,
                string.Empty,
                "Administrator elevation is required to run DISM /StartComponentCleanup.",
                false);
        }

        string dismExe = ResolveDismExecutable(env);
        // Safety invariant: NEVER pass /ResetBase
        return await _commandRunner.RunAsync(
            dismExe,
            "/Online /Cleanup-Image /StartComponentCleanup",
            TimeSpan.FromMinutes(10),
            cancellationToken).ConfigureAwait(false);
    }

    public static DismComponentStoreStatus ParseAnalyzeOutput(string rawOutput, int exitCode = 0)
    {
        string text = rawOutput ?? string.Empty;

        bool elevationRequired =
            exitCode == 740 ||
            text.Contains("740", StringComparison.Ordinal) &&
            (text.Contains("elevated", StringComparison.OrdinalIgnoreCase) ||
             text.Contains("提升的权限", StringComparison.Ordinal));

        if (elevationRequired)
        {
            return new DismComponentStoreStatus(
                SupportedOnTargetDrive: true,
                ElevationRequired: true,
                Succeeded: false,
                ExplorerReportedSizeBytes: null,
                ActualSizeBytes: null,
                SharedWithWindowsBytes: null,
                BackupsAndDisabledFeaturesBytes: null,
                CacheAndTempBytes: null,
                ReclaimablePackages: 0,
                CleanupRecommended: false,
                LastCleanupDate: null,
                RawOutput: text);
        }

        long? explorerSize = MatchSizeBytes(ExplorerSizeRegex, text);
        long? actualSize = MatchSizeBytes(ActualSizeRegex, text);
        long? sharedSize = MatchSizeBytes(SharedSizeRegex, text);
        long? backupsSize = MatchSizeBytes(BackupsSizeRegex, text);
        long? cacheSize = MatchSizeBytes(CacheSizeRegex, text);

        string? lastCleanup = null;
        Match lastMatch = LastCleanupRegex.Match(text);
        if (lastMatch.Success)
        {
            lastCleanup = lastMatch.Groups["val"].Value.Trim();
        }

        int reclaimablePackages = 0;
        Match pkgMatch = ReclaimablePackagesRegex.Match(text);
        if (pkgMatch.Success && int.TryParse(pkgMatch.Groups["num"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out int pkgCount))
        {
            reclaimablePackages = pkgCount;
        }

        bool cleanupRecommended = false;
        Match recMatch = CleanupRecommendedRegex.Match(text);
        if (recMatch.Success)
        {
            string ans = recMatch.Groups["ans"].Value.Trim();
            cleanupRecommended = string.Equals(ans, "Yes", StringComparison.OrdinalIgnoreCase) ||
                                 string.Equals(ans, "是", StringComparison.Ordinal);
        }

        bool succeeded = exitCode == 0 && (actualSize.HasValue || explorerSize.HasValue || recMatch.Success);

        return new DismComponentStoreStatus(
            SupportedOnTargetDrive: true,
            ElevationRequired: false,
            Succeeded: succeeded,
            ExplorerReportedSizeBytes: explorerSize,
            ActualSizeBytes: actualSize,
            SharedWithWindowsBytes: sharedSize,
            BackupsAndDisabledFeaturesBytes: backupsSize,
            CacheAndTempBytes: cacheSize,
            ReclaimablePackages: reclaimablePackages,
            CleanupRecommended: cleanupRecommended,
            LastCleanupDate: lastCleanup,
            RawOutput: text);
    }

    private static long? MatchSizeBytes(Regex regex, string text)
    {
        Match m = regex.Match(text);
        if (!m.Success)
        {
            return null;
        }

        string val = m.Groups["val"].Value.Trim();
        if (string.IsNullOrEmpty(val))
        {
            return null;
        }

        return SpaceSnifferExportParser.ParseSizeBytes(val);
    }

    private static string ResolveDismExecutable(ScanEnvironmentContext env)
    {
        string candidate = Path.Combine(env.WindowsRoot, "System32", "dism.exe");
        return File.Exists(candidate) ? candidate : "dism.exe";
    }

    private static string CombineOutput(CommandExecutionResult result)
    {
        if (string.IsNullOrWhiteSpace(result.StandardError))
        {
            return result.StandardOutput;
        }

        if (string.IsNullOrWhiteSpace(result.StandardOutput))
        {
            return result.StandardError;
        }

        return result.StandardOutput.TrimEnd() + Environment.NewLine + result.StandardError.TrimStart();
    }
}

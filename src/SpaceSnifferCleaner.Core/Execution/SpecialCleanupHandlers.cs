using System.Diagnostics;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Execution;

public sealed class SpecialCleanupHandlers
{
    private readonly ICommandRunner _commandRunner;
    private readonly Func<string, string, bool> _shellLauncher;

    public SpecialCleanupHandlers(
        ICommandRunner? commandRunner = null,
        Func<string, string, bool>? shellLauncher = null)
    {
        _commandRunner = commandRunner ?? new ProcessCommandRunner();
        _shellLauncher = shellLauncher ?? DefaultShellLaunch;
    }

    public async Task<CleanupExecutionItemResult> ExecuteAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken)
    {
        return item.SpecialHandler switch
        {
            SpecialHandlerKind.WindowsUpdateDownload => await ExecuteWindowsUpdateDownloadAsync(item, request, beforeBytes, cancellationToken).ConfigureAwait(false),
            SpecialHandlerKind.DeliveryOptimization => await ExecuteDeliveryOptimizationAsync(item, request, beforeBytes, cancellationToken).ConfigureAwait(false),
            SpecialHandlerKind.VssShadowStorage => await ExecuteVssShadowStorageAsync(item, request, beforeBytes, cancellationToken).ConfigureAwait(false),
            SpecialHandlerKind.WindowsOld => ExecuteWindowsOldGuidance(item, request, beforeBytes),
            SpecialHandlerKind.RecycleBin => await ExecuteDriveRecycleBinAsync(item, request, beforeBytes, cancellationToken).ConfigureAwait(false),
            SpecialHandlerKind.DismComponentStore => await ExecuteDismStartComponentCleanupAsync(item, request, beforeBytes, cancellationToken).ConfigureAwait(false),
            _ => new CleanupExecutionItemResult(
                item.Id, item.Category, item.TargetPath, item.Tier, DeletionMode.PermanentDelete,
                beforeBytes, beforeBytes, 0L, 0, 0, "Skipped", $"Unsupported special handler '{item.SpecialHandler}'.")
        };
    }

    private async Task<CleanupExecutionItemResult> ExecuteWindowsUpdateDownloadAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken)
    {
        string scExe = ResolveSystemExe(request.Environment, "sc.exe");
        bool wasRunning = false;
        int deleted = 0;
        int skipped = 0;

        CommandExecutionResult queryRes = await _commandRunner.RunAsync(
            scExe,
            "query wuauserv",
            TimeSpan.FromSeconds(15),
            cancellationToken).ConfigureAwait(false);

        bool isRunning = queryRes.StandardOutput.Contains("RUNNING", StringComparison.OrdinalIgnoreCase) ||
                         queryRes.StandardOutput.Contains("4  RUNNING", StringComparison.OrdinalIgnoreCase);

        try
        {
            if (isRunning)
            {
                wasRunning = true;
                await _commandRunner.RunAsync(
                    scExe,
                    "stop wuauserv",
                    TimeSpan.FromSeconds(30),
                    cancellationToken).ConfigureAwait(false);

                // Brief wait for wuauserv transition
                for (int i = 0; i < 10; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    CommandExecutionResult poll = await _commandRunner.RunAsync(
                        scExe,
                        "query wuauserv",
                        TimeSpan.FromSeconds(10),
                        cancellationToken).ConfigureAwait(false);
                    if (poll.StandardOutput.Contains("STOPPED", StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }

                    await Task.Delay(500, cancellationToken).ConfigureAwait(false);
                }
            }

            (deleted, skipped) = CleanupExecutor.DeleteDirectoryContentsPermanently(
                item.TargetPath,
                filePattern: null,
                removeEmptySubdirs: true,
                removeRootContainer: false,
                cancellationToken);
        }
        finally
        {
            if (wasRunning)
            {
                try
                {
                    await _commandRunner.RunAsync(
                        scExe,
                        "start wuauserv",
                        TimeSpan.FromSeconds(30),
                        CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Ensure finally never masks cleanup result or crashes
                }
            }
        }

        long afterBytes = DuplicateAndDeadFileAnalyzer.ComputeDirectorySizeSafe(item.TargetPath);
        long reclaimed = Math.Max(0L, beforeBytes - afterBytes);

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: afterBytes,
            ReclaimedBytes: reclaimed,
            DeletedFiles: deleted,
            SkippedLockedItems: skipped,
            Status: skipped > 0 && deleted == 0 ? "PartialOrLocked" : "Cleaned",
            Message: wasRunning
                ? "Stopped wuauserv, cleaned SoftwareDistribution\\Download, and restarted wuauserv."
                : "Cleaned SoftwareDistribution\\Download (wuauserv was not running).");
    }

    private async Task<CleanupExecutionItemResult> ExecuteDeliveryOptimizationAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken)
    {
        string psExe = ResolvePowerShellExe(request.Environment);
        CommandExecutionResult res = await _commandRunner.RunAsync(
            psExe,
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Delete-DeliveryOptimizationCache -Force\"",
            TimeSpan.FromMinutes(2),
            cancellationToken).ConfigureAwait(false);

        long afterBytes = DuplicateAndDeadFileAnalyzer.ComputeDirectorySizeSafe(item.TargetPath);
        long reclaimed = Math.Max(0L, beforeBytes - afterBytes);
        bool ok = res.ExitCode == 0 && !res.TimedOut;

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: afterBytes,
            ReclaimedBytes: reclaimed,
            DeletedFiles: 0,
            SkippedLockedItems: ok ? 0 : 1,
            Status: ok ? "Cleaned" : "Failed",
            Message: ok
                ? "Executed Delete-DeliveryOptimizationCache -Force."
                : $"DeliveryOptimization cleanup failed (exit={res.ExitCode}): {FirstLine(res.StandardError, res.StandardOutput)}");
    }

    private async Task<CleanupExecutionItemResult> ExecuteVssShadowStorageAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken)
    {
        char driveLetter = !string.IsNullOrWhiteSpace(request.Environment.TargetDriveRoot)
            ? char.ToUpperInvariant(request.Environment.TargetDriveRoot[0])
            : 'C';

        string vssExe = ResolveSystemExe(request.Environment, "vssadmin.exe");

        // Safety invariant: NEVER use /all — only delete /oldest
        CommandExecutionResult res = await _commandRunner.RunAsync(
            vssExe,
            $"delete shadows /for={driveLetter}: /oldest /quiet",
            TimeSpan.FromMinutes(2),
            cancellationToken).ConfigureAwait(false);

        long afterBytes = beforeBytes;
        if (res.ExitCode == 0 && !res.TimedOut)
        {
            CommandExecutionResult queryAfter = await _commandRunner.RunAsync(
                vssExe,
                $"list shadowstorage /for={driveLetter}:",
                TimeSpan.FromSeconds(30),
                cancellationToken).ConfigureAwait(false);

            long? parsedAfter = LocalScanCoordinator.ParseVssShadowStorageUsedBytes(
                queryAfter.StandardOutput + Environment.NewLine + queryAfter.StandardError);
            afterBytes = parsedAfter ?? 0L;
        }

        long reclaimed = Math.Max(0L, beforeBytes - afterBytes);
        bool ok = res.ExitCode == 0 && !res.TimedOut;

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: afterBytes,
            ReclaimedBytes: reclaimed,
            DeletedFiles: 0,
            SkippedLockedItems: ok ? 0 : 1,
            Status: ok ? "Cleaned" : "Failed",
            Message: ok
                ? $"Deleted oldest VSS shadow copy on {driveLetter}: (/oldest)."
                : $"vssadmin delete shadows /oldest failed (exit={res.ExitCode}): {FirstLine(res.StandardError, res.StandardOutput)}");
    }

    private CleanupExecutionItemResult ExecuteWindowsOldGuidance(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes)
    {
        char driveLetter = !string.IsNullOrWhiteSpace(request.Environment.TargetDriveRoot)
            ? char.ToUpperInvariant(request.Environment.TargetDriveRoot[0])
            : 'C';

        string cleanmgr = ResolveSystemExe(request.Environment, "cleanmgr.exe");
        // Safety invariant: Do NOT mutate HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches StateFlags
        bool launched = _shellLauncher(cleanmgr, $"/d {driveLetter}");
        if (!launched)
        {
            launched = _shellLauncher("ms-settings:storagesense", string.Empty);
        }

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: beforeBytes,
            ReclaimedBytes: 0L,
            DeletedFiles: 0,
            SkippedLockedItems: 0,
            Status: launched ? "GuidedExternalLaunch" : "GuidanceOnly",
            Message: launched
                ? $"Launched Windows Disk Cleanup (cleanmgr.exe /d {driveLetter}) without modifying registry. Complete 'Previous Windows installation(s)' removal in Windows UI."
                : "Open Windows Settings -> System -> Storage -> Temporary files (ms-settings:storagesense) or cleanmgr.exe to safely remove Windows.old.");
    }

    private async Task<CleanupExecutionItemResult> ExecuteDriveRecycleBinAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken)
    {
        char driveLetter = !string.IsNullOrWhiteSpace(request.Environment.TargetDriveRoot)
            ? char.ToUpperInvariant(request.Environment.TargetDriveRoot[0])
            : 'C';

        string psExe = ResolvePowerShellExe(request.Environment);
        CommandExecutionResult res = await _commandRunner.RunAsync(
            psExe,
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Clear-RecycleBin -DriveLetter '{driveLetter}' -Force\"",
            TimeSpan.FromMinutes(2),
            cancellationToken).ConfigureAwait(false);

        long afterBytes = DuplicateAndDeadFileAnalyzer.ComputeDirectorySizeSafe(item.TargetPath);
        long reclaimed = Math.Max(0L, beforeBytes - afterBytes);
        bool ok = res.ExitCode == 0 && !res.TimedOut;

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: afterBytes,
            ReclaimedBytes: reclaimed,
            DeletedFiles: 0,
            SkippedLockedItems: ok ? 0 : 1,
            Status: ok ? "Cleaned" : "Failed",
            Message: ok
                ? $"Cleared Recycle Bin strictly on drive {driveLetter}:."
                : $"Clear-RecycleBin -DriveLetter {driveLetter} failed (exit={res.ExitCode}): {FirstLine(res.StandardError, res.StandardOutput)}");
    }

    private async Task<CleanupExecutionItemResult> ExecuteDismStartComponentCleanupAsync(
        ScanCandidateItem item,
        CleanupExecutionRequest request,
        long beforeBytes,
        CancellationToken cancellationToken)
    {
        var dism = new DismComponentStoreAnalyzer(_commandRunner);
        CommandExecutionResult res = await dism.ExecuteStartComponentCleanupAsync(
            request.Environment,
            cancellationToken).ConfigureAwait(false);

        bool ok = res.ExitCode == 0 && !res.TimedOut;
        long reclaimed = 0L;
        long afterBytes = beforeBytes;

        if (ok)
        {
            DismComponentStoreStatus postStatus = await dism.AnalyzeAsync(request.Environment, cancellationToken).ConfigureAwait(false);
            if (postStatus.Succeeded)
            {
                afterBytes = (postStatus.BackupsAndDisabledFeaturesBytes ?? 0L) + (postStatus.CacheAndTempBytes ?? 0L);
                reclaimed = Math.Max(0L, beforeBytes - afterBytes);
            }
        }

        return new CleanupExecutionItemResult(
            ItemId: item.Id,
            Category: item.Category,
            TargetPath: item.TargetPath,
            Tier: item.Tier,
            EffectiveMode: DeletionMode.PermanentDelete,
            BeforeBytes: beforeBytes,
            AfterBytes: afterBytes,
            ReclaimedBytes: reclaimed,
            DeletedFiles: 0,
            SkippedLockedItems: ok ? 0 : 1,
            Status: ok ? "Cleaned" : "Failed",
            Message: ok
                ? "Executed DISM /Online /Cleanup-Image /StartComponentCleanup (without /ResetBase)."
                : $"DISM /StartComponentCleanup failed (exit={res.ExitCode}): {FirstLine(res.StandardError, res.StandardOutput)}");
    }

    private static string ResolveSystemExe(ScanEnvironmentContext env, string exeName)
    {
        string path = Path.Combine(env.WindowsRoot, "System32", exeName);
        return File.Exists(path) ? path : exeName;
    }

    private static string ResolvePowerShellExe(ScanEnvironmentContext env)
    {
        string path = Path.Combine(env.WindowsRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        return File.Exists(path) ? path : "powershell.exe";
    }

    private static bool DefaultShellLaunch(string fileName, string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true
            };
            using var proc = Process.Start(psi);
            return proc != null;
        }
        catch
        {
            return false;
        }
    }

    private static string FirstLine(string primary, string secondary)
    {
        string text = !string.IsNullOrWhiteSpace(primary) ? primary : secondary;
        if (string.IsNullOrWhiteSpace(text))
        {
            return "Unknown error";
        }

        using var reader = new StringReader(text.Trim());
        return reader.ReadLine() ?? text.Trim();
    }
}

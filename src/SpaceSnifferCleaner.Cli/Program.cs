using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;

[assembly: InternalsVisibleTo("SpaceSnifferCleaner.Tests")]

namespace SpaceSnifferCleaner.Cli;

internal static class Program
{
    private const int ExitSuccess = 0;
    private const int ExitRuntimeError = 1;
    private const int ExitInvalidArguments = 2;
    private const int ExitElevationRequired = 3;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    internal sealed class CliOptions
    {
        public bool Scan { get; set; }
        public string? Drive { get; set; }
        public bool DryRun { get; set; }
        public string? Filter { get; set; }
        public string? ReportPath { get; set; }
        public string? ClientReportPath { get; set; }
        public string? BaselineInPath { get; set; }
        public string? BaselineOutPath { get; set; }
        public string? ProfileName { get; set; }
        public int? LargeFileMiB { get; set; }
        public long? DuplicateMinKiB { get; set; }
        public int? AgeDays { get; set; }
        public bool NoSpaceSniffer { get; set; }
        public bool NoDuplicates { get; set; }
        public bool NoDeadFiles { get; set; }
        public bool NoDism { get; set; }
        public bool RequireElevation { get; set; }
        public bool IncludeFullPaths { get; set; }
        public bool SelfCheck { get; set; }
        public string? SelfCheckProfile { get; set; }
        public string? ExportAcceptanceDir { get; set; }
        public bool ShowVersion { get; set; }
        public bool ShowHelp { get; set; }
    }

    public sealed record CliReportEnvelope(
        string ToolVersion,
        DateTime GeneratedAtUtc,
        bool DryRunExecuted,
        ScanReport ScanReport,
        CleanupAuditReport? DryRunAuditReport,
        string? ProfileName = null,
        CleanupPlan? PlanSummary = null,
        SnapshotDiffReport? SnapshotDiff = null
    );

    public static async Task<int> Main(string[] args)
    {
        try
        {
            Console.OutputEncoding = Encoding.UTF8;
        }
        catch
        {
            // Ignore redirected console encoding restrictions
        }

        if (!TryParseArgs(args, out CliOptions? options, out string? parseError))
        {
            Console.Error.WriteLine($"Error: {parseError}");
            PrintUsage();
            return ExitInvalidArguments;
        }

        if (options!.ShowVersion)
        {
            string ver = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "2.5.4";
            string suffix = ProductBuildPolicy.IsReadOnlyDiagnosticBuild ? " (Read-Only Diagnostic)" : string.Empty;
            Console.WriteLine($"SpaceSnifferCleaner.Cli {ver}{suffix}");
            return ExitSuccess;
        }

        if (options.ShowHelp || args.Length == 0)
        {
            PrintUsage();
            return ExitSuccess;
        }

        if (options.SelfCheck)
        {
            SelfCheckProfile scProf = (options.SelfCheckProfile ?? "basic").Trim().ToLowerInvariant() switch
            {
                "standard" => SelfCheckProfile.StandardReadOnly,
                "deep" => SelfCheckProfile.DeepPerformance,
                _ => SelfCheckProfile.Basic
            };
            string scDrive = string.IsNullOrWhiteSpace(options.Drive) ? (Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\") : options.Drive!;
            if (!TryNormalizeDriveRoot(scDrive, out string normDrive))
            {
                Console.Error.WriteLine($"Error: Invalid --drive value '{options.Drive}'.");
                return ExitInvalidArguments;
            }

            bool targetDriveReady = Directory.Exists(normDrive);
            if (!targetDriveReady)
            {
                Console.Error.WriteLine($"Error: Target drive '{normDrive}' does not exist or is not ready (will not borrow another volume).");
            }

            var svc = new ReadOnlySelfCheckService();
            SelfCheckRunReport scReport = await svc.RunAsync(new SelfCheckOptions(
                Profile: scProf,
                TargetDriveRoot: normDrive,
                IncludeDeepScan: scProf == SelfCheckProfile.DeepPerformance),
                progress: new Progress<(int Percent, string Stage, string Message)>(p => Console.WriteLine($"[{p.Percent,3}%] [{p.Stage}] {p.Message}")))
                .ConfigureAwait(false);

            Console.WriteLine($"Self-check complete (pre-export, total={scReport.Results.Count}): {AiAcceptanceBundleExporter.FormatStatusSummaryLine(scReport.Results)}");

            if (!string.IsNullOrWhiteSpace(options.ExportAcceptanceDir))
            {
                var exporter = new AiAcceptanceBundleExporter();
                AiAcceptanceExportResult exp = exporter.ExportAndVerify(scReport, options.ExportAcceptanceDir);
                if (!exp.Succeeded)
                {
                    Console.Error.WriteLine($"Acceptance bundle export failed: {exp.ErrorMessage}");
                    return ExitRuntimeError;
                }
                Console.WriteLine($"Acceptance bundle exported and verified ({exp.VerifiedFileCount} files, SHA256={exp.ZipSha256}): {exp.ZipPath}");
                if (exp.UpdatedReport != null)
                {
                    Console.WriteLine($"Self-check post-export summary (total={exp.UpdatedReport.Results.Count}, A23 updated): {AiAcceptanceBundleExporter.FormatStatusSummaryLine(exp.UpdatedReport.Results)}");
                }
            }

            if (!targetDriveReady || scReport.Results.Any(r => r.Status == SelfCheckItemStatus.FAIL))
            {
                return ExitRuntimeError;
            }
            return ExitSuccess;
        }

        if (!options.Scan)
        {
            Console.Error.WriteLine("Error: Missing action flag. Specify --scan to run a drive analysis.");
            PrintUsage();
            return ExitInvalidArguments;
        }

        string driveArg = string.IsNullOrWhiteSpace(options.Drive) ? "C" : options.Drive!;
        if (!TryNormalizeDriveRoot(driveArg, out string driveRoot))
        {
            Console.Error.WriteLine($"Error: Invalid --drive value '{options.Drive}'. Provide a drive letter (e.g. C or C:\\).");
            return ExitInvalidArguments;
        }

        if (!Directory.Exists(driveRoot))
        {
            Console.Error.WriteLine($"Error: Target drive '{driveRoot}' does not exist or is not ready.");
            return ExitRuntimeError;
        }

        bool isElevated = ElevationHelper.IsProcessElevated();
        if (options.RequireElevation && !isElevated)
        {
            Console.Error.WriteLine("Error: Administrator elevation is required for the requested privileged action.");
            return ExitElevationRequired;
        }

        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler cancelHandler = (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        Console.CancelKeyPress += cancelHandler;

        try
        {
            ScanProfile? profile = ResolveProfileFromOptions(options);
            bool includeSs = options.NoSpaceSniffer
                ? false
                : profile?.IncludeSpaceSnifferByDefault ?? true;
            bool includeDup = options.NoDuplicates
                ? false
                : profile?.IncludeDuplicatesByDefault ?? true;
            bool includeDead = options.NoDeadFiles
                ? false
                : profile?.IncludeDeadFilesByDefault ?? true;
            bool includeDism = options.NoDism
                ? false
                : profile?.IncludeDismByDefault ?? true;
            long dupMinBytes = options.DuplicateMinKiB.HasValue
                ? Math.Max(64L * 1024L, options.DuplicateMinKiB.Value * 1024L)
                : profile?.DuplicateMinBytes ?? (10L * 1024 * 1024);
            int deadAgeDays = options.AgeDays.HasValue
                ? Math.Max(1, options.AgeDays.Value)
                : 180;

            if (profile != null)
            {
                profile = profile with
                {
                    LargeFileMinBytes = options.LargeFileMiB.HasValue
                        ? Math.Max(ScanProfile.MinAdjustableLargeFileBytes, options.LargeFileMiB.Value * 1024L * 1024L)
                        : profile.LargeFileMinBytes,
                    DuplicateMinBytes = dupMinBytes
                };
            }

            ScanEnvironmentContext env = ScanEnvironmentContextFactory.CreateForDrive(
                targetDriveRoot: driveRoot,
                isElevated: isElevated,
                includeSpaceSniffer: includeSs,
                includeDuplicates: includeDup,
                includeDeadFiles: includeDead,
                includeDism: includeDism,
                duplicateMinBytes: dupMinBytes,
                deadFileMinAgeDays: deadAgeDays,
                spaceSnifferFilter: options.Filter) with
            {
                Profile = profile
            };

            var coordinator = new LocalScanCoordinator();
            if (options.LargeFileMiB.HasValue)
            {
                coordinator.LargeSuspiciousThresholdBytes = Math.Max(
                    ScanProfile.MinAdjustableLargeFileBytes,
                    options.LargeFileMiB.Value * 1024L * 1024L);
            }
            var progress = new Progress<ScanProgressUpdate>(p =>
            {
                Console.WriteLine($"[{p.Percent,3}%] [{p.Stage}] {p.Message}");
            });

            ScanReport scanReport = await coordinator.ScanAsync(env, progress, cts.Token).ConfigureAwait(false);

            // Optional snapshot comparison / save (A5)
            var diffService = new SnapshotDiffService();
            VolumeSnapshot currentSnap = diffService.CreateSnapshot(scanReport);
            SnapshotDiffReport? diffReport = null;
            if (!string.IsNullOrWhiteSpace(options.BaselineInPath))
            {
                VolumeSnapshot? baseline = diffService.LoadSnapshotFromFile(options.BaselineInPath);
                if (baseline != null)
                {
                    diffReport = diffService.Compare(baseline, currentSnap);
                    scanReport = scanReport with { SnapshotDiff = diffReport };
                }
                else
                {
                    Console.Error.WriteLine($"Warning: Baseline file not found: {options.BaselineInPath}");
                }
            }

            if (!string.IsNullOrWhiteSpace(options.BaselineOutPath))
            {
                diffService.SaveSnapshotToFile(currentSnap, options.BaselineOutPath);
                Console.WriteLine($"Snapshot baseline saved to: {Path.GetFullPath(options.BaselineOutPath)}");
            }

            CleanupPlan? planSummary = null;
            CleanupAuditReport? dryRunAudit = null;
            if (options.DryRun)
            {
                var defaultSelected = scanReport.CleanupCandidates
                    .Where(c => c.IsDeletable && c.IsSelectedByDefault && !c.RequiresExplicitSelection)
                    .Where(c => !c.RequiresElevation || env.IsElevated)
                    .ToArray();

                var planBuilder = new CleanupPlanBuilder(new PathGuard());
                planSummary = planBuilder.BuildPlan(
                    env, defaultSelected, scanReport.InstalledSoftware,
                    DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
                    explicitHighRiskConfirmed: false,
                    session: scanReport.Session,
                    activeTargetDriveRoot: driveRoot,
                    activeVolumeId: scanReport.Session?.Volume.CompositeId,
                    duplicateGroups: scanReport.DuplicateGroups,
                    cancellationToken: cts.Token);

                string? auditDir = null;
                if (!string.IsNullOrWhiteSpace(options.ReportPath))
                {
                    auditDir = Path.GetDirectoryName(Path.GetFullPath(options.ReportPath));
                }

                var executor = new CleanupExecutor();
                var execRequest = new CleanupExecutionRequest(
                    Environment: env,
                    SelectedItems: defaultSelected,
                    InstalledSoftware: scanReport.InstalledSoftware,
                    L1DeletionMode: DeletionMode.MoveToRecycleBin,
                    L2DeletionMode: DeletionMode.MoveToRecycleBin,
                    AllowPermanentFallbackForLongPaths: false,
                    ExplicitHighRiskConfirmed: false,
                    IsDryRun: true,
                    AuditOutputDirectory: auditDir,
                    Session: scanReport.Session,
                    ActiveTargetDriveRoot: driveRoot,
                    ActiveVolumeId: scanReport.Session?.Volume.CompositeId,
                    ApprovedPlan: planSummary,
                    DuplicateGroups: scanReport.DuplicateGroups);

                dryRunAudit = await executor.ExecuteAsync(execRequest, progress: null, cts.Token).ConfigureAwait(false);
            }

            if (!string.IsNullOrWhiteSpace(options.ClientReportPath))
            {
                string fullClientPath = Path.GetFullPath(options.ClientReportPath);
                string? clientDir = Path.GetDirectoryName(fullClientPath);
                if (!string.IsNullOrEmpty(clientDir)) Directory.CreateDirectory(clientDir);
                string clientMd = DiagnosticReportExporter.ExportClientMarkdown(scanReport, dryRunAudit, redactPersonalInfo: true);
                await File.WriteAllTextAsync(fullClientPath, clientMd, new UTF8Encoding(false), cts.Token).ConfigureAwait(false);
                Console.WriteLine($"Redacted client report saved to: {fullClientPath}");
            }

            if (!string.IsNullOrWhiteSpace(options.ReportPath))
            {
                string fullReportPath = Path.GetFullPath(options.ReportPath);
                string? reportDir = Path.GetDirectoryName(fullReportPath);
                if (!string.IsNullOrEmpty(reportDir))
                {
                    Directory.CreateDirectory(reportDir);
                }

                string ver = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "2.5.4";
                ScanReport outScan = options.IncludeFullPaths ? scanReport : DiagnosticReportExporter.RedactScanReport(scanReport);
                CleanupAuditReport? outAudit = options.IncludeFullPaths ? dryRunAudit : DiagnosticReportExporter.RedactAuditReport(dryRunAudit);
                CleanupPlan? outPlan = options.IncludeFullPaths ? planSummary : DiagnosticReportExporter.RedactPlan(planSummary);
                SnapshotDiffReport? outDiff = options.IncludeFullPaths ? diffReport : DiagnosticReportExporter.RedactSnapshotDiff(diffReport);
                var envelope = new CliReportEnvelope(
                    ToolVersion: ver,
                    GeneratedAtUtc: DateTime.UtcNow,
                    DryRunExecuted: options.DryRun,
                    ScanReport: outScan,
                    DryRunAuditReport: outAudit,
                    ProfileName: profile?.DisplayName ?? "LegacyDefault",
                    PlanSummary: outPlan,
                    SnapshotDiff: outDiff);

                string json = JsonSerializer.Serialize(envelope, JsonOptions);
                if (!options.IncludeFullPaths)
                {
                    json = DiagnosticReportExporter.RedactSensitiveText(json, redactPersonalInfo: true);
                }
                await File.WriteAllTextAsync(fullReportPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), cts.Token)
                    .ConfigureAwait(false);

                Console.WriteLine($"Report saved to: {fullReportPath}");
            }

            PrintScanSummary(scanReport, dryRunAudit);
            return ExitSuccess;
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("Operation cancelled.");
            return ExitRuntimeError;
        }
        catch (UnauthorizedAccessException ex)
        {
            Console.Error.WriteLine($"Elevation or access required: {ex.Message}");
            return ExitElevationRequired;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Runtime error: {ex.Message}");
            return ExitRuntimeError;
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }
    }

    internal static ScanProfile? ResolveProfileFromOptions(CliOptions options)
    {
        if (string.IsNullOrWhiteSpace(options.ProfileName))
        {
            return null;
        }

        return options.ProfileName.Trim().ToLowerInvariant() switch
        {
            "quick" => ScanProfile.CreateQuick(),
            "deep" => ScanProfile.CreateDeep(),
            "exhaustive" => ScanProfile.CreateExhaustive(),
            _ => null
        };
    }

    internal static bool TryParseArgs(string[] args, out CliOptions? options, out string? error)
    {
        options = new CliOptions();
        error = null;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg.ToLowerInvariant())
            {
                case "--scan":
                    options.Scan = true;
                    break;
                case "--dry-run":
                    options.DryRun = true;
                    break;
                case "--no-spacesniffer":
                    options.NoSpaceSniffer = true;
                    break;
                case "--no-duplicates":
                    options.NoDuplicates = true;
                    break;
                case "--no-dead-files":
                    options.NoDeadFiles = true;
                    break;
                case "--no-dism":
                    options.NoDism = true;
                    break;
                case "--require-elevation":
                    options.RequireElevation = true;
                    break;
                case "--include-full-paths":
                    options.IncludeFullPaths = true;
                    break;
                case "--self-check":
                    options.SelfCheck = true;
                    break;
                case "--self-check-profile":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        error = "Missing value for --self-check-profile (expected basic, standard, or deep).";
                        return false;
                    }
                    string scp = args[++i].Trim().ToLowerInvariant();
                    if (scp is not ("basic" or "standard" or "deep"))
                    {
                        error = $"Invalid --self-check-profile value '{scp}'. Expected basic, standard, or deep.";
                        return false;
                    }
                    options.SelfCheckProfile = scp;
                    break;
                case "--export-acceptance":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        error = "Missing value for --export-acceptance.";
                        return false;
                    }
                    options.ExportAcceptanceDir = args[++i];
                    break;
                case "--version":
                case "-v":
                    options.ShowVersion = true;
                    break;
                case "--help":
                case "-h":
                case "/?":
                    options.ShowHelp = true;
                    break;
                case "--drive":
                case "-d":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        error = "Missing value for --drive.";
                        return false;
                    }
                    options.Drive = args[++i];
                    break;
                case "--filter":
                case "-f":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        error = "Missing value for --filter.";
                        return false;
                    }
                    options.Filter = args[++i];
                    break;
                case "--report":
                case "-r":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        error = "Missing value for --report.";
                        return false;
                    }
                    options.ReportPath = args[++i];
                    break;
                case "--profile":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        error = "Missing value for --profile (expected quick, deep, or exhaustive).";
                        return false;
                    }
                    string prof = args[++i].Trim().ToLowerInvariant();
                    if (prof is not ("quick" or "deep" or "exhaustive"))
                    {
                        error = $"Invalid --profile value '{prof}'. Expected quick, deep, or exhaustive.";
                        return false;
                    }
                    options.ProfileName = prof;
                    break;
                case "--large-file-mib":
                    if (i + 1 >= args.Length || !int.TryParse(args[++i], out int lfMiB) || lfMiB < 8)
                    {
                        error = "Invalid --large-file-mib value (expected integer >= 8).";
                        return false;
                    }
                    options.LargeFileMiB = lfMiB;
                    break;
                case "--duplicate-min-kib":
                    if (i + 1 >= args.Length || !long.TryParse(args[++i], out long dupKiB) || dupKiB < 64)
                    {
                        error = "Invalid --duplicate-min-kib value (expected integer >= 64).";
                        return false;
                    }
                    options.DuplicateMinKiB = dupKiB;
                    break;
                case "--age-days":
                    if (i + 1 >= args.Length || !int.TryParse(args[++i], out int ageDays) || ageDays < 1)
                    {
                        error = "Invalid --age-days value (expected integer >= 1).";
                        return false;
                    }
                    options.AgeDays = ageDays;
                    break;
                case "--baseline-in":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        error = "Missing value for --baseline-in.";
                        return false;
                    }
                    options.BaselineInPath = args[++i];
                    break;
                case "--baseline-out":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        error = "Missing value for --baseline-out.";
                        return false;
                    }
                    options.BaselineOutPath = args[++i];
                    break;
                case "--client-report":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    {
                        error = "Missing value for --client-report.";
                        return false;
                    }
                    options.ClientReportPath = args[++i];
                    break;
                default:
                    error = $"Unknown argument '{arg}'.";
                    return false;
            }
        }

        return true;
    }

    private static bool TryNormalizeDriveRoot(string raw, out string driveRoot)
    {
        driveRoot = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim().Trim('"');
        if (trimmed.Length == 1 && char.IsLetter(trimmed[0]))
        {
            driveRoot = $"{char.ToUpperInvariant(trimmed[0])}:\\";
            return true;
        }

        if (trimmed.Length >= 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':')
        {
            if (trimmed.Length == 2 || (trimmed.Length == 3 && trimmed[2] is '\\' or '/'))
            {
                driveRoot = $"{char.ToUpperInvariant(trimmed[0])}:\\";
                return true;
            }
        }

        return false;
    }

    private static void PrintScanSummary(ScanReport report, CleanupAuditReport? dryRunAudit)
    {
        Console.WriteLine();
        Console.WriteLine("=== SpaceSnifferCleaner Scan Summary ===");
        Console.WriteLine($"Target Drive         : {report.TargetDriveRoot}");
        Console.WriteLine($"Capacity / Free      : {AuditReportWriter.FormatBytes(report.DriveTotalBytes)} / {AuditReportWriter.FormatBytes(report.DriveFreeBytes)}");
        Console.WriteLine($"Elevated             : {report.IsElevated}");
        Console.WriteLine($"SpaceSniffer Fallback: {report.SpaceSnifferFallbackUsed}");
        Console.WriteLine($"Cleanup Candidates   : {report.CleanupCandidates.Count} (L1={report.CleanupCandidates.Count(c => c.Tier == RiskTier.L1_SafeCleanup)}, L2={report.CleanupCandidates.Count(c => c.Tier == RiskTier.L2_SystemOrConfirm)})");
        Console.WriteLine($"Large Suspicious     : {report.LargeSuspiciousItems.Count}");
        Console.WriteLine($"Unknown Plugins      : {report.UnknownPlugins.Count}");
        Console.WriteLine($"Duplicate Groups     : {report.DuplicateGroups.Count}");
        Console.WriteLine($"Dead File Candidates : {report.DeadFileCandidates.Count}");
        Console.WriteLine($"Installed Software   : {report.InstalledSoftware.Count} (Protected summary paths: {report.ProtectedPathsSummary.Count})");
        Console.WriteLine($"External Tools Found : {report.ExternalTools.Count(t => t.IsInstalled)}/{report.ExternalTools.Count}");

        long totalDefaultReclaim = report.CleanupCandidates
            .Where(c => c.IsDeletable && c.IsSelectedByDefault && !c.RequiresExplicitSelection)
            .Sum(c => Math.Max(0L, c.EstimatedBytes));
        Console.WriteLine($"Default Safe Reclaim : {AuditReportWriter.FormatBytes(totalDefaultReclaim)}");

        if (report.DismStatus != null)
        {
            Console.WriteLine($"DISM Supported       : {report.DismStatus.SupportedOnTargetDrive} | ElevationRequired={report.DismStatus.ElevationRequired} | CleanupRecommended={report.DismStatus.CleanupRecommended}");
        }

        if (dryRunAudit != null)
        {
            Console.WriteLine();
            Console.WriteLine("=== Dry-Run Audit Summary (Zero Files Modified) ===");
            Console.WriteLine($"Evaluated Items      : {dryRunAudit.Items.Count}");
            Console.WriteLine($"Estimated Reclaim    : {AuditReportWriter.FormatBytes(dryRunAudit.EstimatedReclaimBytes)}");
            Console.WriteLine($"Blocked Items        : {dryRunAudit.TotalBlockedItems}");
            if (!string.IsNullOrEmpty(dryRunAudit.MarkdownReportPath))
            {
                Console.WriteLine($"Dry-Run Markdown Log : {dryRunAudit.MarkdownReportPath}");
            }
        }

        if (report.Warnings.Count > 0)
        {
            Console.WriteLine();
            Console.WriteLine("Warnings:");
            foreach (string w in report.Warnings)
            {
                Console.WriteLine($"  - {w}");
            }
        }
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
SpaceSnifferCleaner.Cli — Headless Drive Diagnostic & Dry-Run Audit CLI

Usage:
  SpaceSnifferCleaner.Cli.exe --scan [options]
  SpaceSnifferCleaner.Cli.exe --version
  SpaceSnifferCleaner.Cli.exe --help

Options:
  --scan                   Run non-destructive diagnostic scan on target drive.
  --drive <LetterOrRoot>   Target drive letter or root (e.g. C or D:\). Defaults to C.
  --profile <mode>         Scan profile: quick | deep | exhaustive.
  --large-file-mib <int>   Override large-file discovery threshold (>= 8 MiB).
  --duplicate-min-kib <n>  Override duplicate minimum size threshold (>= 64 KiB).
  --age-days <int>         Override stale/old file age threshold (>= 1 day).
  --dry-run                Simulate cleanup plan without modifying disk or registry (read-only).
  --filter <expr>          Optional SpaceSniffer filter expression (e.g. "*.log;>50mb").
  --report <jsonPath>      Write technical JSON report (personal paths redacted by default).
  --include-full-paths     Include unredacted paths/filenames in technical --report JSON.
  --client-report <mdPath> Write redacted client-friendly Markdown summary report.
  --baseline-in <path>     Compare scan against an existing volume snapshot baseline.
  --baseline-out <path>    Save current volume snapshot baseline for future growth diff.
  --no-spacesniffer        Skip SpaceSniffer.exe export (use built-in .NET analyzer only).
  --no-duplicates          Skip duplicate content hashing scan.
  --no-dead-files          Skip stale/old-file heuristics scan.
  --no-dism                Skip DISM /AnalyzeComponentStore check.
  --require-elevation      Exit with code 3 if process is not running as Administrator.
  --self-check             Run non-destructive read-only self-check (A01-A23).
  --self-check-profile <m> Self-check mode: basic | standard | deep (default: basic).
  --export-acceptance <d>  Export redacted & verified AI acceptance ZIP into directory <d>.
  --version, -v            Show CLI version and exit.
  --help, -h               Show this help message and exit.

Exit Codes:
  0 = Success
  1 = Runtime / I/O failure
  2 = Invalid CLI arguments
  3 = Elevation required for requested privileged action
""");
    }
}

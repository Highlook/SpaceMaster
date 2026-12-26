using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

[Trait("Category", "Integration")]
public sealed class RealDriveDryRunTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Fact]
    public async Task RealSpaceSniffer_BoundedSubfolderExport_SucceedsAndCleansTempFile()
    {
        string? exe = SpaceSnifferLocator.Resolve();
        if (string.IsNullOrEmpty(exe))
        {
            // Host does not have SpaceSniffer.exe bundled or in dev paths
            return;
        }

        // Create a bounded real folder under %TEMP% with known files so SpaceSniffer completes in <2s
        string boundedTarget = _fx.EnsureDir(Path.Combine(_fx.RootTempDir, "BoundedSpaceSnifferTarget"));
        _fx.CreateFile(Path.Combine(boundedTarget, "alpha.bin"), 8192);
        _fx.CreateFile(Path.Combine(boundedTarget, "sub", "中文文件.log"), 4096);

        string tempExportPath = Path.Combine(_fx.RootTempDir, "bounded_export.txt");
        var runner = new SpaceSnifferRunner(exe);

        SpaceSnifferRunResult result = await runner.RunExportAsync(
            targetPath: boundedTarget,
            filterExpression: null,
            exportConfigName: SpaceSnifferExportParser.ConfigGroupedByFolder,
            outputFilePath: tempExportPath,
            timeout: TimeSpan.FromSeconds(20));

        Assert.True(result.Succeeded, $"SpaceSniffer bounded export failed: {result.ErrorMessage}");
        Assert.False(result.TimedOut);
        Assert.NotEmpty(result.Entries);
        Assert.Contains(result.Entries, e => e.Path.EndsWith("alpha.bin", StringComparison.OrdinalIgnoreCase));
        // SpaceSnifferRunner cleans up temp output files under Path.GetTempPath() in finally
        Assert.False(File.Exists(tempExportPath));
    }

    [Fact]
    public async Task RealCDrive_NonDestructiveDryRunScanAndExecution_ProducesValidReportWithZeroModifications()
    {
        bool isElevated = ElevationHelper.IsProcessElevated();
        ScanEnvironmentContext realEnv = ScanEnvironmentContextFactory.CreateForDrive(
            targetDriveRoot: @"C:\",
            isElevated: isElevated,
            includeSpaceSniffer: false,
            includeDuplicates: false,
            includeDeadFiles: false,
            includeDism: true);

        var coordinator = new LocalScanCoordinator();
        ScanReport scanReport = await coordinator.ScanAsync(realEnv);

        Assert.Equal(@"C:\", scanReport.TargetDriveRoot);
        Assert.True(scanReport.DriveTotalBytes > 0);
        Assert.NotEmpty(scanReport.InstalledSoftware);
        Assert.NotEmpty(scanReport.ProtectedPathsSummary);
        Assert.NotEmpty(scanReport.ExternalTools);

        // Verify critical system paths & personal paths are protected by PathGuard
        var pathGuard = new PathGuard(new WindowsRegistryReader());
        Assert.Equal(PathGuardDecision.BlockedBlacklist, pathGuard.EvaluateTarget(
            new PathGuardRequest(@"C:\Windows\System32", TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            scanReport.InstalledSoftware,
            realEnv).Decision);
        Assert.Equal(PathGuardDecision.BlockedBlacklist, pathGuard.EvaluateTarget(
            new PathGuardRequest(@"C:\ProgramData\Package Cache", TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            scanReport.InstalledSoftware,
            realEnv).Decision);

        // Verify no cleanup candidate ever targets personal folders or protected system directories
        foreach (ScanCandidateItem candidate in scanReport.CleanupCandidates)
        {
            Assert.False(ProtectedPathCatalog.IsPersonalPath(candidate.TargetPath, realEnv),
                $"Cleanup candidate leaked into personal path: {candidate.TargetPath}");
            Assert.NotEqual(RiskTier.L3_Forbidden, candidate.Tier);

            if (candidate.RequiresExplicitSelection)
            {
                Assert.False(candidate.IsSelectedByDefault,
                    $"High-risk/manual item must default to unselected: {candidate.DisplayName}");
            }
        }

        // Verify ExternalToolDetector ran cleanly against real host (dism, cleanmgr, vssadmin present)
        Assert.True(scanReport.ExternalTools.Single(t => t.Id == "dism").IsInstalled);
        Assert.True(scanReport.ExternalTools.Single(t => t.Id == "cleanmgr").IsInstalled);
        Assert.True(scanReport.ExternalTools.Single(t => t.Id == "vssadmin").IsInstalled);

        // Execute Dry-Run against the default-selected candidates and verify zero deletions
        var defaultSelected = scanReport.CleanupCandidates.Where(c => c.IsSelectedByDefault).ToList();
        var executor = new CleanupExecutor(pathGuard);
        string auditDir = Path.Combine(_fx.RootTempDir, "RealDriveDryRunAudit");

        CleanupAuditReport auditReport = await executor.ExecuteAsync(new CleanupExecutionRequest(
            Environment: realEnv,
            SelectedItems: defaultSelected,
            InstalledSoftware: scanReport.InstalledSoftware,
            L1DeletionMode: DeletionMode.PermanentDelete,
            L2DeletionMode: DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths: false,
            ExplicitHighRiskConfirmed: false,
            IsDryRun: true,
            AuditOutputDirectory: auditDir));

        Assert.True(auditReport.IsDryRun);
        Assert.Equal(0, auditReport.TotalDeletedFiles);
        Assert.Equal(0L, auditReport.ActualItemReclaimedBytes);
        Assert.NotNull(auditReport.JsonReportPath);
        Assert.NotNull(auditReport.MarkdownReportPath);
        Assert.True(File.Exists(auditReport.JsonReportPath!));
        Assert.True(File.Exists(auditReport.MarkdownReportPath!));
    }
}

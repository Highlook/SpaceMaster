using System.IO;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V251ConsistencyServiceEvidenceAndParsingTests
{
    private const long MiB = 1024L * 1024L;
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;
    private const DeletionMode Permanent = DeletionMode.PermanentDelete;

    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));

    private static CleanupExecutor Executor(MockRecycleBinService bin, MockCommandRunner cmd) =>
        new(new PathGuard(), bin, cmd, new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));

    private static ScanCandidateItem CacheItem(string cache, long bytes) => new(
        "cache-251", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
        RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cache, null, bytes,
        true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");

    [Fact]
    public async Task AuthorizationStage_RejectsNullPreviewAndPolicyMismatch_AllowsMatchingFinalApproved()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string file = fx.CreateFile(Path.Combine(cacheDir, "f_000001"), 4096);
        var env = fx.CreateEnvironment(isElevated: false);
        var item = CacheItem(cacheDir, 4096);
        var builder = new CleanupPlanBuilder();

        CleanupPlan preview = builder.BuildPlan(env, [item], [], Recycle, Recycle, false);
        Assert.Equal(PlanAuthorizationStage.ReadOnlyPreview, preview.AuthorizationStage);

        CleanupPlan previewRecalc = builder.PreviewPolicyOnFrozenPlan(preview, env, [item], [], Permanent, Recycle, false, true);
        Assert.Equal(PlanAuthorizationStage.ReadOnlyPreview, previewRecalc.AuthorizationStage);

        CleanupPlan finalPerm = builder.ApplyConfirmedPolicyToFrozenPlan(preview, env, [item], [], Permanent, Recycle, false, true);
        Assert.Equal(PlanAuthorizationStage.FinalApproved, finalPerm.AuthorizationStage);

        var bin = RecordOnly();
        var ex = Executor(bin, new MockCommandRunner());

        // 1. ApprovedPlan == null rejected
        CleanupAuditReport noPlan = await ex.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle, false, false, false, Path.Combine(fx.RootTempDir, "a1")));
        Assert.Equal("BlockedNoApprovedPlan", Assert.Single(noPlan.Items).Status);

        // 2. ReadOnlyPreview rejected
        CleanupAuditReport notApproved = await ex.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Permanent, Recycle, false, false, false, Path.Combine(fx.RootTempDir, "a2"),
            ApprovedPlan: previewRecalc, PermanentDeleteVerifiedRebuildableOnly: true));
        Assert.Equal("BlockedPlanNotApproved", Assert.Single(notApproved.Items).Status);

        // 3. Contradictory downgrade (recycle request against permanent FinalApproved plan) rejected
        CleanupAuditReport mismatch = await ex.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle, false, false, false, Path.Combine(fx.RootTempDir, "a3"),
            ApprovedPlan: finalPerm, PermanentDeleteVerifiedRebuildableOnly: false));
        Assert.Equal("BlockedPlanPolicyMismatch", Assert.Single(mismatch.Items).Status);
        Assert.Equal(Permanent, mismatch.ApprovedL1DeletionMode);

        Assert.Empty(bin.Requests);
        Assert.True(File.Exists(file));

        // 4. Exact matching FinalApproved executes cleanly
        CleanupAuditReport ok = await ex.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Permanent, Recycle, false, false, false, Path.Combine(fx.RootTempDir, "a4"),
            ApprovedPlan: finalPerm, PermanentDeleteVerifiedRebuildableOnly: true));
        Assert.Equal("Cleaned", Assert.Single(ok.Items).Status);
        Assert.Equal(4096L, ok.ActualPermanentDeletedBytes);
        Assert.False(File.Exists(file));
    }

    [Theory]
    [InlineData("running", false, false)]
    [InlineData("stopped", true, false)]
    [InlineData("unknown", false, true)]
    public async Task WuauservCancelDuringStop_QueriesFirstBeforeDecidingToStart(string observedAfterCancel, bool expectStart, bool expectWarning)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string wuDir = fx.EnsureDir(Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download"));
        string file = fx.CreateFile(Path.Combine(wuDir, "patch.cab"), 4096);
        var env = fx.CreateEnvironment(isElevated: true);
        var wu = new ScanCandidateItem("wu", TargetOrigin.CatalogRule, TargetKind.SpecialHandler,
            SpecialHandlerKind.WindowsUpdateDownload, RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "WU", wuDir, null, 4096,
            false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.WindowsUpdateDownloadRuleId);
        var plan = new CleanupPlanBuilder().BuildPlan(env, [wu], [], Recycle, Recycle, true);

        using var cts = new CancellationTokenSource();
        var ops = new List<string>();
        bool started = false;
        int q = 0;
        var cmd = new MockCommandRunner((_, args, _, _) =>
        {
            string op = args.Split(' ')[0];
            ops.Add(op);
            if (op == "query")
            {
                q++;
                if (q == 1) return new CommandExecutionResult(0, "STATE : 4  RUNNING", "", false);
                if (started) return new CommandExecutionResult(0, "STATE : 4  RUNNING", "", false);
                return observedAfterCancel switch
                {
                    "running" => new CommandExecutionResult(0, "STATE : 4  RUNNING", "", false),
                    "stopped" => new CommandExecutionResult(0, "STATE : 1  STOPPED", "", false),
                    _ => new CommandExecutionResult(5, "", "query denied", false)
                };
            }
            if (op == "stop")
            {
                cts.Cancel();
                cts.Token.ThrowIfCancellationRequested();
            }
            started = true;
            return new CommandExecutionResult(0, "STATE : 2  START_PENDING", "", false);
        });

        var ex = Executor(RecordOnly(), cmd);
        try
        {
            await ex.ExecuteAsync(new CleanupExecutionRequest(env, [wu], [], Recycle, Recycle, false, true, false,
                Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan), cancellationToken: cts.Token);
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested) { }

        Assert.True(File.Exists(file));
        Assert.True(ops.Count >= 3);
        Assert.Equal("query", ops[0]);
        Assert.Equal("stop", ops[1]);
        Assert.Equal("query", ops[2]); // MUST query before deciding to start!
        Assert.Equal(expectStart, started);
        CleanupAuditReport report = Assert.IsType<CleanupAuditReport>(ex.LastAuditReport);
        if (expectWarning)
        {
            Assert.Contains("RestoreWarning", Assert.Single(report.Items).Status);
            Assert.Contains(report.RecoveryGuidance, g => g.Contains("wuauserv"));
        }
    }

    [Fact]
    public async Task WuauservConflictingStateLines_FailsClosedWithZeroDelete()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string wuDir = fx.EnsureDir(Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download"));
        string file = fx.CreateFile(Path.Combine(wuDir, "patch.cab"), 4096);
        var env = fx.CreateEnvironment(isElevated: true);
        var wu = new ScanCandidateItem("wu", TargetOrigin.CatalogRule, TargetKind.SpecialHandler,
            SpecialHandlerKind.WindowsUpdateDownload, RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "WU", wuDir, null, 4096,
            false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.WindowsUpdateDownloadRuleId);
        var plan = new CleanupPlanBuilder().BuildPlan(env, [wu], [], Recycle, Recycle, true);

        var cmd = new MockCommandRunner((_, _, _, _) =>
            new CommandExecutionResult(0, "STATE : 4  RUNNING\r\nSTATE : 1  STOPPED", "", false));
        var ex = Executor(RecordOnly(), cmd);
        CleanupAuditReport report = await ex.ExecuteAsync(new CleanupExecutionRequest(
            env, [wu], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan));

        Assert.True(File.Exists(file));
        Assert.Equal("FailedServiceStateUnknown", Assert.Single(report.Items).Status);
        Assert.Single(cmd.Invocations);
    }

    [Theory]
    [InlineData("0 bytes", true, 0L)]
    [InlineData("0,5 GB", true, 512L * MiB)]
    [InlineData("1,024 KB", true, 1L * MiB)]
    [InlineData("1.250,5 KB", true, 1280512L)]
    [InlineData("0 blocks", false, 0L)]
    [InlineData("1,,2 MB", false, 0L)]
    [InlineData("abc MB", false, 0L)]
    [InlineData("", false, 0L)]
    public void SpaceSnifferExportParser_StrictNumericAndUnitValidation(string input, bool expectedOk, long expectedBytes)
    {
        bool ok = SpaceSnifferExportParser.TryParseSizeBytes(input, out long actual);
        Assert.Equal(expectedOk, ok);
        if (expectedOk)
        {
            Assert.Equal(expectedBytes, actual);
        }

        long? vssParsed = LocalScanCoordinator.ParseVssShadowStorageUsedBytes($"Used Shadow Copy Storage space: {input} (1%)");
        Assert.Equal(expectedOk ? expectedBytes : null, vssParsed);
    }

    [Fact]
    public void AuditItemRowViewModel_UsesChineseStatusAndNonMisleadingActionForNonExecutedRows()
    {
        var cases = new (string Status, string ExpectedStatusFragment, string ExpectedAction)[]
        {
            ("FailedServiceQuery", "服务查询失败", "未执行（无文件变更）"),
            ("BlockedReadOnlyDiagnosticBuild", "只读版已阻断", "未执行（无文件变更）"),
            ("BlockedNoApprovedPlan", "缺少批准计划", "未执行（无文件变更）"),
            ("BlockedAuditDestinationUnavailable", "审计目录不可写", "未执行（无文件变更）"),
            ("DryRun", "仅模拟预览", "仅模拟（未执行写入）")
        };

        foreach (var (status, statusText, actionText) in cases)
        {
            var row = new AuditItemRowViewModel(new CleanupExecutionItemResult(
                "id", "Cat", @"C:\x", RiskTier.L2_SystemOrConfirm, Permanent, 4096, 4096, 0, 0, 1, status, "msg"));
            Assert.Contains(statusText, row.StatusDisplay);
            Assert.Equal(actionText, row.ActionSummaryDisplay);
        }

        var partialFailed = new AuditItemRowViewModel(new CleanupExecutionItemResult(
            "id2", "Cat", @"C:\x", RiskTier.L1_SafeCleanup, Recycle, 2048, 1024, 1024, 1, 1, "PartialFailed", "partial"));
        Assert.Equal("异常(部分完成)", partialFailed.StatusDisplay);
        Assert.True(partialFailed.HasAlert);
    }
}

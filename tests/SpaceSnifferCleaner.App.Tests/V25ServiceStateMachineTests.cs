using System.IO;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V25ServiceStateMachineTests
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));

    private static CommandExecutionResult Ok(string output = "") => new(0, output, "", false);
    private static CommandExecutionResult Denied() => new(5, "", "Access denied in fixture", false);
    private static CommandExecutionResult Timeout() => new(-1, "", "Timeout in fixture", true);

    private static (SyntheticWorkspaceFixture Fx, string FilePath, ScanCandidateItem Item, ScanEnvironmentContext Env, CleanupPlan Plan) SetupUpdate()
    {
        var fx = new SyntheticWorkspaceFixture();
        string wuDir = fx.EnsureDir(Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download"));
        string file = fx.CreateFile(Path.Combine(wuDir, "patch.cab"), 4096);
        var item = new ScanCandidateItem(
            "wu", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.WindowsUpdateDownload,
            RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "Windows Update Cache", wuDir, null, 4096,
            false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.WindowsUpdateDownloadRuleId);
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        CleanupPlan plan = new CleanupPlanBuilder().BuildPlan(env, [item], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        return (fx, file, item, env, plan);
    }

    [Theory]
    [InlineData("2  START_PENDING", "stay-pending")]
    [InlineData("3  STOP_PENDING", "stay-pending")]
    [InlineData("2  START_PENDING", "becomes-stopped")]
    [InlineData("3  STOP_PENDING", "becomes-stopped")]
    [InlineData("2  START_PENDING", "becomes-running")]
    [InlineData("3  STOP_PENDING", "becomes-running")]
    [InlineData("2  START_PENDING", "query-denied")]
    [InlineData("3  STOP_PENDING", "query-timeout")]
    public async Task TransitionalInitialState_HandlesAllOutcomesSafely(string initialState, string transition)
    {
        var (fx, file, item, env, plan) = SetupUpdate();
        using var _ = fx;
        int queries = 0, stops = 0, starts = 0;
        var cmd = new MockCommandRunner((_, args, _, _) =>
        {
            if (args.StartsWith("query", StringComparison.OrdinalIgnoreCase))
            {
                queries++;
                if (queries == 1) return Ok($"STATE : {initialState}");
                return transition switch
                {
                    "stay-pending" => Ok($"STATE : {initialState}"),
                    "becomes-stopped" => Ok("STATE : 1  STOPPED"),
                    "becomes-running" => stops == 0
                        ? Ok("STATE : 4  RUNNING")
                        : starts == 0
                            ? Ok("STATE : 1  STOPPED")
                            : Ok("STATE : 4  RUNNING"),
                    "query-denied" => Denied(),
                    "query-timeout" => Timeout(),
                    _ => throw new ArgumentOutOfRangeException(nameof(transition))
                };
            }
            if (args.StartsWith("stop", StringComparison.OrdinalIgnoreCase))
            {
                stops++;
                return Ok("STATE : 3  STOP_PENDING");
            }
            if (args.StartsWith("start", StringComparison.OrdinalIgnoreCase))
            {
                starts++;
                return Ok("STATE : 2  START_PENDING");
            }
            throw new InvalidOperationException($"Unexpected command: {args}");
        });

        var exec = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd, new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan));

        CleanupExecutionItemResult res = Assert.Single(audit.Items);
        if (transition is "stay-pending" or "query-denied" or "query-timeout")
        {
            Assert.True(File.Exists(file));
            Assert.Equal(0, stops);
            Assert.Equal(0, starts);
            Assert.Equal(0L, audit.ActualPermanentDeletedBytes);
            Assert.DoesNotContain("原已停止", res.Message);
        }
        else if (transition == "becomes-stopped")
        {
            Assert.False(File.Exists(file));
            Assert.Equal(0, stops);
            Assert.Equal(0, starts);
            Assert.Equal(4096L, audit.ActualPermanentDeletedBytes);
            Assert.Contains("非本工具停止", res.Message);
        }
        else // becomes-running
        {
            Assert.False(File.Exists(file));
            Assert.Equal(1, stops);
            Assert.Equal(1, starts);
            Assert.Equal(4096L, audit.ActualPermanentDeletedBytes);
            Assert.Equal("Cleaned", res.Status);
            Assert.Contains("由本工具停止并恢复确认", res.Message);
        }
    }

    [Fact]
    public async Task TransitionalInitialState_CancelledDuringWait_DoesNotDeleteOrStart()
    {
        var (fx, file, item, env, plan) = SetupUpdate();
        using var _ = fx;
        using var cts = new CancellationTokenSource();
        int queries = 0;
        var cmd = new MockCommandRunner((_, args, _, _) =>
        {
            if (args.StartsWith("query", StringComparison.OrdinalIgnoreCase))
            {
                queries++;
                if (queries == 1) return Ok("STATE : 3  STOP_PENDING");
                cts.Cancel();
                cts.Token.ThrowIfCancellationRequested();
            }
            throw new InvalidOperationException($"Unexpected command: {args}");
        });

        var exec = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd, new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan), cancellationToken: cts.Token));

        Assert.True(File.Exists(file));
        Assert.DoesNotContain(cmd.Invocations, c => c.Arguments.StartsWith("stop") || c.Arguments.StartsWith("start"));
    }

    [Fact]
    public async Task EmptyOrAllLockedUpdateManifest_IssuesZeroServiceCommands()
    {
        var (fx, file, item, env, _) = SetupUpdate();
        using var _ = fx;
        using var held = File.Open(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        CleanupPlan plan = new CleanupPlanBuilder().BuildPlan(env, [item], [], Recycle, Recycle, explicitHighRiskConfirmed: true);

        var cmd = new MockCommandRunner();
        var exec = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd, new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan));

        Assert.Empty(cmd.Invocations);
        Assert.Equal("SkippedLocked", Assert.Single(audit.Items).Status);
        Assert.True(File.Exists(file));
    }
}

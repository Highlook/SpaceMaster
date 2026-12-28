using System.IO;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V24PositiveEvidenceAndScopeTests
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));

    private static async Task<ScanReport> ScanAsync(ScanEnvironmentContext env) => await new LocalScanCoordinator(
        spaceSnifferRunner: new MockSpaceSnifferRunner(),
        softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
        commandRunner: new MockCommandRunner(),
        externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null))
        .ScanAsync(env);

    [Fact]
    public async Task WpsOfficeCache_NeverQualifiesForPermanentDelete_EvenForUnknownOrRecoveryFiles()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Roaming", "kingsoft", "office6", "cache"));
        foreach (string name in new[] { "doc.docx", "a.wps", "b.et", "c.dps", "d.odt", "e.xlsm", "mystery.xyz", "unknown.foo", "~$report.bin", "autorecover_01.bin", "work.wbk", "auto.asd", "copy.bak" })
        {
            fx.CreateFile(Path.Combine(dir, name), 4096);
        }

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        ScanReport report = await ScanAsync(env);
        ScanCandidateItem row = Assert.Single(report.CleanupCandidates, c => c.TargetPath.Equals(dir, StringComparison.OrdinalIgnoreCase));
        Assert.False(row.IsRebuildable);

        var builder = new CleanupPlanBuilder();
        CleanupPlan plan = builder.BuildPlan(env, [row], [], Recycle, Recycle, false);
        CleanupPlan finalPlan = builder.ApplyConfirmedPolicyToFrozenPlan(plan, env, [row], [], DeletionMode.PermanentDelete, Recycle, false, true);

        PlannedFileEntry[] files = finalPlan.Items.SelectMany(i => i.ExpandedFiles).ToArray();
        Assert.Equal(13, files.Length);
        Assert.All(files, f =>
        {
            Assert.False(f.IsVerifiedRebuildableCache);
            Assert.Equal(DeletionMode.MoveToRecycleBin, f.EffectiveMode);
            Assert.False(string.IsNullOrWhiteSpace(f.VerificationEvidence));
        });
    }

    [Fact]
    public void BrowserAndExplorerCache_RequirePositiveFileEvidence()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string chromeDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        string thumbDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Microsoft", "Windows", "Explorer"));

        string[] shouldStayRecycle =
        [
            fx.CreateFile(Path.Combine(chromeDir, "mystery.customext"), 2048),
            fx.CreateFile(Path.Combine(chromeDir, "~$temp.bin"), 2048),
            fx.CreateFile(Path.Combine(chromeDir, "backup_data.bin"), 2048),
            fx.CreateFile(Path.Combine(chromeDir, "autorecover.tmp"), 2048),
            fx.CreateFile(Path.Combine(chromeDir, "notes.wps"), 2048),
            fx.CreateFile(Path.Combine(chromeDir, "cache.bin"), 2048),
            fx.CreateFile(Path.Combine(chromeDir, "safe.tmp"), 2048)
        ];
        string[] shouldQualifyPermanent =
        [
            fx.CreateFile(Path.Combine(chromeDir, "f_000001"), 2048),
            fx.CreateFile(Path.Combine(chromeDir, "data_0"), 2048),
            fx.CreateFile(Path.Combine(chromeDir, "bundle.v8cache"), 2048),
            fx.CreateFile(Path.Combine(chromeDir, "0123456789abcdef_0"), 2048)
        ];
        string thumbOk = fx.CreateFile(Path.Combine(thumbDir, "thumbcache_256.db"), 4096);
        string thumbBad = fx.CreateFile(Path.Combine(thumbDir, "thumbcache_notes.xyz"), 4096);

        var chromeItem = new ScanCandidateItem("chrome", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", chromeDir, null, 18432, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var thumbItem = new ScanCandidateItem("thumb", TargetOrigin.CatalogRule, TargetKind.DirectoryFilePattern, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "ExplorerCache", "ThumbCache", thumbDir, "thumbcache_*", 8192, true, false, true, false, false, "Rule", "Ready", "doubao-thumbcache");

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        var builder = new CleanupPlanBuilder();
        CleanupPlan plan = builder.BuildPlan(env, [chromeItem, thumbItem], [], Recycle, Recycle, false);
        CleanupPlan finalPlan = builder.ApplyConfirmedPolicyToFrozenPlan(plan, env, [chromeItem, thumbItem], [], DeletionMode.PermanentDelete, Recycle, false, true);

        Dictionary<string, PlannedFileEntry> byPath = finalPlan.Items
            .SelectMany(i => i.ExpandedFiles)
            .ToDictionary(f => f.CanonicalPath, StringComparer.OrdinalIgnoreCase);

        foreach (string p in shouldStayRecycle)
        {
            Assert.Equal(DeletionMode.MoveToRecycleBin, byPath[p].EffectiveMode);
            Assert.False(byPath[p].IsVerifiedRebuildableCache);
        }

        foreach (string p in shouldQualifyPermanent)
        {
            Assert.Equal(DeletionMode.PermanentDelete, byPath[p].EffectiveMode);
            Assert.True(byPath[p].IsVerifiedRebuildableCache);
        }

        Assert.Equal(DeletionMode.PermanentDelete, byPath[thumbOk].EffectiveMode);
        Assert.Equal(DeletionMode.MoveToRecycleBin, byPath[thumbBad].EffectiveMode);
    }

    [Theory]
    [InlineData(SpecialHandlerKind.DeliveryOptimization)]
    [InlineData(SpecialHandlerKind.RecycleBin)]
    [InlineData(SpecialHandlerKind.DismComponentStore)]
    [InlineData(SpecialHandlerKind.VssShadowStorage)]
    public async Task UnfilterableMaintenance_BlocksWithZeroCommandsWhenIntersectingExcludedPath(SpecialHandlerKind handler)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string target = handler switch
        {
            SpecialHandlerKind.DeliveryOptimization => fx.EnsureDir(Path.Combine(fx.WindowsRoot, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization")),
            SpecialHandlerKind.RecycleBin => fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "$RECYCLE.BIN")),
            SpecialHandlerKind.DismComponentStore => fx.EnsureDir(Path.Combine(fx.WindowsRoot, "WinSxS")),
            _ => fx.SystemDriveRoot
        };
        string excludedChild = fx.EnsureDir(Path.Combine(target, "keep_child"));
        string ruleId = handler switch
        {
            SpecialHandlerKind.DeliveryOptimization => CleanupRuleCatalog.DeliveryOptimizationRuleId,
            SpecialHandlerKind.RecycleBin => CleanupRuleCatalog.RecycleBinRuleId,
            SpecialHandlerKind.DismComponentStore => CleanupRuleCatalog.DismComponentStoreRuleId,
            _ => CleanupRuleCatalog.VssShadowStorageRuleId
        };

        var item = new ScanCandidateItem(handler.ToString(), TargetOrigin.CatalogRule, TargetKind.SpecialHandler, handler,
            RiskTier.L2_SystemOrConfirm, "Maintenance", handler.ToString(), target, null, 4096,
            false, true, true, true, false, "Rule", "Confirm", ruleId);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true, includeDism: true) with { ExcludedPaths = [excludedChild] };
        CleanupPlan blockedPlan = new CleanupPlanBuilder().BuildPlan(env, [item], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        PlannedItemSummary summary = Assert.Single(blockedPlan.Items);
        Assert.Equal(PlannedItemDisposition.Blocked, summary.Disposition);
        Assert.Contains(summary.PrunedProtectedPaths, s => s.Contains(excludedChild, StringComparison.OrdinalIgnoreCase));

        var cmd = new MockCommandRunner();
        var exec = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd, new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit_" + handler), ApprovedPlan: blockedPlan));
        Assert.Empty(cmd.Invocations);
        Assert.Equal("Blocked", Assert.Single(audit.Items).Status);

        // Also test executor's independent guard when given a pre-built plan before the exclusion was added!
        ScanEnvironmentContext envNoEx = env with { ExcludedPaths = [] };
        CleanupPlan planBeforeEx = new CleanupPlanBuilder().BuildPlan(envNoEx, [item], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        var cmd2 = new MockCommandRunner();
        var exec2 = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd2, new SpecialCleanupHandlers(cmd2, (_, _) => false, TimeSpan.Zero));
        CleanupAuditReport audit2 = await exec2.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit2_" + handler), ApprovedPlan: planBeforeEx));
        Assert.Empty(cmd2.Invocations);
        Assert.Equal("Blocked", Assert.Single(audit2.Items).Status);
    }

    [Fact]
    public async Task DeliveryOptimization_WithoutExclusionConflict_StillExecutesLegally()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string target = fx.EnsureDir(Path.Combine(fx.WindowsRoot, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization"));
        fx.CreateFile(Path.Combine(target, "do.bin"), 4096);
        var item = new ScanCandidateItem("do", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.DeliveryOptimization,
            RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "DO", target, null, 4096,
            false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.DeliveryOptimizationRuleId);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true);
        CleanupPlan plan = new CleanupPlanBuilder().BuildPlan(env, [item], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        var cmd = new MockCommandRunner();
        var exec = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd, new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit_ok"), ApprovedPlan: plan));
        Assert.Single(cmd.Invocations);
        Assert.Equal("Cleaned", Assert.Single(audit.Items).Status);
    }
}

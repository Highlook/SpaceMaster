using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class SafetyRegressionP0P1Tests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Fact]
    public async Task P0_01_DriveSwitch_SessionCancellation_AndVolumeSwap_RejectStalePlan()
    {
        string tempDir = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Temp");
        string oldFile = _fx.CreateStaleDeadFile(Path.Combine(tempDir, "old.tmp"), ageDays: 10, sizeBytes: 4096);

        var volC = new VolumeIdentity(_fx.SystemDriveRoot, "C", "{GUID-C}", "1111AAAA", "OS", "NTFS", true);
        var volD = new VolumeIdentity(_fx.SecondaryDriveRoot, "D", "{GUID-D}", "2222BBBB", "Data", "NTFS", true);
        var volDSwapped = new VolumeIdentity(_fx.SecondaryDriveRoot, "D", "{GUID-USB-NEW}", "9999ZZZZ", "USB2", "exFAT", true);

        var sessionC = new ScanSessionInfo("sess-c", 1, volC, _fx.SystemDriveRoot, "Deep", 1, "2.0", DateTime.UtcNow, true);
        var candidate = new ScanCandidateItem(
            "t1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "Temp", "Temp", tempDir, null, 4096,
            true, false, true, false, false, "Rule", "Ready", CleanupRuleCatalog.UserTempRuleId);

        var envC = _fx.CreateEnvironment(targetDriveRoot: _fx.SystemDriveRoot) with { VolumeId = volC.CompositeId };
        var planBuilder = new CleanupPlanBuilder(new PathGuard());

        // Case 1: Switched from C to D
        CleanupPlan planSwitched = planBuilder.BuildPlan(
            envC, [candidate], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: false, session: sessionC,
            activeTargetDriveRoot: _fx.SecondaryDriveRoot, activeVolumeId: volD.CompositeId);

        Assert.False(planSwitched.IsValid);
        Assert.Equal("SessionOrDriveMismatch", planSwitched.RejectionCode);

        var recycleMock = new MockRecycleBinService();
        var executor = new CleanupExecutor(new PathGuard(), recycleMock, new MockCommandRunner());
        CleanupAuditReport execSwitched = await executor.ExecuteAsync(new CleanupExecutionRequest(
            envC, [candidate], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, false, IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "P001_1"),
            Session: sessionC, ActiveTargetDriveRoot: _fx.SecondaryDriveRoot, ActiveVolumeId: volD.CompositeId));

        Assert.Equal(0, execSwitched.TotalDeletedFiles);
        Assert.Empty(recycleMock.Requests);
        Assert.True(File.Exists(oldFile));
        Assert.All(execSwitched.Items, i => Assert.Equal("BlockedDriveMismatch", i.Status));

        // Case 2: Same drive letter, swapped removable volume serial/GUID
        var sessionD = new ScanSessionInfo("sess-d", 2, volD, _fx.SecondaryDriveRoot, "Deep", 1, "2.0", DateTime.UtcNow, true);
        var envD = _fx.CreateEnvironment(targetDriveRoot: _fx.SecondaryDriveRoot) with { VolumeId = volD.CompositeId };
        CleanupPlan planVolSwap = planBuilder.BuildPlan(
            envD, [candidate with { TargetPath = Path.Combine(_fx.SecondaryDriveRoot, "cache") }], [],
            DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, session: sessionD, activeTargetDriveRoot: _fx.SecondaryDriveRoot, activeVolumeId: volDSwapped.CompositeId);

        Assert.False(planVolSwap.IsValid);
        Assert.Equal("VolumeIdentityMismatch", planVolSwap.RejectionCode);

        // Case 3: Selection store invalidation on cancel / drive switch clears all selected state
        var store = new UnifiedSelectionStore();
        store.BindSession(sessionC, [candidate]);
        Assert.Single(store.GetUniqueSelectedCandidates([candidate]));
        store.Invalidate("ScanCancelled");
        Assert.Empty(store.GetUniqueSelectedCandidates([candidate]));
        Assert.Null(store.ActiveSession);
    }

    [Fact]
    public void P0_02_ParentDirectoryExpansion_PrunesProtectedWeChatSubtree_ZeroProtectedFilesQueued()
    {
        // Build a synthetic parent directory containing both a normal file and a nested WeChat Files protected child
        string parentDir = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "Backup600M"));
        string safeFile = _fx.CreateFile(Path.Combine(parentDir, "ordinary.dat"), 2048);
        string wechatChild = _fx.CreateFile(Path.Combine(parentDir, "WeChat Files", "wxid_abc", "chat.dat"), 4096);
        string personalRoot = Path.Combine(parentDir, "WeChat Files");

        ScanEnvironmentContext env = _fx.CreateEnvironment(
            targetDriveRoot: _fx.SystemDriveRoot,
            personalProtectedRoots: [.. _fx.BuildDefaultPersonalRoots(), personalRoot]);

        var parentCandidate = new ScanCandidateItem(
            "parent-1", TargetOrigin.ManualHeuristicCandidate, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "LargeSuspiciousItem", "Backup600M", parentDir, null, 600L * 1024 * 1024,
            false, true, true, false, false, "Mock", "Manual");

        // FileManifestExpander must prune WeChat Files immediately
        FileManifestExpansionResult expansion = FileManifestExpander.ExpandAuthorizedFiles(
            parentCandidate, parentDir, DeletionMode.MoveToRecycleBin, catalogRule: null,
            new PathGuard(), [], env, DateTime.UtcNow);

        Assert.DoesNotContain(expansion.Files, f => f.CanonicalPath.Contains("WeChat Files", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(expansion.Files, f => string.Equals(f.CanonicalPath, safeFile, StringComparison.OrdinalIgnoreCase));
        Assert.NotEmpty(expansion.PrunedProtectedPaths);
        Assert.True(File.Exists(wechatChild));

        // CleanupPlanBuilder must also reject parent directory via PathGuard because it intersects protected subtree
        var plan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [parentCandidate], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true);

        Assert.Equal(1, plan.BlockedCount);
        Assert.Equal(0L, plan.ExecutableUniqueBytes);
        Assert.DoesNotContain(plan.Items.SelectMany(i => i.ExpandedFiles),
            f => f.CanonicalPath.Contains("WeChat Files", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task P0_03_DuplicateRetainedCopy_CannotBeSelectedAcrossTabs_AndUniqueSizeIsNotDoubleCounted()
    {
        const int twelveMiB = 12 * 1024 * 1024;
        string scratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "DupRetain"));
        (string alpha, string beta) = _fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "alpha.log"),
            Path.Combine(scratch, "beta.log"),
            sizeBytes: twelveMiB);
        DateTime oldUtc = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(alpha, oldUtc);
        File.SetLastWriteTimeUtc(beta, oldUtc);

        var dupGroup = new DuplicateGroup(
            Sha256: "ABCDEF0123456789ABCDEF0123456789",
            FileSizeBytes: twelveMiB,
            WastedBytes: twelveMiB,
            Files:
            [
                new DuplicateFileEntry(alpha, twelveMiB, oldUtc, false),
                new DuplicateFileEntry(beta, twelveMiB, oldUtc, false)
            ]);

        var candDupBeta = new ScanCandidateItem(
            "dup:beta", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "beta.log", beta, null, twelveMiB,
            false, true, true, false, false, "dup", "Manual", DuplicateGroupId: dupGroup.Sha256);
        var candDeadAlpha = new ScanCandidateItem(
            "dead:alpha", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DeadFile", "alpha.log", alpha, null, twelveMiB,
            false, true, true, false, false, "dead", "Manual");
        var candDeadBeta = new ScanCandidateItem(
            "dead:beta", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DeadFile", "beta.log", beta, null, twelveMiB,
            false, true, true, false, false, "dead", "Manual");

        var all = new[] { candDupBeta, candDeadAlpha, candDeadBeta };
        var vol = new VolumeIdentity(_fx.SystemDriveRoot, "C", "{G}", "1234", "OS", "NTFS", true);
        var session = new ScanSessionInfo("s1", 1, vol, _fx.SystemDriveRoot, "Deep", 1, "2.0", DateTime.UtcNow, true);

        var store = new UnifiedSelectionStore();
        store.BindSession(session, all, [dupGroup]);

        Assert.True(store.TrySetSelected(candDupBeta, true, out _));
        // Selecting retained copy alpha from DeadFile view MUST be rejected
        Assert.False(store.TrySetSelected(candDeadAlpha, true, out string? blockReason));
        Assert.Equal("RetainedDuplicateCopy", blockReason);
        // Selecting beta again from DeadFile view maps to SAME entity (no double count!)
        Assert.True(store.TrySetSelected(candDeadBeta, true, out _));

        UnifiedSelectionSummary summary = store.ComputeSummary(all);
        Assert.Equal(1, summary.SelectedCandidateCount);
        Assert.Equal(twelveMiB, summary.UniqueLogicalBytes);

        // Even if someone bypassed UI and passed both alpha and beta directly to CleanupPlanBuilder, one MUST be blocked
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        CleanupPlan plan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [candDupBeta, candDeadAlpha, candDeadBeta], [],
            DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true, session: session, duplicateGroups: [dupGroup]);

        Assert.Equal(twelveMiB, plan.ExecutableUniqueBytes);
        Assert.Equal(1, plan.BlockedCount);

        // Executor also skips if retained copy disappeared before execution
        CleanupPlan betaPlan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [candDupBeta], [],
            DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true, session: session, duplicateGroups: [dupGroup]);
        File.Delete(alpha);
        var recycleMock = new MockRecycleBinService();
        var executor = new CleanupExecutor(new PathGuard(), recycleMock, new MockCommandRunner());
        CleanupAuditReport report = await executor.ExecuteAsync(new CleanupExecutionRequest(
            env, [candDupBeta], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, true, IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "P003"),
            Session: session, ApprovedPlan: betaPlan, DuplicateGroups: [dupGroup]));

        Assert.Equal(0, report.TotalDeletedFiles);
        Assert.Empty(recycleMock.Requests);
        Assert.Equal("SkippedRetainedCopyMissing", report.Items[0].Status);
        Assert.True(File.Exists(beta));
    }

    [Fact]
    public async Task P0_04_MixedMoveToRecycleBin_AndEmptyRecycleBin_IsRejectedByPlanAndExecutor()
    {
        string scratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "MixedConflict"));
        string dupFile = _fx.CreateFile(Path.Combine(scratch, "dup.bin"), 4096);
        string rbPath = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "$RECYCLE.BIN"));

        var dupItem = new ScanCandidateItem(
            "dup1", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "dup.bin", dupFile, null, 4096,
            false, true, true, false, false, "dup", "Manual");
        var emptyRbItem = new ScanCandidateItem(
            "rb1", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.RecycleBin,
            RiskTier.L2_SystemOrConfirm, "RecycleBin", "Empty Recycle Bin", rbPath, null, 8192,
            false, true, true, false, false, "rb", "Confirm", CleanupRuleCatalog.RecycleBinRuleId);

        ScanEnvironmentContext env = _fx.CreateEnvironment();

        CleanupPlan plan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [dupItem, emptyRbItem], [],
            DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true);

        Assert.False(plan.IsValid);
        Assert.True(plan.HasRecycleAndEmptyConflict);
        Assert.Equal("RecycleAndEmptyConflict", plan.RejectionCode);

        var cmdMock = new MockCommandRunner();
        var recycleMock = new MockRecycleBinService();
        var executor = new CleanupExecutor(new PathGuard(), recycleMock, cmdMock);

        CleanupAuditReport report = await executor.ExecuteAsync(new CleanupExecutionRequest(
            env, [dupItem, emptyRbItem], [],
            DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, true, IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "P004")));

        Assert.Equal(0, report.TotalDeletedFiles);
        Assert.Empty(recycleMock.Requests);
        Assert.Empty(cmdMock.Invocations);
        Assert.All(report.Items, r => Assert.Equal("BlockedConflict", r.Status));
        Assert.True(File.Exists(dupFile));
    }

    [Fact]
    public async Task P1_05_UnconfirmedPreview_ReportsZeroExecutableBytes_WithAllReasons()
    {
        string scratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "Unconfirmed"));
        string f1 = _fx.CreateFile(Path.Combine(scratch, "a.bin"), 1024);
        string f2 = _fx.CreateFile(Path.Combine(scratch, "b.bin"), 2048);
        string f3 = _fx.CreateFile(Path.Combine(scratch, "c.bin"), 4096);
        string rb = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "$RECYCLE.BIN"));

        var items = new[]
        {
            new ScanCandidateItem("i1", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
                RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "a.bin", f1, null, 1024, false, true, true, false, false, "dup", "Manual"),
            new ScanCandidateItem("i2", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
                RiskTier.L2_SystemOrConfirm, "DeadFile", "b.bin", f2, null, 2048, false, true, true, false, false, "dead", "Manual"),
            new ScanCandidateItem("i3", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
                RiskTier.L2_SystemOrConfirm, "DeadFile", "c.bin", f3, null, 4096, false, true, true, false, false, "dead", "Manual"),
            new ScanCandidateItem("i4", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.RecycleBin,
                RiskTier.L2_SystemOrConfirm, "RecycleBin", "RecycleBin", rb, null, 8192, false, true, true, false, false, "rb", "Manual", CleanupRuleCatalog.RecycleBinRuleId)
        };

        ScanEnvironmentContext env = _fx.CreateEnvironment();
        CleanupPlan plan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, items, [], DeletionMode.PermanentDelete, DeletionMode.PermanentDelete, explicitHighRiskConfirmed: false);

        Assert.Equal(0L, plan.ExecutableUniqueBytes);
        Assert.Equal(4, plan.PendingConfirmationCount);
        Assert.Equal(15360L, plan.RawSelectedUniqueBytes);

        var executor = new CleanupExecutor(new PathGuard(), new MockRecycleBinService(), new MockCommandRunner());
        CleanupAuditReport dry = await executor.ExecuteAsync(new CleanupExecutionRequest(
            env, items, [], DeletionMode.PermanentDelete, DeletionMode.PermanentDelete,
            false, ExplicitHighRiskConfirmed: false, IsDryRun: true,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "P105")));

        Assert.Equal(0L, dry.EstimatedReclaimBytes);
        Assert.Equal(4, dry.TotalBlockedItems);
        Assert.Equal(15360L, dry.RawSelectedBytes);
    }

    [Fact]
    public async Task P1_06_RecentTempFile_ExcludedByRetention_AndPostScanModifiedFileSkipped()
    {
        string tempDir = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Temp");
        string brandNew = _fx.CreateFile(Path.Combine(tempDir, "fresh_8k.tmp"), 8192);
        string oldTmp = _fx.CreateStaleDeadFile(Path.Combine(tempDir, "old_10d.tmp"), ageDays: 10, sizeBytes: 4096);

        var tempCandidate = new ScanCandidateItem(
            "temp-rule", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "Temp", "User Temp", tempDir, null, 12288,
            true, false, true, false, false, "Rule", "Ready", CleanupRuleCatalog.UserTempRuleId,
            MinimumRetentionDays: 7);

        ScanEnvironmentContext env = _fx.CreateEnvironment();
        CleanupPlan plan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [tempCandidate], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: false);

        Assert.Equal(1, plan.Items[0].FileCount);
        Assert.Equal(4096L, plan.ExecutableUniqueBytes);
        Assert.True(plan.TotalSkippedRecentFiles >= 1);
        Assert.DoesNotContain(plan.Items[0].ExpandedFiles, f => string.Equals(f.CanonicalPath, brandNew, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(plan.Items[0].ExpandedFiles, f => string.Equals(f.CanonicalPath, oldTmp, StringComparison.OrdinalIgnoreCase));

        // Modify the old file after planning -> executor MUST skip it
        File.WriteAllBytes(oldTmp, new byte[4096 + 100]);
        var recycleMock = new MockRecycleBinService();
        var executor = new CleanupExecutor(new PathGuard(), recycleMock, new MockCommandRunner());
        CleanupAuditReport report = await executor.ExecuteAsync(new CleanupExecutionRequest(
            env, [tempCandidate], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, false, IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "P106"),
            ApprovedPlan: plan));

        Assert.Equal(0, report.TotalDeletedFiles);
        Assert.True(File.Exists(brandNew));
        Assert.True(File.Exists(oldTmp));
        Assert.Empty(recycleMock.Requests);
    }

    [Fact]
    public async Task P1_08_CancelMidRun_WritesPartialAuditReportWithNotStartedItems()
    {
        string chromeCache = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string edgeCache = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default", "Cache");
        _fx.CreateFile(Path.Combine(chromeCache, "a.bin"), 1024);
        _fx.CreateFile(Path.Combine(edgeCache, "b.bin"), 1024);

        var items = new[]
        {
            new ScanCandidateItem("c1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome", chromeCache, null, 1024,
                true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache"),
            new ScanCandidateItem("c2", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                RiskTier.L1_SafeCleanup, "BrowserCache", "Edge", edgeCache, null, 1024,
                true, false, true, false, false, "Rule", "Ready", "browser-edge-cache")
        };

        string auditDir = Path.Combine(_fx.RootTempDir, "P108_Audit");
        using var cts = new CancellationTokenSource();
        var progress = new Progress<CleanupProgressUpdate>(u =>
        {
            if (u.CompletedItems >= 1)
            {
                cts.Cancel();
            }
        });

        // Use synchronous progress wrapper so cancel fires deterministically before item 2 starts
        var syncProgress = new SyncProgress(u =>
        {
            if (u.CompletedItems >= 1)
            {
                cts.Cancel();
            }
        });

        var env = _fx.CreateEnvironment();
        var builder = new CleanupPlanBuilder(new PathGuard());
        var preview = builder.BuildPlan(env, items, [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: false);
        var approved = builder.ApplyConfirmedPolicyToFrozenPlan(preview, env, items, [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: false, permanentVerifiedRebuildableOnly: false);

        var executor = new CleanupExecutor(new PathGuard(), new MockRecycleBinService(), new MockCommandRunner());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => executor.ExecuteAsync(
            new CleanupExecutionRequest(
                env, items, [],
                DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
                false, false, IsDryRun: false, AuditOutputDirectory: auditDir,
                ApprovedPlan: approved),
            syncProgress,
            cts.Token));

        Assert.NotNull(executor.LastAuditReport);
        Assert.True(executor.LastAuditReport!.WasCancelled);
        Assert.True(File.Exists(executor.LastAuditReport.JsonReportPath!));
        Assert.True(File.Exists(executor.LastAuditReport.MarkdownReportPath!));
        Assert.Contains(executor.LastAuditReport.Items, i => i.ItemId == "c1" && i.Status == "Recycled");
        Assert.Contains(executor.LastAuditReport.Items, i => i.ItemId == "c2" && i.Status == "NotStarted");
        Assert.Equal(1, executor.LastAuditReport.TotalNotStartedItems);
    }

    [Fact]
    public async Task T08_PostPlanNewFile_ReplacedFile_AndLongPathNoFallback_AreSafelySkippedOrUntouched()
    {
        string chromeCache = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string plannedFile = _fx.CreateFile(Path.Combine(chromeCache, "planned.bin"), 2048);
        string longFile = _fx.CreateLongPathFile(chromeCache, "long_no_fallback.bin", targetTotalLength: 285, sizeBytes: 1024);

        var cand = new ScanCandidateItem(
            "cache-t08", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", chromeCache, null, 3072,
            true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");

        ScanEnvironmentContext env = _fx.CreateEnvironment();
        CleanupPlan plan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [cand], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: false);

        // Add a brand-new file AFTER planning (MUST NOT be touched!)
        string addedAfterPlan = _fx.CreateFile(Path.Combine(chromeCache, "added_after_plan.bin"), 512);
        // Replace plannedFile with different size (MUST be skipped!)
        File.WriteAllBytes(plannedFile, new byte[4096]);

        var recycleMock = new MockRecycleBinService();
        var executor = new CleanupExecutor(new PathGuard(), recycleMock, new MockCommandRunner());
        CleanupAuditReport report = await executor.ExecuteAsync(new CleanupExecutionRequest(
            env, [cand], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths: false, ExplicitHighRiskConfirmed: false, IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "T08_Audit"), ApprovedPlan: plan));

        Assert.Equal(0, report.TotalDeletedFiles);
        Assert.Empty(recycleMock.Requests);
        Assert.True(File.Exists(addedAfterPlan));
        Assert.True(File.Exists(plannedFile));
        Assert.True(File.Exists(ProtectedPathCatalog.ToLongIoPath(longFile)));
    }

    [Fact]
    public async Task T11_MixedRecyclePermanentBlockedAndElevation_ReportsSeparateAccurateCounters()
    {
        string chromeCache = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string edgeCache = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default", "Cache");
        string winTemp = Path.Combine(_fx.WindowsRoot, "Temp");
        string sys32 = Path.Combine(_fx.WindowsRoot, "System32");

        _fx.CreateFile(Path.Combine(chromeCache, "f_000001"), 100 * 1024);
        _fx.CreateFile(Path.Combine(edgeCache, "rec.bin"), 500 * 1024);
        _fx.CreateStaleDeadFile(Path.Combine(winTemp, "admin.tmp"), ageDays: 10, sizeBytes: 50 * 1024);

        var permItem = new ScanCandidateItem(
            "perm", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome", chromeCache, null, 100 * 1024,
            true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var recycleItem = new ScanCandidateItem(
            "rec", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "BrowserCache", "Edge", edgeCache, null, 500 * 1024,
            false, false, true, false, false, "Rule", "Ready", "browser-edge-cache");
        var elevItem = new ScanCandidateItem(
            "elev", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "Temp", "WinTemp", winTemp, null, 50 * 1024,
            true, false, true, RequiresElevation: true, false, "Rule", "Admin", CleanupRuleCatalog.WindowsTempRuleId);
        var blockedItem = new ScanCandidateItem(
            "blk", TargetOrigin.ManualHeuristicCandidate, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L3_Forbidden, "System", "System32", sys32, null, 999 * 1024,
            false, false, false, false, false, "System", "Blocked");

        ScanEnvironmentContext env = _fx.CreateEnvironment(isElevated: false);
        var builder = new CleanupPlanBuilder(new PathGuard());
        var preview = builder.BuildPlan(env, [permItem, recycleItem, elevItem, blockedItem], [],
            DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: false);
        var approved = builder.ApplyConfirmedPolicyToFrozenPlan(preview, env, [permItem, recycleItem, elevItem, blockedItem], [],
            DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: false, permanentVerifiedRebuildableOnly: false);
        var recycleMock = new MockRecycleBinService();
        var executor = new CleanupExecutor(new PathGuard(), recycleMock, new MockCommandRunner());

        CleanupAuditReport report = await executor.ExecuteAsync(new CleanupExecutionRequest(
            env, [permItem, recycleItem, elevItem, blockedItem], [],
            L1DeletionMode: DeletionMode.PermanentDelete,
            L2DeletionMode: DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths: false,
            ExplicitHighRiskConfirmed: false,
            IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "T11_Audit"),
            ApprovedPlan: approved));

        Assert.Equal(100L * 1024, report.ActualPermanentDeletedBytes);
        Assert.Equal(500L * 1024, report.ActualRecycledBytes);
        Assert.Equal(1, report.TotalBlockedItems);
        Assert.Equal(1, report.TotalSkippedItems);
        // Executable estimate MUST exclude blocked (999 KiB) and elevation-required (50 KiB)
        Assert.Equal(600L * 1024, report.EstimatedReclaimBytes);
    }

    private sealed class SyncProgress(Action<CleanupProgressUpdate> callback) : IProgress<CleanupProgressUpdate>
    {
        public void Report(CleanupProgressUpdate value) => callback(value);
    }
}

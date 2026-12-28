using System.IO;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class RetentionAndPlanRegressionTests
{
    [Fact]
    public async Task ReverseSelectionOrder_MultiEntry_NeverIncludesRetainedAndDeduplicatesCopy()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string root = fx.SystemDriveRoot;
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string outside = fx.EnsureDir(Path.Combine(root, "Scratch", "ReverseOrder"));
        const int size = 12 * 1024 * 1024;
        (string alpha, string beta) = fx.CreateDuplicateLargeFiles(
            Path.Combine(cache, "alpha.log"), Path.Combine(outside, "beta.log"), sizeBytes: size);
        DateTime oldUtc = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(alpha, oldUtc);
        File.SetLastWriteTimeUtc(beta, oldUtc.AddDays(1));

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeSpaceSniffer: false, includeDuplicates: true, includeDeadFiles: true, includeDism: false);
        var scan = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));
        ScanReport report = await scan.ScanAsync(env);
        env = env with { VolumeId = report.Session!.Volume.CompositeId };

        var bin = new MockRecycleBinService((paths, _) => new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));
        var exec = new CleanupExecutor(new PathGuard(), bin, new MockCommandRunner());
        var vm = new MainViewModel(cleanupExecutor: exec, spaceSnifferRunner: new MockSpaceSnifferRunner(), autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit"));
        vm.SelectedDrive = new DriveOption { DriveRoot = root, DriveLetter = "C", VolumeLabel = "OS", DriveTypeName = "Fixed", TotalBytes = 10000, FreeBytes = 5000, VolumeId = env.VolumeId!, IsSystemDrive = true };
        vm.LoadReportForTest(report, env);
        vm.DeselectAll();

        // Reverse selection order: select beta (duplicate row + dead file exists) FIRST, then parent Chrome Cache containing alpha
        DuplicateRowViewModel betaRow = vm.DuplicateEntries.Single(d => d.Entry.FullPath == beta);
        betaRow.IsSelected = true;
        CandidateRowViewModel cacheRow = vm.CleanupCandidates.First(c => c.Item.TargetPath == cache);
        cacheRow.IsSelected = true;
        DeadFileRowViewModel? betaDeadRow = vm.DeadFileEntries.FirstOrDefault(d => d.Candidate.FullPath == beta);
        if (betaDeadRow != null)
        {
            Assert.True(betaDeadRow.IsSelected);
        }

        vm.ConfirmCleanupCallback = m =>
        {
            Assert.DoesNotContain(m.Plan!.Items.SelectMany(i => i.ExpandedFiles), f => string.Equals(f.CanonicalPath, alpha, StringComparison.OrdinalIgnoreCase));
            Assert.Single(m.Plan.Items.SelectMany(i => i.ExpandedFiles), f => string.Equals(f.CanonicalPath, beta, StringComparison.OrdinalIgnoreCase));
            if (m.IsReadOnlyReview) m.ProceedsToExecution = true;
            else m.ExplicitHighRiskConfirmed = true;
            return m;
        };

        await vm.OpenReadOnlyPlanReviewAsync();
        string[] queued = bin.Requests.SelectMany(r => r).ToArray();
        Assert.DoesNotContain(alpha, queued, StringComparer.OrdinalIgnoreCase);
        Assert.Single(queued, p => string.Equals(p, beta, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task ParentDirMixedWithSafeCache_PrunesRetainedAndProcessesSafeCache()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string root = fx.SystemDriveRoot;
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string outside = fx.EnsureDir(Path.Combine(root, "Scratch", "MixedParent"));
        const int size = 12 * 1024 * 1024;
        (string alpha, string beta) = fx.CreateDuplicateLargeFiles(
            Path.Combine(cache, "alpha.log"), Path.Combine(outside, "beta.log"), sizeBytes: size);
        string safeCache = fx.CreateFile(Path.Combine(cache, "safe_cache.tmp"), 64 * 1024);
        DateTime oldUtc = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(alpha, oldUtc);
        File.SetLastWriteTimeUtc(beta, oldUtc.AddDays(1));
        File.SetLastWriteTimeUtc(safeCache, oldUtc);

        string sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(alpha)));
        var vol = new VolumeIdentity(root, "C", "{G-C}", "1111", "OS", "NTFS", true);
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false) with { VolumeId = vol.CompositeId };
        var group = new DuplicateGroup(sha, size, size, [
            new DuplicateFileEntry(alpha, size, oldUtc, false),
            new DuplicateFileEntry(beta, size, oldUtc.AddDays(1), false)
        ]);
        var cacheItem = new ScanCandidateItem("cache", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cache, null, size + 64 * 1024, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var report = new ScanReport(DateTime.UtcNow, root, 100000000, 50000000, false, false, [], null, [cacheItem], [], [], [], [], null, [group], [], [], [],
            Session: new ScanSessionInfo("s1", 1, vol, root, "Deep", 1, "2.2.0", DateTime.UtcNow, false));

        var bin = new MockRecycleBinService((paths, _) => new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));
        var exec = new CleanupExecutor(new PathGuard(), bin, new MockCommandRunner());
        var vm = new MainViewModel(cleanupExecutor: exec, spaceSnifferRunner: new MockSpaceSnifferRunner(), autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit"));
        vm.SelectedDrive = new DriveOption { DriveRoot = root, DriveLetter = "C", VolumeLabel = "OS", DriveTypeName = "Fixed", TotalBytes = 10000, FreeBytes = 5000, VolumeId = vol.CompositeId, IsSystemDrive = true };
        vm.LoadReportForTest(report, env);

        vm.ConfirmCleanupCallback = m =>
        {
            if (m.IsReadOnlyReview) m.ProceedsToExecution = true;
            return m;
        };

        await vm.OpenReadOnlyPlanReviewAsync();
        string[] queued = bin.Requests.SelectMany(r => r).ToArray();
        Assert.DoesNotContain(alpha, queued, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(safeCache, queued, StringComparer.OrdinalIgnoreCase);
        Assert.Single(queued);
    }

    [Fact]
    public async Task ThreeCopiesFreshFiles_SwitchRetainedToC_MaterializesA_AndPausesAllIfCTampered()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string root = fx.SystemDriveRoot;
        string scratch = fx.EnsureDir(Path.Combine(root, "Scratch", "ThreeCopies"));
        const int size = 12 * 1024 * 1024;
        byte[] payload = new byte[size];
        RandomNumberGenerator.Fill(payload);
        string a = Path.Combine(scratch, "copyA.bin");
        string b = Path.Combine(scratch, "copyB.bin");
        string c = Path.Combine(scratch, "copyC.bin");
        DateTime freshUtc = DateTime.UtcNow.AddDays(-5);
        foreach (string p in new[] { a, b, c })
        {
            File.WriteAllBytes(p, payload);
            File.SetLastWriteTimeUtc(p, freshUtc);
        }

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeSpaceSniffer: false, includeDuplicates: true, includeDeadFiles: false, includeDism: false);
        var scan = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));
        ScanReport report = await scan.ScanAsync(env);
        env = env with { VolumeId = report.Session!.Volume.CompositeId };

        // Case 1: default retain A -> allow selecting B and C together
        var bin1 = new MockRecycleBinService((paths, _) => new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));
        var vm1 = new MainViewModel(cleanupExecutor: new CleanupExecutor(new PathGuard(), bin1, new MockCommandRunner()),
            spaceSnifferRunner: new MockSpaceSnifferRunner(), autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit1"));
        vm1.SelectedDrive = new DriveOption { DriveRoot = root, DriveLetter = "C", VolumeLabel = "OS", DriveTypeName = "Fixed", TotalBytes = 10000, FreeBytes = 5000, VolumeId = env.VolumeId!, IsSystemDrive = true };
        vm1.LoadReportForTest(report, env);
        vm1.DuplicateEntries.Single(d => d.Entry.FullPath == b).IsSelected = true;
        vm1.DuplicateEntries.Single(d => d.Entry.FullPath == c).IsSelected = true;
        Assert.Equal(2, vm1.SelectedRows.Count);
        vm1.ConfirmCleanupCallback = m =>
        {
            if (m.IsReadOnlyReview) m.ProceedsToExecution = true;
            else m.ExplicitHighRiskConfirmed = true;
            return m;
        };
        await vm1.OpenReadOnlyPlanReviewAsync();
        string[] q1 = bin1.Requests.SelectMany(r => r).ToArray();
        Assert.DoesNotContain(a, q1, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(b, q1, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(c, q1, StringComparer.OrdinalIgnoreCase);

        // Case 2: switch retain to C -> A is dynamically materialized, A and B can be selected; tampering C pauses BOTH A and B
        var bin2 = new MockRecycleBinService((paths, _) => new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));
        var vm2 = new MainViewModel(cleanupExecutor: new CleanupExecutor(new PathGuard(), bin2, new MockCommandRunner()),
            spaceSnifferRunner: new MockSpaceSnifferRunner(), autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit2"));
        vm2.SelectedDrive = new DriveOption { DriveRoot = root, DriveLetter = "C", VolumeLabel = "OS", DriveTypeName = "Fixed", TotalBytes = 10000, FreeBytes = 5000, VolumeId = env.VolumeId!, IsSystemDrive = true };
        vm2.LoadReportForTest(report, env);
        vm2.SetRetainedDuplicateCopy(vm2.DuplicateEntries.Single(d => d.Entry.FullPath == c));
        DuplicateRowViewModel rowA = vm2.DuplicateEntries.Single(d => d.Entry.FullPath == a);
        DuplicateRowViewModel rowB = vm2.DuplicateEntries.Single(d => d.Entry.FullPath == b);
        Assert.True(rowA.CanSelect);
        rowA.IsSelected = true;
        rowB.IsSelected = true;
        Assert.Equal(2, vm2.SelectedRows.Count);

        vm2.ConfirmCleanupCallback = m =>
        {
            Assert.Equal(c, m.Plan!.RetainedDuplicates!.Values.Single().RetainedCanonicalPath, ignoreCase: true);
            if (m.IsReadOnlyReview) m.ProceedsToExecution = true;
            else
            {
                m.ExplicitHighRiskConfirmed = true;
                File.WriteAllText(c, "tampered");
            }
            return m;
        };
        await vm2.OpenReadOnlyPlanReviewAsync();
        Assert.Empty(bin2.Requests.SelectMany(r => r));
    }

    [Fact]
    public async Task HardLinkAliases_ProtectedFromParentDir_AndSinglePhysicalGroupPauses()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string root = fx.SystemDriveRoot;
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string outside = fx.EnsureDir(Path.Combine(root, "Scratch", "HardLinks"));
        const int size = 12 * 1024 * 1024;
        (string alpha, string beta) = fx.CreateDuplicateLargeFiles(
            Path.Combine(outside, "alpha.bin"), Path.Combine(outside, "beta.bin"), sizeBytes: size);
        string alphaAlias = fx.CreateFile(Path.Combine(cache, "alpha_link.bin"), size);
        File.WriteAllBytes(alphaAlias, File.ReadAllBytes(alpha));
        DateTime oldUtc = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(alpha, oldUtc);
        File.SetLastWriteTimeUtc(alphaAlias, oldUtc);
        File.SetLastWriteTimeUtc(beta, oldUtc);

        string sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(alpha)));
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);

        // Scenario A: alpha and alpha_link share PHY VOL:1, beta has PHY VOL:2
        var mapA = new Dictionary<string, (string Vol, string Idx)>(StringComparer.OrdinalIgnoreCase)
        {
            [alpha] = ("VOL", "1"),
            [alphaAlias] = ("VOL", "1"),
            [beta] = ("VOL", "2")
        };
        var metaA = new DictionaryFileMetadataProvider(mapA);
        var groupA = new DuplicateGroup(sha, size, size, [
            new DuplicateFileEntry(alpha, size, oldUtc, false, PhysicalFileId: "VOL:1", LinkCount: 2),
            new DuplicateFileEntry(alphaAlias, size, oldUtc, false, PhysicalFileId: "VOL:1", LinkCount: 2),
            new DuplicateFileEntry(beta, size, oldUtc, false, PhysicalFileId: "VOL:2", LinkCount: 1)
        ]);
        var cacheItem = new ScanCandidateItem("cache", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cache, null, size, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var betaItem = new ScanCandidateItem("beta", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "beta.bin", beta, null, size, false, true, true, false, false, "dup", "Manual", DuplicateGroupId: sha);

        CleanupPlan planA = new CleanupPlanBuilder(new PathGuard(), metaA).BuildPlan(
            env, [cacheItem, betaItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true, duplicateGroups: [groupA]);
        Assert.DoesNotContain(planA.Items.SelectMany(i => i.ExpandedFiles), f => string.Equals(f.CanonicalPath, alphaAlias, StringComparison.OrdinalIgnoreCase));
        Assert.Single(planA.Items.SelectMany(i => i.ExpandedFiles), f => string.Equals(f.CanonicalPath, beta, StringComparison.OrdinalIgnoreCase));

        // Scenario B: group has ONLY hard-link aliases of the same physical file -> whole group paused
        var mapB = new Dictionary<string, (string Vol, string Idx)>(StringComparer.OrdinalIgnoreCase)
        {
            [alpha] = ("VOL", "1"),
            [alphaAlias] = ("VOL", "1")
        };
        var metaB = new DictionaryFileMetadataProvider(mapB);
        var groupB = new DuplicateGroup(sha, size, 0, [
            new DuplicateFileEntry(alpha, size, oldUtc, false, PhysicalFileId: "VOL:1", LinkCount: 2),
            new DuplicateFileEntry(alphaAlias, size, oldUtc, false, PhysicalFileId: "VOL:1", LinkCount: 2)
        ]);
        var binB = new MockRecycleBinService();
        var execB = new CleanupExecutor(new PathGuard(), binB, new MockCommandRunner(), fileMetadataProvider: metaB);
        var planB = new CleanupPlanBuilder(new PathGuard(), metaB).BuildPlan(
            env, [cacheItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true, duplicateGroups: [groupB]);
        CleanupAuditReport auditB = await execB.ExecuteAsync(new CleanupExecutionRequest(
            env, [cacheItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, true, false, Path.Combine(fx.RootTempDir, "auditB"), ApprovedPlan: planB, DuplicateGroups: [groupB]));
        Assert.Empty(binB.Requests.SelectMany(r => r));
        Assert.Equal(0, auditB.TotalDeletedFiles);
    }

    [Fact]
    public async Task LockedUnreadableRetainedCopy_PausesWholeGroupWithClearReason()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string scratch = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "Scratch", "LockedRetained"));
        const int size = 12 * 1024 * 1024;
        (string alpha, string beta) = fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "alpha.bin"), Path.Combine(scratch, "beta.bin"), sizeBytes: size);
        string sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(alpha)));
        var group = new DuplicateGroup(sha, size, size, [
            new DuplicateFileEntry(alpha, size, File.GetLastWriteTimeUtc(alpha), false),
            new DuplicateFileEntry(beta, size, File.GetLastWriteTimeUtc(beta), false)
        ]);
        var betaItem = new ScanCandidateItem("beta", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "beta.bin", beta, null, size, false, true, true, false, false, "dup", "Manual", DuplicateGroupId: sha);

        using FileStream exclusiveLock = fx.LockFile(alpha);
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        CleanupPlan plan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [betaItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true, duplicateGroups: [group]);

        Assert.False(plan.RetainedDuplicates![sha].IsVerified);
        Assert.NotEmpty(plan.RetainedDuplicates[sha].VerificationError ?? string.Empty);
        Assert.Empty(plan.Items.SelectMany(i => i.ExpandedFiles));

        var bin = new MockRecycleBinService();
        var exec = new CleanupExecutor(new PathGuard(), bin, new MockCommandRunner());
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [betaItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan, DuplicateGroups: [group]));
        Assert.Empty(bin.Requests.SelectMany(r => r));
        Assert.Equal("SkippedRetainedCopyChanged", audit.Items[0].Status);
    }

    [Fact]
    public async Task MixedCleanup_PermanentVerifiedRebuildableOnly_IsolatesSafeCacheFromRetainedAndL2()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string root = fx.SystemDriveRoot;
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string outside = fx.EnsureDir(Path.Combine(root, "Scratch", "MixedPerm"));
        const int size = 12 * 1024 * 1024;
        (string alpha, string beta) = fx.CreateDuplicateLargeFiles(
            Path.Combine(cache, "alpha.log"), Path.Combine(outside, "beta.log"), sizeBytes: size);
        string safeCache = fx.CreateFile(Path.Combine(cache, "f_000001"), 32 * 1024);
        DateTime oldUtc = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(alpha, oldUtc);
        File.SetLastWriteTimeUtc(beta, oldUtc);
        File.SetLastWriteTimeUtc(safeCache, oldUtc);

        string sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(alpha)));
        var group = new DuplicateGroup(sha, size, size, [
            new DuplicateFileEntry(alpha, size, oldUtc, false),
            new DuplicateFileEntry(beta, size, oldUtc, false)
        ]);
        var cacheItem = new ScanCandidateItem("cache", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cache, null, size + 32 * 1024, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var betaItem = new ScanCandidateItem("beta", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "beta.log", beta, null, size, false, true, true, false, false, "dup", "Manual", DuplicateGroupId: sha);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        CleanupPlan basePlan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [cacheItem, betaItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: false, duplicateGroups: [group]);
        CleanupPlan plan = new CleanupPlanBuilder(new PathGuard()).ApplyConfirmedPolicyToFrozenPlan(
            basePlan, env, [cacheItem, betaItem], [], DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true, permanentVerifiedRebuildableOnly: true, duplicateGroups: [group]);

        var bin = new MockRecycleBinService((paths, _) => new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));
        var exec = new CleanupExecutor(new PathGuard(), bin, new MockCommandRunner());
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [cacheItem, betaItem], [], DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths: false, ExplicitHighRiskConfirmed: true, IsDryRun: false,
            AuditOutputDirectory: Path.Combine(fx.RootTempDir, "audit"),
            ApprovedPlan: plan, DuplicateGroups: [group], PermanentDeleteVerifiedRebuildableOnly: true));

        Assert.True(File.Exists(alpha));
        Assert.False(File.Exists(safeCache));
        string[] recycled = bin.Requests.SelectMany(r => r).ToArray();
        Assert.DoesNotContain(alpha, recycled, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(safeCache, recycled, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(beta, recycled, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(32 * 1024L, audit.ActualPermanentDeletedBytes);
        Assert.Equal(size, audit.ActualRecycledBytes);
    }

    [Fact]
    public async Task ExecutorRejectsSilentRetainedOverrideReplacement_AgainstFrozenPlan()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string scratch = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "Scratch", "NoSilentReplace"));
        const int size = 12 * 1024 * 1024;
        (string alpha, string beta) = fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "alpha.bin"), Path.Combine(scratch, "beta.bin"), sizeBytes: size);
        string sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(alpha)));
        var group = new DuplicateGroup(sha, size, size, [
            new DuplicateFileEntry(alpha, size, File.GetLastWriteTimeUtc(alpha), false),
            new DuplicateFileEntry(beta, size, File.GetLastWriteTimeUtc(beta), false)
        ]);
        var betaItem = new ScanCandidateItem("beta", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "beta.bin", beta, null, size, false, true, true, false, false, "dup", "Manual", DuplicateGroupId: sha);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        CleanupPlan frozenAlphaPlan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [betaItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true, duplicateGroups: [group]);

        var bin = new MockRecycleBinService();
        var exec = new CleanupExecutor(new PathGuard(), bin, new MockCommandRunner());
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [betaItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, true, false, Path.Combine(fx.RootTempDir, "audit"),
            ApprovedPlan: frozenAlphaPlan, DuplicateGroups: [group],
            RetainedCopyOverrides: new Dictionary<string, string> { [sha] = beta }));

        Assert.Empty(bin.Requests.SelectMany(r => r));
        Assert.Equal("BlockedRetainedPlanMismatch", audit.Items[0].Status);
    }

    [Fact]
    public void NonDeletableDuplicateRows_DisabledWithExplicitReason_NoPhantomSummaryCount()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string root = fx.SystemDriveRoot;
        string docsDir = Path.Combine(fx.PrimaryUserProfile, "Documents");
        string scratch = fx.EnsureDir(Path.Combine(root, "Scratch", "ReadOnlyDup"));
        const int size = 2 * 1024 * 1024;
        (string vhdx, string personal) = fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "disk.vhdx"), Path.Combine(docsDir, "disk_copy.vhdx"), sizeBytes: size);
        string sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(vhdx)));
        var vol = new VolumeIdentity(root, "C", "{G-C}", "1111", "OS", "NTFS", true);
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false) with { VolumeId = vol.CompositeId };
        var group = new DuplicateGroup(sha, size, size, [
            new DuplicateFileEntry(vhdx, size, File.GetLastWriteTimeUtc(vhdx), false),
            new DuplicateFileEntry(personal, size, File.GetLastWriteTimeUtc(personal), true)
        ]);
        var report = new ScanReport(DateTime.UtcNow, root, 100000000, 50000000, false, false, [], null, [], [], [], [], [], null, [group], [], [], [],
            Session: new ScanSessionInfo("s1", 1, vol, root, "Deep", 1, "2.2.0", DateTime.UtcNow, false));

        var vm = new MainViewModel(spaceSnifferRunner: new MockSpaceSnifferRunner(), autoRefreshDrives: false);
        vm.SelectedDrive = new DriveOption { DriveRoot = root, DriveLetter = "C", VolumeLabel = "OS", DriveTypeName = "Fixed", TotalBytes = 10000, FreeBytes = 5000, VolumeId = vol.CompositeId, IsSystemDrive = true };
        vm.LoadReportForTest(report, env);

        DuplicateRowViewModel rowVhdx = vm.DuplicateEntries.Single(d => d.Entry.FullPath == vhdx);
        DuplicateRowViewModel rowPersonal = vm.DuplicateEntries.Single(d => d.Entry.FullPath == personal);
        vm.SetRetainedDuplicateCopy(rowPersonal);

        Assert.False(rowVhdx.CanSelect);
        Assert.Contains("只读", rowVhdx.StatusBadge);
        rowVhdx.IsSelected = true;
        Assert.False(rowVhdx.IsSelected);
        Assert.Empty(vm.SelectedRows);
        Assert.Contains("已选 0 项", vm.SelectedSummaryText);
    }

    [Fact]
    public void ConfirmationDialog_LiveRecalc_ShowsRetainedAndPerFileActions_AndDisablesWhenEmpty()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string root = fx.SystemDriveRoot;
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string outside = fx.EnsureDir(Path.Combine(root, "Scratch", "DlgRecalc"));
        const int size = 1024 * 1024;
        (string alpha, string beta) = fx.CreateDuplicateLargeFiles(
            Path.Combine(cache, "alpha.log"), Path.Combine(outside, "beta.log"), sizeBytes: size);
        string safeCache = fx.CreateFile(Path.Combine(cache, "f_000001"), 4096);
        DateTime oldUtc = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(alpha, oldUtc);
        File.SetLastWriteTimeUtc(beta, oldUtc);
        File.SetLastWriteTimeUtc(safeCache, oldUtc);

        string sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(alpha)));
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        var group = new DuplicateGroup(sha, size, size, [
            new DuplicateFileEntry(alpha, size, oldUtc, false),
            new DuplicateFileEntry(beta, size, oldUtc, false)
        ]);
        var cacheItem = new ScanCandidateItem("cache", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cache, null, size + 4096, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var betaItem = new ScanCandidateItem("beta", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "beta.log", beta, null, size, false, true, true, false, false, "dup", "Manual", DuplicateGroupId: sha);

        var builder = new CleanupPlanBuilder(new PathGuard());
        CleanupPlan basePlan = builder.BuildPlan(env, [cacheItem, betaItem], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: false, duplicateGroups: [group]);
        CleanupPlan emptyPlan = builder.BuildPlan(env, [], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: false, duplicateGroups: [group]);

        Exception? threadEx = null;
        var t = new Thread(() =>
        {
            try
            {
                var model = new ConfirmationDialogModel
                {
                    TargetDriveRoot = root,
                    SelectedCount = 2,
                    EstimatedReclaimBytes = basePlan.ExecutableUniqueBytes,
                    HighRiskItems = [betaItem],
                    ElevationRequiredItems = [],
                    IsProcessElevated = false,
                    IsReadOnlyReview = false,
                    Plan = basePlan,
                    PreviewPolicyPlan = (highRisk, perm) => builder.ApplyConfirmedPolicyToFrozenPlan(
                        basePlan, env, [cacheItem, betaItem], [],
                        perm ? DeletionMode.PermanentDelete : DeletionMode.MoveToRecycleBin,
                        DeletionMode.MoveToRecycleBin, highRisk, perm, [group])
                };

                var dlg = new ConfirmationDialog(model);
                var execText = (TextBlock)dlg.FindName("ExecutableSizeText");
                var immText = (TextBlock)dlg.FindName("ImmediateSizeText");
                var highRiskChk = (CheckBox)dlg.FindName("HighRiskConfirmCheck");
                var permChk = (CheckBox)dlg.FindName("PermanentVerifiedCacheCheck");
                var listBox = (ListBox)dlg.FindName("FileManifestListBox");

                string initialExec = execText.Text;
                var initialLines = ((IEnumerable<string>)listBox.ItemsSource).ToArray();
                Assert.Contains(initialLines, l => l.Contains("保留副本") && l.Contains(alpha));
                Assert.Contains(initialLines, l => l.Contains("待勾选确认") && l.Contains(beta));

                highRiskChk.IsChecked = true;
                Assert.NotEqual(initialExec, execText.Text);
                var afterHighRiskLines = ((IEnumerable<string>)listBox.ItemsSource).ToArray();
                Assert.Contains(afterHighRiskLines, l => l.Contains("移入回收站") && l.Contains(beta));

                string immBefore = immText.Text;
                permChk.IsChecked = true;
                Assert.NotEqual(immBefore, immText.Text);
                var afterPermLines = ((IEnumerable<string>)listBox.ItemsSource).ToArray();
                Assert.Contains(afterPermLines, l => l.Contains("永久删除") && l.Contains(safeCache));
                Assert.Contains(afterPermLines, l => l.Contains("移入回收站") && l.Contains(beta));
                dlg.Close();

                // Empty actionable plan disables confirm button explicitly
                var emptyDlg = new ConfirmationDialog(new ConfirmationDialogModel
                {
                    TargetDriveRoot = root,
                    SelectedCount = 0,
                    EstimatedReclaimBytes = 0,
                    HighRiskItems = [],
                    ElevationRequiredItems = [],
                    IsProcessElevated = false,
                    IsReadOnlyReview = true,
                    Plan = emptyPlan
                });
                var confirmBtn = (Button)emptyDlg.FindName("ConfirmButton");
                Assert.False(confirmBtn.IsEnabled);
                Assert.Equal("无可处理文件", confirmBtn.Content?.ToString());
                emptyDlg.Close();
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join();
        Assert.Null(threadEx);
    }

    private sealed class DictionaryFileMetadataProvider(Dictionary<string, (string Vol, string Idx)> map) : IFileMetadataProvider
    {
        public IEnumerable<string> EnumerateDirectories(string directoryPath) => [];
        public IEnumerable<string> EnumerateFiles(string directoryPath) => [];
        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(path);
            var fi = new FileInfo(ProtectedPathCatalog.ToLongIoPath(norm));
            (string vol, string idx) = map.TryGetValue(norm, out var found) ? found : ("VOL", $"AUTO_{norm.ToUpperInvariant()}");
            return new FileMetadataSnapshot(norm, fi.Exists ? fi.Length : 0, fi.Exists ? fi.Length : 0, fi.Exists,
                fi.Exists ? fi.LastWriteTimeUtc : DateTime.UtcNow, fi.Exists ? fi.LastAccessTimeUtc : DateTime.UtcNow,
                fi.Exists ? fi.Attributes : FileAttributes.Normal, ReparsePointState.Normal,
                vol, idx, LinkCount: 1, false, false, false, isDirectory);
        }
    }
}

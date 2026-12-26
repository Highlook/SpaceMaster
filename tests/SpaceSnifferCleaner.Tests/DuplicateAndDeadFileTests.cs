using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class DuplicateAndDeadFileTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Fact]
    public async Task DuplicateAnalyzer_GroupsExactMatches_RejectsMiddleByteMismatch_AndLeavesManualSelectionUnchecked()
    {
        const long threshold = 256 * 1024;
        string scratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "Dups"));

        (string dup1, string dup2) = _fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "copy1.bin"),
            Path.Combine(scratch, "copy2.bin"),
            sizeBytes: 300 * 1024);

        // Two same-size files with identical 64KB head & tail but different middle bytes (must NOT group after full SHA256)
        byte[] basePayload = new byte[300 * 1024];
        new Random(42).NextBytes(basePayload);
        string diff1 = Path.Combine(scratch, "near1.bin");
        string diff2 = Path.Combine(scratch, "near2.bin");
        File.WriteAllBytes(diff1, basePayload);
        basePayload[150 * 1024] ^= 0xFF;
        File.WriteAllBytes(diff2, basePayload);

        ScanEnvironmentContext env = _fx.CreateEnvironment(
            includeSpaceSniffer: false,
            includeDuplicates: true,
            includeDeadFiles: false,
            includeDism: false,
            duplicateMinBytes: threshold);

        var coordinator = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        ScanReport report = await coordinator.ScanAsync(env);

        Assert.Single(report.DuplicateGroups);
        DuplicateGroup group = report.DuplicateGroups[0];
        Assert.Equal(300 * 1024L, group.FileSizeBytes);
        Assert.Equal(300 * 1024L, group.WastedBytes);
        Assert.Contains(group.Files, f => string.Equals(f.FullPath, dup1, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(group.Files, f => string.Equals(f.FullPath, dup2, StringComparison.OrdinalIgnoreCase));

        // Only 1 duplicate copy is surfaced as a candidate, and MUST default to unselected L2
        var dupCandidates = report.CleanupCandidates.Where(c => c.Category == "DuplicateLargeFile").ToList();
        Assert.Single(dupCandidates);
        Assert.Equal(RiskTier.L2_SystemOrConfirm, dupCandidates[0].Tier);
        Assert.False(dupCandidates[0].IsSelectedByDefault);
        Assert.True(dupCandidates[0].RequiresExplicitSelection);
        Assert.True(dupCandidates[0].IsDeletable);
    }

    [Fact]
    public async Task PersonalDirectoryFiles_AreNeverDeletableInCleanupCandidates()
    {
        string docsDir = Path.Combine(_fx.PrimaryUserProfile, "Documents");
        string downloadsDir = Path.Combine(_fx.PrimaryUserProfile, "Downloads");
        string scratchDir = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "NonPersonal"));

        // Duplicate pair where BOTH copies live in personal folders
        _fx.CreateDuplicateLargeFiles(
            Path.Combine(docsDir, "personal_backup.iso"),
            Path.Combine(downloadsDir, "personal_backup_copy.iso"),
            sizeBytes: 256 * 1024);

        // Stale .tmp inside Downloads vs stale .tmp outside personal folders
        string personalDead = _fx.CreateStaleDeadFile(Path.Combine(downloadsDir, "old_personal.tmp"), ageDays: 220, sizeBytes: 512);
        string nonPersonalDead = _fx.CreateStaleDeadFile(Path.Combine(scratchDir, "old_scratch.tmp"), ageDays: 220, sizeBytes: 512);

        ScanEnvironmentContext env = _fx.CreateEnvironment(
            includeSpaceSniffer: false,
            includeDuplicates: true,
            includeDeadFiles: true,
            includeDism: false,
            duplicateMinBytes: 128 * 1024,
            deadFileMinAgeDays: 180);

        var coordinator = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        ScanReport report = await coordinator.ScanAsync(env);

        // Personal dead file may appear in DeadFileCandidates ONLY with IsDeletable = false, never in CleanupCandidates
        DeadFileCandidate? personalEntry = report.DeadFileCandidates
            .FirstOrDefault(d => string.Equals(d.FullPath, personalDead, StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(personalEntry);
        Assert.False(personalEntry!.IsDeletable);

        DeadFileCandidate? nonPersonalEntry = report.DeadFileCandidates
            .FirstOrDefault(d => string.Equals(d.FullPath, nonPersonalDead, StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(nonPersonalEntry);
        Assert.True(nonPersonalEntry!.IsDeletable);

        Assert.DoesNotContain(report.CleanupCandidates, c =>
            ProtectedPathCatalog.IsPersonalPath(c.TargetPath, env));
        Assert.Contains(report.CleanupCandidates, c =>
            c.Category == "DeadFile" &&
            string.Equals(c.TargetPath, nonPersonalDead, StringComparison.OrdinalIgnoreCase) &&
            !c.IsSelectedByDefault);
    }

    [Fact]
    public async Task Analyzer_HandlesLongPathsLockedFilesAndDeadFileHeuristics()
    {
        string scratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "EdgeCases"));

        // Long paths (>260 chars) for duplicate detection and stale dead file detection
        string longDup1 = _fx.CreateLongPathFile(Path.Combine(scratch, "L1"), "dup_long.bin", targetTotalLength: 295, sizeBytes: 150 * 1024);
        string longDup2 = _fx.CreateLongPathFile(Path.Combine(scratch, "L2"), "dup_long.bin", targetTotalLength: 295, sizeBytes: 150 * 1024);
        byte[] shared = new byte[150 * 1024];
        new Random(7).NextBytes(shared);
        File.WriteAllBytes(ProtectedPathCatalog.ToLongIoPath(longDup1), shared);
        File.WriteAllBytes(ProtectedPathCatalog.ToLongIoPath(longDup2), shared);

        string longDead = _fx.CreateLongPathFile(Path.Combine(scratch, "L3"), "stale_long.dmp", targetTotalLength: 295, sizeBytes: 256);
        DateTime oldUtc = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(ProtectedPathCatalog.ToLongIoPath(longDead), oldUtc);

        // Locked duplicate candidate (must be skipped cleanly without throwing)
        string lockedFile = Path.Combine(scratch, "locked_dup.bin");
        File.WriteAllBytes(lockedFile, shared);
        using FileStream _ = _fx.LockFile(lockedFile);

        // Fresh .tmp file (must NOT be flagged as dead)
        string freshTmp = _fx.CreateFile(Path.Combine(scratch, "fresh.tmp"), 256);

        // Orphaned large .msi (>50 MB) vs small .exe
        string largeOldMsi = _fx.CreateStaleDeadFile(Path.Combine(scratch, "orphan.msi"), ageDays: 200, sizeBytes: 51L * 1024 * 1024);
        string smallOldExe = _fx.CreateStaleDeadFile(Path.Combine(scratch, "tiny.exe"), ageDays: 200, sizeBytes: 1024);

        // boost_interprocess older vs newer than LastBootUpTimeUtc
        string boostDir = Path.Combine(_fx.ProgramDataRoot, "boost_interprocess");
        string staleBoost = _fx.CreateFile(Path.Combine(boostDir, "old_shm.bin"), 128);
        File.SetLastWriteTimeUtc(staleBoost, _fx.LastBootUpTimeUtc.AddHours(-2));
        string activeBoost = _fx.CreateFile(Path.Combine(boostDir, "active_shm.bin"), 128);
        File.SetLastWriteTimeUtc(activeBoost, _fx.LastBootUpTimeUtc.AddMinutes(5));

        ScanEnvironmentContext env = _fx.CreateEnvironment(
            includeSpaceSniffer: false,
            includeDuplicates: true,
            includeDeadFiles: true,
            includeDism: false,
            duplicateMinBytes: 100 * 1024,
            deadFileMinAgeDays: 180);

        var analyzer = new DuplicateAndDeadFileAnalyzer();
        DuplicateAndDeadAnalysisResult result = await analyzer.AnalyzeAsync(env, Array.Empty<InstalledSoftwareEntry>());

        // Long-path duplicates grouped cleanly; locked file skipped with warning
        Assert.Contains(result.DuplicateGroups, g =>
            g.Files.Any(f => string.Equals(f.FullPath, longDup1, StringComparison.OrdinalIgnoreCase)) &&
            g.Files.Any(f => string.Equals(f.FullPath, longDup2, StringComparison.OrdinalIgnoreCase)));
        Assert.Contains(result.Warnings, w => w.Contains("locked", StringComparison.OrdinalIgnoreCase));

        // Dead file heuristics
        Assert.Contains(result.DeadFileCandidates, d => string.Equals(d.FullPath, longDead, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.DeadFileCandidates, d => string.Equals(d.FullPath, largeOldMsi, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(result.DeadFileCandidates, d => string.Equals(d.FullPath, staleBoost, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(result.DeadFileCandidates, d => string.Equals(d.FullPath, freshTmp, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(result.DeadFileCandidates, d => string.Equals(d.FullPath, smallOldExe, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(result.DeadFileCandidates, d => string.Equals(d.FullPath, activeBoost, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void DetectUnknownPlugins_SurfacesUnrecognizedPlugins_WithManualSelectionDefaults()
    {
        string roaming = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Roaming");
        string customPluginDir = Path.Combine(roaming, "SomeVendor", "Plugins");
        string mysteryXplugin = Path.Combine(roaming, "Tencent", "xwechat", "xplugin", "Plugins", "MysteryPlugin");
        string adobeUxp = Path.Combine(roaming, "Adobe", "UXP");

        _fx.CreateFile(Path.Combine(customPluginDir, "plugin.dll"), 4096);
        _fx.CreateFile(Path.Combine(mysteryXplugin, "mod.bin"), 4096);
        _fx.CreateFile(Path.Combine(adobeUxp, "uxp.dat"), 4096);

        // FinderLive & XFilesOfficeReader are covered by versioned rules and must NOT appear as UnknownPlugins
        _fx.CreateFile(Path.Combine(roaming, "Tencent", "xwechat", "xplugin", "Plugins", "FinderLive", "8172", "live.dll"), 1024);

        ScanEnvironmentContext env = _fx.CreateEnvironment();
        var analyzer = new DuplicateAndDeadFileAnalyzer();
        IReadOnlyList<ScanCandidateItem> plugins = analyzer.DetectUnknownPlugins(env, Array.Empty<InstalledSoftwareEntry>());

        Assert.Contains(plugins, p => string.Equals(p.TargetPath, customPluginDir, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(plugins, p => string.Equals(p.TargetPath, mysteryXplugin, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(plugins, p => string.Equals(p.TargetPath, adobeUxp, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(plugins, p => p.TargetPath.Contains("FinderLive", StringComparison.OrdinalIgnoreCase));

        Assert.All(plugins, p =>
        {
            Assert.Equal(RiskTier.L2_SystemOrConfirm, p.Tier);
            Assert.False(p.IsSelectedByDefault);
            Assert.True(p.RequiresExplicitSelection);
            Assert.True(p.IsDeletable);
        });
    }
}

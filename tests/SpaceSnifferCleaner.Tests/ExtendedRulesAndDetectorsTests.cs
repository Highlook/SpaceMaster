using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class ExtendedRulesAndDetectorsTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Fact]
    public void ExtendedRulePacks_AreAllUnselected_RequireConfirmation_AndExportInventory()
    {
        var inventory = CleanupRuleCatalog.ExportRuleInventory();
        Assert.NotEmpty(inventory);
        Assert.Contains(inventory, r => r.DiscoverySource == "ExtendedPackV2");

        foreach (CleanupRule rule in ExtendedRulePacks.GetAdditionalRules())
        {
            Assert.False(rule.IsSelectedByDefault, $"Extended rule '{rule.RuleId}' must default to unselected.");
            Assert.True(rule.RequiresExplicitSelection, $"Extended rule '{rule.RuleId}' must require explicit confirmation.");
            Assert.NotEqual(RiskTier.L3_Forbidden, rule.Tier);
            Assert.DoesNotContain("User Data\\Default\\Login Data", rule.PathTemplate, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("WeChat Files", rule.PathTemplate, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("node_modules", rule.PathTemplate, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(".git", rule.PathTemplate, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public void ExtendedDomainRules_PassPositiveAndRejectProtectedSiblings()
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        var guard = new PathGuard();

        // Adobe Media Cache Files (allowed only with explicit CatalogRule) vs personal Documents
        string adobeCache = _fx.EnsureDir(Path.Combine(_fx.PrimaryUserProfile, "AppData", "Roaming", "Adobe", "Common", "Media Cache Files"));
        Assert.True(CleanupRuleCatalog.TryGetRule("ext-adobe-media-cache-files", out CleanupRule adobeRule));
        Assert.Equal(PathGuardDecision.Allowed, guard.EvaluateTarget(
            new PathGuardRequest(adobeCache, TargetOrigin.CatalogRule, adobeRule), [], env).Decision);

        // Firefox cache2 allowed; Firefox bookmarks/profiles container NOT matched
        string ffCache = _fx.EnsureDir(Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Mozilla", "Firefox", "Profiles", "abc.default", "cache2"));
        Assert.True(CleanupRuleCatalog.TryGetRule("ext-firefox-cache2", out CleanupRule ffRule));
        Assert.Equal(PathGuardDecision.Allowed, guard.EvaluateTarget(
            new PathGuardRequest(ffCache, TargetOrigin.CatalogRule, ffRule), [], env).Decision);

        string ffRoot = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Mozilla", "Firefox", "Profiles", "abc.default");
        Assert.NotEqual(PathGuardDecision.Allowed, guard.EvaluateTarget(
            new PathGuardRequest(ffRoot, TargetOrigin.CatalogRule, ffRule), [], env).Decision);

        // QQNT log rule allowed; Tencent Files MUST stay blocked
        string qqLog = _fx.EnsureDir(Path.Combine(_fx.PrimaryUserProfile, "AppData", "Roaming", "Tencent", "QQ", "log"));
        Assert.True(CleanupRuleCatalog.TryGetRule("ext-qqnt-log", out CleanupRule qqRule));
        Assert.Equal(PathGuardDecision.Allowed, guard.EvaluateTarget(
            new PathGuardRequest(qqLog, TargetOrigin.CatalogRule, qqRule), [], env).Decision);

        string tencentFiles = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Tencent Files", "123456"));
        Assert.Equal(PathGuardDecision.BlockedBlacklist, guard.EvaluateTarget(
            new PathGuardRequest(tencentFiles, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true), [], env).Decision);
    }

    [Fact]
    public void VirtualizationAndAiDetector_FindsVhdxWslAndDeduplicatesHardLinkedModels()
    {
        var entries = new[]
        {
            new IndexedVolumeEntry(@"D:\WSL\Ubuntu\ext4.vhdx", "ext4.vhdx", @"D:\WSL\Ubuntu", false,
                40L * 1024 * 1024 * 1024, 12L * 1024 * 1024 * 1024, true, 1, DateTime.UtcNow, "V:1", 1, true, false, false,
                "WSL 2", "vhdx", "BuiltInInventory", false, null, ["Sparse"]),
            new IndexedVolumeEntry(@"D:\Ollama\models\blobs\sha256-aaa", "sha256-aaa", @"D:\Ollama\models\blobs", false,
                8L * 1024 * 1024 * 1024, 8L * 1024 * 1024 * 1024, true, 1, DateTime.UtcNow, "V:MODEL1", 2, false, false, false,
                "Ollama", "model", "BuiltInInventory", false, null, ["HardLink:2"]),
            new IndexedVolumeEntry(@"D:\Ollama\models\alias\model-alias.gguf", "model-alias.gguf", @"D:\Ollama\models\alias", false,
                8L * 1024 * 1024 * 1024, 8L * 1024 * 1024 * 1024, true, 1, DateTime.UtcNow, "V:MODEL1", 2, false, false, false,
                "Ollama", "model", "BuiltInInventory", false, null, ["HardLink:2"])
        };

        var findings = new VirtualizationAndAiDetector().DetectFromInventory(entries);
        Assert.Equal(2, findings.Count); // Hard-linked AI model counted ONCE!
        Assert.Contains(findings, f => f.AssetKind == "VirtualDisk" && f.OwnerApp == "WSL 2" && f.AllocatedBytes == 12L * 1024 * 1024 * 1024);
        Assert.Contains(findings, f => f.AssetKind == "LocalAiModel" && f.OwnerApp == "Ollama");
    }

    [Fact]
    public void DuplicateDirectoryAnalyzer_DistinguishesExactMatchVsPartialOverlap()
    {
        string dirA = _fx.EnsureDir(Path.Combine(_fx.SecondaryDriveRoot, "DupDirA"));
        string dirB = _fx.EnsureDir(Path.Combine(_fx.SecondaryDriveRoot, "DupDirB"));
        string dirC = _fx.EnsureDir(Path.Combine(_fx.SecondaryDriveRoot, "PartialDirC"));

        string a1 = _fx.CreateFile(Path.Combine(dirA, "one.bin"), 1024);
        string a2 = _fx.CreateFile(Path.Combine(dirA, "two.bin"), 1024);
        string b1 = Path.Combine(dirB, "one.bin");
        string b2 = Path.Combine(dirB, "two.bin");
        string c1 = Path.Combine(dirC, "one.bin");
        File.Copy(a1, b1, overwrite: true);
        File.Copy(a2, b2, overwrite: true);
        File.Copy(a1, c1, overwrite: true);
        _fx.CreateFile(Path.Combine(dirC, "extra.bin"), 1024);

        var groups = new[]
        {
            new DuplicateGroup("H1", 1024, 2048, [new DuplicateFileEntry(a1, 1024, DateTime.UtcNow, false), new DuplicateFileEntry(b1, 1024, DateTime.UtcNow, false), new DuplicateFileEntry(c1, 1024, DateTime.UtcNow, false)]),
            new DuplicateGroup("H2", 1024, 1024, [new DuplicateFileEntry(a2, 1024, DateTime.UtcNow, false), new DuplicateFileEntry(b2, 1024, DateTime.UtcNow, false)])
        };

        var dupDirs = new DuplicateDirectoryAnalyzer().DetectDuplicateDirectories(groups, minSharedFiles: 2, minSharedBytes: 1024);
        Assert.Contains(dupDirs, d => d.IsExactMatch && d.SharedFileCount == 2);
    }

    [Fact]
    public void FindingExplanationBuilder_ProducesFourSentenceTechnicianExplanation()
    {
        var item = new ScanCandidateItem("gpu", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "GPUCache", "AMD DxCache", @"C:\cache", null, 1024, false, true, true, false, false,
            "结构证据", "就绪", OwnerApp: "AMD GPU");

        FindingExplanation ex = FindingExplanationBuilder.Build(item);
        Assert.Equal("AMD GPU", ex.WhoOwnsIt);
        Assert.NotEmpty(ex.WhyFlagged);
        Assert.Contains("卡顿", ex.Impact);
        Assert.NotEmpty(ex.SuggestedAction);
    }
}

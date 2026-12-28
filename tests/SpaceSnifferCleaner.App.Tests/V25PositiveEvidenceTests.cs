using System.IO;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V25PositiveEvidenceTests
{
    private static (ScanCandidateItem Item, CleanupRule Rule) BrowserCacheRule(string cacheDir)
    {
        Assert.True(CleanupRuleCatalog.TryGetRule("browser-chrome-cache", out CleanupRule? rule) && rule != null);
        var item = new ScanCandidateItem(
            "cache-item", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cacheDir, null, 4096,
            true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache", IsRebuildable: true);
        return (item, rule);
    }

    private static (ScanCandidateItem Item, CleanupRule Rule) ExplorerCacheRule(string cacheDir)
    {
        CleanupRule? rule = CleanupRuleCatalog.AllRules.FirstOrDefault(r => r.Category == "ExplorerCache");
        Assert.NotNull(rule);
        var item = new ScanCandidateItem(
            "explorer-item", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "ExplorerCache", "Explorer Thumbnails", cacheDir, null, 4096,
            true, false, true, false, false, "Rule", "Ready", rule!.RuleId, IsRebuildable: true);
        return (item, rule);
    }

    [Theory]
    // Compound document / archive extensions
    [InlineData("contract.docx.tmp", false)]
    [InlineData("预算表.xlsx.tmp", false)]
    [InlineData("archive.zip.cache", false)]
    [InlineData("report.pdf.cache", false)]
    [InlineData("invoice.v2.bin", false)]
    // CJK / non-ASCII generic names
    [InlineData("备份_客户资料.bin", false)]
    [InlineData("客户清单.tmp", false)]
    [InlineData("未保存草稿.dat", false)]
    [InlineData("项目归档.cache", false)]
    // English lock / backup / working copy markers
    [InlineData("~$doc.docx.tmp", false)]
    [InlineData("unsaved_draft.bin", false)]
    [InlineData("conflict_copy.tmp", false)]
    [InlineData("ledger.orig.bin", false)]
    [InlineData("recovery.tmp", false)]
    // Tier A & Tier B positive controls
    [InlineData("f_000001", true)]
    [InlineData("data_0", true)]
    [InlineData("index", true)]
    [InlineData("0123456789abcdef_0", true)]
    [InlineData("cache.bin", true)]
    [InlineData("safe_cache.tmp", true)]
    [InlineData("verified_cache.bin", true)]
    [InlineData("payload.bin", true)]
    [InlineData("boundary.bin", true)]
    [InlineData("p.bin", true)]
    public void BrowserCache_PositiveEvidence_FiltersWorkingCopiesAndKeepsValidCaches(string fileName, bool expected)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string fullPath = Path.Combine(cacheDir, fileName);
        var (item, rule) = BrowserCacheRule(cacheDir);

        (bool isVerified, string evidence) = FileManifestExpander.EvaluateVerifiedRebuildableEvidence(item, rule, fullPath);
        Assert.Equal(expected, isVerified);
        Assert.False(string.IsNullOrWhiteSpace(evidence));
    }

    [Theory]
    [InlineData("thumbcache_256.db", true)]
    [InlineData("iconcache_32.db", true)]
    [InlineData("thumbcache_备份.db", false)]
    [InlineData("thumbcache_backup.db", false)]
    [InlineData("user_notes.db", false)]
    public void ExplorerCache_PositiveEvidence_AllowsOnlyAsciiThumbAndIconCaches(string fileName, bool expected)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Microsoft", "Windows", "Explorer");
        string fullPath = Path.Combine(cacheDir, fileName);
        var (item, rule) = ExplorerCacheRule(cacheDir);

        (bool isVerified, _) = FileManifestExpander.EvaluateVerifiedRebuildableEvidence(item, rule, fullPath);
        Assert.Equal(expected, isVerified);
    }

    [Fact]
    public void CompoundExtension_KnownEngineSuffix_AllowedWhileGenericMultiDotRejected()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        var (item, rule) = BrowserCacheRule(cacheDir);

        Assert.False(FileManifestExpander.EvaluateVerifiedRebuildableEvidence(item, rule, Path.Combine(cacheDir, "foo.bar.tmp")).IsVerified);
        Assert.False(FileManifestExpander.EvaluateVerifiedRebuildableEvidence(item, rule, Path.Combine(cacheDir, "foo.bar.bin")).IsVerified);
        Assert.False(FileManifestExpander.EvaluateVerifiedRebuildableEvidence(item, rule, Path.Combine(cacheDir, "合同.doc.bin")).IsVerified);
    }
}

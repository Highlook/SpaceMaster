using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class RuleCatalogAndVersionTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Fact]
    public void CatalogRules_HaveSafeDefaultsAndNoForbiddenOrResetBaseRules()
    {
        Assert.NotEmpty(CleanupRuleCatalog.AllRules);

        foreach (CleanupRule rule in CleanupRuleCatalog.AllRules)
        {
            Assert.NotEqual(RiskTier.L3_Forbidden, rule.Tier);
            Assert.DoesNotContain("/ResetBase", rule.PathTemplate, StringComparison.OrdinalIgnoreCase);

            if (rule.SpecialHandler is SpecialHandlerKind.RecycleBin or
                SpecialHandlerKind.WindowsOld or
                SpecialHandlerKind.VssShadowStorage or
                SpecialHandlerKind.DismComponentStore ||
                rule.RequiresVersionAssertion)
            {
                Assert.False(rule.IsSelectedByDefault, $"Rule '{rule.RuleId}' must not be selected by default.");
                Assert.True(rule.RequiresExplicitSelection, $"Rule '{rule.RuleId}' must require explicit selection.");
            }
        }
    }

    [Theory]
    [InlineData("1.2.9", "1.2.10", -1)]
    [InlineData("v1.2.9", "V1.2.10", -1)]
    [InlineData("12.1.0.30310", "12.1.0.30321", -1)]
    [InlineData("99", "100", -1)]
    [InlineData("8172", "8116", 1)]
    [InlineData("12.1.0", "12.1", 0)]
    public void NumericVersionComparison_ComparesNumericallyNotLexicographically(string left, string right, int expectedSign)
    {
        int[]? l = CleanupRuleCatalog.ParseNumericVersion(left);
        int[]? r = CleanupRuleCatalog.ParseNumericVersion(right);

        Assert.NotNull(l);
        Assert.NotNull(r);
        Assert.Equal(expectedSign, Math.Sign(CleanupRuleCatalog.CompareNumericVersions(l!, r!)));
    }

    [Theory]
    [InlineData("profiles")]
    [InlineData("node_modules")]
    [InlineData("backup")]
    [InlineData("12.1.abc")]
    [InlineData("")]
    public void ParseNumericVersion_ReturnsNullForNonNumericNames(string text)
    {
        Assert.Null(CleanupRuleCatalog.ParseNumericVersion(text));
    }

    [Fact]
    public void WpsVersionAssertion_FlagsOnlySupersededVersion_AndProtectsNewestAndRegistryActive()
    {
        var registry = new MockRegistryReader()
            .SetStringValue(@"HKCU\Software\Kingsoft\Office\6.0\Common", "Version", "12.1.0.30321");

        var apps = new List<InstalledSoftwareEntry>
        {
            new("WPS Office", "12.1.0.30321", "Kingsoft", @"C:\Apps\WPS", null, null, "HKCU", false)
        };

        ScanEnvironmentContext env = _fx.CreateEnvironment();
        IReadOnlyList<ResolvedCleanupTarget> targets = CleanupRuleCatalog.ResolveApplicableTargets(env, apps, registry);

        var wpsTargets = targets.Where(t => t.Rule.RuleId == CleanupRuleCatalog.OldWpsRuleId).ToList();
        Assert.Single(wpsTargets);
        Assert.EndsWith(@"WPS Office\12.1.0.30310", wpsTargets[0].TargetPath, StringComparison.OrdinalIgnoreCase);

        // PathGuard also enforces version assertion directly
        var guard = new PathGuard(registry);
        Assert.True(CleanupRuleCatalog.TryGetRule(CleanupRuleCatalog.OldWpsRuleId, out CleanupRule wpsRule));

        string oldDir = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Kingsoft", "WPS Office", "12.1.0.30310");
        string newDir = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Kingsoft", "WPS Office", "12.1.0.30321");

        Assert.Equal(PathGuardDecision.Allowed, guard.EvaluateTarget(
            new PathGuardRequest(oldDir, TargetOrigin.CatalogRule, wpsRule), apps, env).Decision);

        Assert.Equal(PathGuardDecision.BlockedVersionAssertionFailed, guard.EvaluateTarget(
            new PathGuardRequest(newDir, TargetOrigin.CatalogRule, wpsRule), apps, env).Decision);
    }

    [Fact]
    public void WpsVersionAssertion_IgnoresReparsePointNewerSibling()
    {
        string wpsRoot = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Kingsoft", "WPS Office");
        string realLatest = Path.Combine(wpsRoot, "12.1.0.30321");
        string fakeTarget = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "FakeNewWps"));
        _fx.CreateJunction(Path.Combine(wpsRoot, "99.0.0.1"), fakeTarget);

        Assert.True(CleanupRuleCatalog.TryGetRule(CleanupRuleCatalog.OldWpsRuleId, out CleanupRule wpsRule));
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        var guard = new PathGuard();

        // 12.1.0.30321 is still the real latest because 99.0.0.1 is a junction
        PathGuardResult result = guard.EvaluateTarget(
            new PathGuardRequest(realLatest, TargetOrigin.CatalogRule, wpsRule),
            Array.Empty<InstalledSoftwareEntry>(),
            env);

        Assert.Equal(PathGuardDecision.BlockedVersionAssertionFailed, result.Decision);
    }

    [Fact]
    public void NumericPluginVersionAssertion_FlagsOlderFinderLiveAndXFiles_NeverNewest()
    {
        // Add a 2-digit version "99" alongside 100 and 120 to verify numeric (non-lexicographic) ordering
        string xfilesRoot = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Roaming", "Tencent", "xwechat", "xplugin", "Plugins", "XFilesOfficeReader");
        _fx.EnsureDir(Path.Combine(xfilesRoot, "99"));

        ScanEnvironmentContext env = _fx.CreateEnvironment();
        IReadOnlyList<ResolvedCleanupTarget> targets = CleanupRuleCatalog.ResolveApplicableTargets(
            env, Array.Empty<InstalledSoftwareEntry>());

        var finderTargets = targets
            .Where(t => t.Rule.RuleId == CleanupRuleCatalog.OldFinderLiveRuleId)
            .Select(t => Path.GetFileName(t.TargetPath))
            .ToList();
        Assert.Equal(["8116"], finderTargets);

        var xfilesTargets = targets
            .Where(t => t.Rule.RuleId == CleanupRuleCatalog.OldXFilesOfficeReaderRuleId)
            .Select(t => Path.GetFileName(t.TargetPath))
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToList();
        Assert.Equal(["100", "99"], xfilesTargets);
    }

    [Fact]
    public void WeChat3AndT2gpAssertions_RespectInstalledSoftwareAndDirectoryPresence()
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        string t2gpDir = _fx.EnsureDir(Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "T2GP Launcher"));

        // Without WeChat 3.x or T2GP in InstalledSoftware -> both flagged
        IReadOnlyList<ResolvedCleanupTarget> initialTargets = CleanupRuleCatalog.ResolveApplicableTargets(
            env, Array.Empty<InstalledSoftwareEntry>());
        Assert.Contains(initialTargets, t => t.Rule.RuleId == CleanupRuleCatalog.OldWeChat3RuleId);
        Assert.Contains(initialTargets, t => t.Rule.RuleId == CleanupRuleCatalog.OldT2gpRuleId &&
                                             string.Equals(t.TargetPath, t2gpDir, StringComparison.OrdinalIgnoreCase));

        // When active WeChat 3.x and T2GP exist in InstalledSoftware -> neither flagged
        var activeApps = new List<InstalledSoftwareEntry>
        {
            new("微信", "3.9.12.17", "Tencent", @"C:\Apps\WeChat", null, null, "HKLM32", false),
            new("T2GP Launcher", "1.4.0", "Tencent", t2gpDir, null, null, "HKCU", false)
        };

        IReadOnlyList<ResolvedCleanupTarget> suppressedTargets = CleanupRuleCatalog.ResolveApplicableTargets(env, activeApps);
        Assert.DoesNotContain(suppressedTargets, t => t.Rule.RuleId == CleanupRuleCatalog.OldWeChat3RuleId);
        Assert.DoesNotContain(suppressedTargets, t => t.Rule.RuleId == CleanupRuleCatalog.OldT2gpRuleId);
    }

    [Fact]
    public void ResolveApplicableTargets_MultiDriveAndBrowserProfilesAndUpdaterFiltering()
    {
        // System drive resolution
        ScanEnvironmentContext envC = _fx.CreateEnvironment(targetDriveRoot: _fx.SystemDriveRoot);
        IReadOnlyList<ResolvedCleanupTarget> targetsC = CleanupRuleCatalog.ResolveApplicableTargets(
            envC, Array.Empty<InstalledSoftwareEntry>());

        Assert.Contains(targetsC, t => t.Rule.RuleId == CleanupRuleCatalog.DismComponentStoreRuleId);
        Assert.Contains(targetsC, t => t.Rule.RuleId == "browser-chrome-cache" &&
                                       t.TargetPath.EndsWith(@"Default\Cache", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(targetsC, t => t.Rule.RuleId == "browser-chrome-cache" &&
                                       t.TargetPath.EndsWith(@"Profile 1\Cache", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(targetsC, t => t.Rule.RuleId == "safe-tier1-updaters" &&
                                       t.TargetPath.EndsWith(@"acmeapp-updater", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(targetsC, t => t.Rule.RuleId == "safe-tier1-updaters" &&
                                             t.TargetPath.EndsWith(@"huorong-updater", StringComparison.OrdinalIgnoreCase));

        // Secondary drive resolution: DISM and C:\ Windows/User rules excluded; DriveD RecycleBin & VSS included
        ScanEnvironmentContext envD = _fx.CreateEnvironment(targetDriveRoot: _fx.SecondaryDriveRoot);
        IReadOnlyList<ResolvedCleanupTarget> targetsD = CleanupRuleCatalog.ResolveApplicableTargets(
            envD, Array.Empty<InstalledSoftwareEntry>());

        Assert.DoesNotContain(targetsD, t => t.Rule.RuleId == CleanupRuleCatalog.DismComponentStoreRuleId);
        Assert.DoesNotContain(targetsD, t => t.Rule.RuleId == CleanupRuleCatalog.WindowsTempRuleId);
        Assert.DoesNotContain(targetsD, t => t.Rule.RuleId == CleanupRuleCatalog.UserTempRuleId);
        Assert.Contains(targetsD, t => t.Rule.RuleId == CleanupRuleCatalog.RecycleBinRuleId &&
                                       t.TargetPath.StartsWith(_fx.SecondaryDriveRoot, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(targetsD, t => t.Rule.RuleId == CleanupRuleCatalog.VssShadowStorageRuleId &&
                                       string.Equals(t.TargetPath, _fx.SecondaryDriveRoot, StringComparison.OrdinalIgnoreCase));
    }
}

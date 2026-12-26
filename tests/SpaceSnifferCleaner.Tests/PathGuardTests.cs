using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class PathGuardTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();
    private readonly PathGuard _guard = new();

    public void Dispose() => _fx.Dispose();

    [Theory]
    [InlineData(@"Windows\Installer")]
    [InlineData(@"Windows\Installer\12345.msi")]
    [InlineData(@"Windows\System32")]
    [InlineData(@"Windows\System32\drivers\etc\hosts")]
    [InlineData(@"Windows\SysWOW64")]
    [InlineData(@"Windows\WinSxS")]
    [InlineData(@"Windows\WinSxS\amd64_test")]
    [InlineData(@"Windows\Boot")]
    [InlineData(@"Program Files")]
    [InlineData(@"Program Files\MyApp")]
    [InlineData(@"Program Files (x86)")]
    [InlineData(@"ProgramData\Package Cache")]
    [InlineData(@"ProgramData\Package Cache\{1234-ABCD}\setup.exe")]
    [InlineData(@"System Volume Information")]
    [InlineData(@"Recovery")]
    [InlineData(@"pagefile.sys")]
    [InlineData(@"hiberfil.sys")]
    [InlineData(@"swapfile.sys")]
    [InlineData(@"bootmgr")]
    [InlineData(@"BCD")]
    [InlineData(@"AMD")]
    [InlineData(@"AMD\Chipset_Software")]
    [InlineData(@"leidian")]
    [InlineData(@"leidian\LDPlayer9")]
    [InlineData(@"ProgramData\Kaspersky Lab\AVP")]
    [InlineData(@"ProgramData\Microsoft\Windows Defender")]
    [InlineData(@"Program Files\Windows Defender")]
    [InlineData(@"ProgramData\Blackmagic Design")]
    [InlineData(@"ProgramData\LGHUB\depots")]
    [InlineData(@"Users\TestUser\Documents")]
    [InlineData(@"Users\TestUser\Desktop")]
    [InlineData(@"Users\TestUser\Downloads")]
    [InlineData(@"Users\TestUser\Pictures")]
    [InlineData(@"Users\TestUser\Videos")]
    [InlineData(@"Users\TestUser\Music")]
    [InlineData(@"Users\TestUser\OneDrive")]
    [InlineData(@"Users\TestUser\Favorites")]
    [InlineData(@"Users\TestUser\Documents\WeChat Files\wxid_123")]
    [InlineData(@"Users\TestUser\Documents\xwechat_files\wxid_123")]
    [InlineData(@"WeChat Files\wxid_root")]
    [InlineData(@"xwechat_files\wxid_root")]
    [InlineData(@"Tencent Files\123456")]
    [InlineData(@"Users\TestUser\AppData\Roaming\Antigravity\Cache")]
    [InlineData(@"Users\TestUser\AppData\Roaming\Antigravity\Code Cache")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\AndroidStudio2024.1\caches")]
    [InlineData(@"Users\TestUser\AppData\Local\JetBrains\IdeaIC2024.2\caches")]
    [InlineData(@"Users\TestUser\AppData\Local\JetBrains\PyCharm2024.1\caches")]
    [InlineData(@"Users\TestUser\AppData\Local\JianyingPro\User Data\Projects")]
    [InlineData(@"Users\TestUser\AppData\Local\JianyingPro\User Data\ComponentStore")]
    [InlineData(@"Users\TestUser\AppData\Local\JianyingPro\User Data\Download")]
    [InlineData(@"Users\TestUser\AppData\Roaming\SodaMusic\offline")]
    [InlineData(@"Users\TestUser\AppData\Roaming\Wmpvp\demo")]
    [InlineData(@"Users\TestUser\AppData\Roaming\5E对战平台\maps")]
    [InlineData(@"Users\TestUser\AppData\Local\Quark\User Data\Default\Extensions")]
    [InlineData(@"Users\TestUser\AppData\Roaming\kingsoft\office6\backup")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Default\Login Data")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Default\Cookies")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Default\History")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Default\Bookmarks")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Default\Extensions")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Default\IndexedDB")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Default\Local Storage")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Default")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Profile 1")]
    public void EvaluateTarget_BlocksProtectedPaths_EvenWhenExplicitlyConfirmed(string relativePath)
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        string fullPath = Path.Combine(_fx.SystemDriveRoot, relativePath);

        PathGuardResult manualResult = _guard.EvaluateTarget(
            new PathGuardRequest(fullPath, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(),
            env);

        Assert.Equal(PathGuardDecision.BlockedBlacklist, manualResult.Decision);

        PathGuardResult catalogResult = _guard.EvaluateTarget(
            new PathGuardRequest(fullPath, TargetOrigin.CatalogRule, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(),
            env);

        Assert.NotEqual(PathGuardDecision.Allowed, catalogResult.Decision);
    }

    [Theory]
    [InlineData(@"Documents")]
    [InlineData(@"Documents\Work\report.docx")]
    [InlineData(@"WeChat Files\wxid_456")]
    [InlineData(@"xwechat_files\wxid_456")]
    public void EvaluateTarget_ProtectsRelocatedPersonalAndChatDirs_OnSecondaryDrive(string relativePath)
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment(targetDriveRoot: _fx.SecondaryDriveRoot);
        string fullPath = Path.Combine(_fx.SecondaryDriveRoot, relativePath);

        PathGuardResult result = _guard.EvaluateTarget(
            new PathGuardRequest(fullPath, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(),
            env);

        Assert.Equal(PathGuardDecision.BlockedBlacklist, result.Decision);
    }

    [Theory]
    [InlineData("")]
    [InlineData(@"Windows")]
    [InlineData(@"ProgramData")]
    [InlineData(@"ProgramData\MySQL")]
    [InlineData(@"Users")]
    [InlineData(@"Users\TestUser")]
    [InlineData(@"Users\TestUser\AppData")]
    [InlineData(@"Users\TestUser\AppData\Local")]
    [InlineData(@"Users\TestUser\AppData\Roaming")]
    [InlineData(@"Users\TestUser\AppData\LocalLow")]
    public void EvaluateTarget_BlocksExactContainerRoots(string relativePath)
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        string fullPath = string.IsNullOrEmpty(relativePath)
            ? _fx.SystemDriveRoot
            : Path.Combine(_fx.SystemDriveRoot, relativePath);

        PathGuardResult manual = _guard.EvaluateTarget(
            new PathGuardRequest(fullPath, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(),
            env);

        Assert.Equal(PathGuardDecision.BlockedBlacklist, manual.Decision);
    }

    [Theory]
    [InlineData(@"Windows\Temp", CleanupRuleCatalog.WindowsTempRuleId)]
    [InlineData(@"ProgramData\MySQL\MySQL Installer for Windows\Product Cache", "admin-mysql-product-cache")]
    [InlineData(@"ProgramData\LGHUB\cache", "admin-lghub-cache")]
    [InlineData(@"Windows\LiveKernelReports", CleanupRuleCatalog.LiveKernelReportsRuleId)]
    [InlineData(@"Users\TestUser\AppData\Local\Microsoft\Windows\Explorer", "doubao-thumbcache")]
    [InlineData(@"Users\TestUser\AppData\Local\Temp", CleanupRuleCatalog.UserTempRuleId)]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Default\Cache", "browser-chrome-cache")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\Profile 1\Code Cache", "browser-chrome-codecache")]
    [InlineData(@"Users\TestUser\AppData\Local\Google\Chrome\User Data\component_crx_cache", "browser-chrome-crx")]
    [InlineData(@"Users\TestUser\AppData\Roaming\kingsoft\office6\cache", "deep-a-wps-office6-cache")]
    [InlineData(@"Users\TestUser\AppData\Roaming\kingsoft\office6\log", "deep-a-wps-office6-log")]
    [InlineData(@"Users\TestUser\AppData\Local\JianyingPro\User Data\Cache", "safe-tier3-jianying-cache")]
    public void EvaluateTarget_AllowsValidCatalogRuleDescendants_UnderProtectedContainers(string relativePath, string ruleId)
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        string fullPath = Path.Combine(_fx.SystemDriveRoot, relativePath);
        Assert.True(CleanupRuleCatalog.TryGetRule(ruleId, out CleanupRule rule));

        PathGuardResult result = _guard.EvaluateTarget(
            new PathGuardRequest(fullPath, TargetOrigin.CatalogRule, rule, ExplicitUserConfirmed: false),
            Array.Empty<InstalledSoftwareEntry>(),
            env);

        Assert.Equal(PathGuardDecision.Allowed, result.Decision);
    }

    [Fact]
    public void EvaluateTarget_ExplicitSubExceptions_AllowedForCatalogRule_BlockedForManualAndProtectedSiblings()
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();

        // 1. pnpm\store\v11\tmp vs pnpm\store & pnpm\store\v11\files
        string pnpmStore = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "pnpm", "store");
        string pnpmFiles = Path.Combine(pnpmStore, "v11", "files");
        string pnpmTmp = Path.Combine(pnpmStore, "v11", "tmp");

        Assert.True(CleanupRuleCatalog.TryGetRule("deep-a-pnpm-store-tmp", out CleanupRule pnpmTmpRule));

        Assert.Equal(PathGuardDecision.BlockedBlacklist, _guard.EvaluateTarget(
            new PathGuardRequest(pnpmStore, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(), env).Decision);

        Assert.Equal(PathGuardDecision.BlockedBlacklist, _guard.EvaluateTarget(
            new PathGuardRequest(pnpmFiles, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(), env).Decision);

        Assert.Equal(PathGuardDecision.BlockedBlacklist, _guard.EvaluateTarget(
            new PathGuardRequest(pnpmTmp, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(), env).Decision);

        Assert.Equal(PathGuardDecision.Allowed, _guard.EvaluateTarget(
            new PathGuardRequest(pnpmTmp, TargetOrigin.CatalogRule, pnpmTmpRule),
            Array.Empty<InstalledSoftwareEntry>(), env).Decision);

        // 2. Doubao sandbox_runtime & pip_runtime
        string sandboxRoot = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Doubao", "User Data", "sandbox_runtime");
        string sandboxDownloads = Path.Combine(sandboxRoot, "downloads");
        string sandboxDotCache = Path.Combine(sandboxRoot, ".cache");
        string sandboxRootfs = Path.Combine(sandboxRoot, "rootfs");
        string pipRoot = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Doubao", "User Data", "pip_runtime");
        string pipCache = Path.Combine(pipRoot, "cache");

        Assert.True(CleanupRuleCatalog.TryGetRule("deep-a-doubao-sandbox-downloads", out CleanupRule dlRule));
        Assert.True(CleanupRuleCatalog.TryGetRule("deep-a-doubao-sandbox-dotcache", out CleanupRule dcRule));
        Assert.True(CleanupRuleCatalog.TryGetRule("deep-b-doubao-pip-cache", out CleanupRule pipRule));

        Assert.Equal(PathGuardDecision.Allowed, _guard.EvaluateTarget(
            new PathGuardRequest(sandboxDownloads, TargetOrigin.CatalogRule, dlRule),
            Array.Empty<InstalledSoftwareEntry>(), env).Decision);
        Assert.Equal(PathGuardDecision.Allowed, _guard.EvaluateTarget(
            new PathGuardRequest(sandboxDotCache, TargetOrigin.CatalogRule, dcRule),
            Array.Empty<InstalledSoftwareEntry>(), env).Decision);
        Assert.Equal(PathGuardDecision.Allowed, _guard.EvaluateTarget(
            new PathGuardRequest(pipCache, TargetOrigin.CatalogRule, pipRule),
            Array.Empty<InstalledSoftwareEntry>(), env).Decision);

        // Sibling & parent & manual blocked
        Assert.Equal(PathGuardDecision.BlockedBlacklist, _guard.EvaluateTarget(
            new PathGuardRequest(sandboxRootfs, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(), env).Decision);
        Assert.Equal(PathGuardDecision.BlockedBlacklist, _guard.EvaluateTarget(
            new PathGuardRequest(sandboxDownloads, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(), env).Decision);
        Assert.Equal(PathGuardDecision.BlockedBlacklist, _guard.EvaluateTarget(
            new PathGuardRequest(pipRoot, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(), env).Decision);
    }

    [Fact]
    public void EvaluateTarget_BlocksInstallLocation_FallbackInstallDir_AndAncestors()
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        string appDir = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Apps", "CustomTool"));
        string appCacheSub = _fx.EnsureDir(Path.Combine(appDir, "data"));
        string appParent = Path.Combine(_fx.SystemDriveRoot, "Apps");

        string fallbackDir = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Tools", "FallbackSuite"));
        string unrelatedScratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "OldDump"));

        var apps = new List<InstalledSoftwareEntry>
        {
            new("CustomTool", "2.0.0", "Acme", appDir, null, null, "HKLM64", IsSecurityOrCoreSystem: false),
            new("FallbackSuite", "1.0.0", "Acme", null, fallbackDir, null, "HKLM32", IsSecurityOrCoreSystem: false)
        };

        Assert.Equal(PathGuardDecision.BlockedInstallLocation, _guard.EvaluateTarget(
            new PathGuardRequest(appDir, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);

        Assert.Equal(PathGuardDecision.BlockedInstallLocation, _guard.EvaluateTarget(
            new PathGuardRequest(appCacheSub, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);

        Assert.Equal(PathGuardDecision.BlockedInstallLocation, _guard.EvaluateTarget(
            new PathGuardRequest(appParent, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);

        Assert.Equal(PathGuardDecision.BlockedInstallLocation, _guard.EvaluateTarget(
            new PathGuardRequest(fallbackDir, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);

        Assert.Equal(PathGuardDecision.Allowed, _guard.EvaluateTarget(
            new PathGuardRequest(unrelatedScratch, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);
    }

    [Fact]
    public void EvaluateTarget_BlocksQuotedInstallLocation_AndQuotedFallbackInstallDir()
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        string quotedAppDir = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "CustomApps", "QuotedApp"));
        string quotedAppCache = _fx.CreateFile(Path.Combine(quotedAppDir, "cache.bin"), 128);

        string singleQuotedAppDir = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "CustomApps", "SingleQuotedApp"));
        string singleQuotedFile = _fx.CreateFile(Path.Combine(singleQuotedAppDir, "data.bin"), 128);

        string quotedFallbackDir = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "CustomApps", "QuotedFallback"));
        string quotedFallbackFile = _fx.CreateFile(Path.Combine(quotedFallbackDir, "state.dat"), 128);

        string quotedSecurityDir = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "CustomApps", "QuotedSecurity"));
        string quotedSecurityFile = _fx.CreateFile(Path.Combine(quotedSecurityDir, "av.dat"), 128);

        var apps = new List<InstalledSoftwareEntry>
        {
            new("QuotedApp", "1.0", "Acme", $"\"{quotedAppDir}\\\"", null, null, "HKLM64", IsSecurityOrCoreSystem: false),
            new("SingleQuotedApp", "1.0", "Acme", $"'{singleQuotedAppDir}'", null, null, "HKLM64", IsSecurityOrCoreSystem: false),
            new("QuotedFallback", "1.0", "Acme", null, $"\"{quotedFallbackDir}\"", null, "HKLM32", IsSecurityOrCoreSystem: false),
            new("QuotedSecurityAV", "1.0", "SecurityVendor", $"\"{quotedSecurityDir}\"", null, null, "HKLM64", IsSecurityOrCoreSystem: true)
        };

        Assert.Equal(PathGuardDecision.BlockedInstallLocation, _guard.EvaluateTarget(
            new PathGuardRequest(quotedAppDir, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);

        Assert.Equal(PathGuardDecision.BlockedInstallLocation, _guard.EvaluateTarget(
            new PathGuardRequest(quotedAppCache, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);

        Assert.Equal(PathGuardDecision.BlockedInstallLocation, _guard.EvaluateTarget(
            new PathGuardRequest(singleQuotedFile, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);

        Assert.Equal(PathGuardDecision.BlockedInstallLocation, _guard.EvaluateTarget(
            new PathGuardRequest(quotedFallbackDir, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);

        Assert.Equal(PathGuardDecision.BlockedInstallLocation, _guard.EvaluateTarget(
            new PathGuardRequest(quotedFallbackFile, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);

        Assert.Equal(PathGuardDecision.BlockedBlacklist, _guard.EvaluateTarget(
            new PathGuardRequest(quotedSecurityFile, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            apps, env).Decision);
    }

    [Theory]
    [InlineData("Microsoft Defender Antivirus", "Microsoft Corporation", null, true)]
    [InlineData("Huorong Internet Security", "Beijing Huorong", null, true)]
    [InlineData("火绒安全软件", "北京火绒", null, true)]
    [InlineData("WireGuard", "WireGuard LLC", null, true)]
    [InlineData("VeraCrypt", "IDRIX", null, true)]
    [InlineData("Macrium Reflect", "Paramount Software", null, true)]
    [InlineData("AnyDesk", "AnyDesk Software", null, true)]
    [InlineData("Microsoft Visual C++ 2015-2022 Redistributable", "Microsoft", null, true)]
    [InlineData("NVIDIA Graphics Driver", "NVIDIA Corporation", null, true)]
    [InlineData("AMD Chipset Software", "Advanced Micro Devices, Inc.", null, true)]
    [InlineData("Microsoft PC Manager", "Microsoft Corporation", null, true)]
    [InlineData("7-Zip 24.08", "Igor Pavlov", @"C:\Program Files\7-Zip", false)]
    [InlineData("Notepad++", "Notepad++ Team", @"C:\Program Files\Notepad++", false)]
    public void IsSecurityOrCoreSoftware_ClassifiesVendorsAndCoreRuntimesCorrectly(
        string displayName,
        string publisher,
        string? installLoc,
        bool expected)
    {
        bool actual = ProtectedPathCatalog.IsSecurityOrCoreSoftware(displayName, publisher, installLoc);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void EvaluateTarget_BlocksWrongDrive_AndGatesDismToSystemDrive()
    {
        ScanEnvironmentContext envC = _fx.CreateEnvironment(targetDriveRoot: _fx.SystemDriveRoot);
        ScanEnvironmentContext envD = _fx.CreateEnvironment(targetDriveRoot: _fx.SecondaryDriveRoot);

        // Path on D:\ evaluated against C:\ environment
        string pathOnD = Path.Combine(_fx.SecondaryDriveRoot, "Scratch", "file.tmp");
        Assert.Equal(PathGuardDecision.BlockedWrongDrive, _guard.EvaluateTarget(
            new PathGuardRequest(pathOnD, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(), envC).Decision);

        // DISM rule allowed on SystemDriveRoot, blocked on SecondaryDriveRoot
        Assert.True(CleanupRuleCatalog.TryGetRule(CleanupRuleCatalog.DismComponentStoreRuleId, out CleanupRule dismRule));
        string winSxs = Path.Combine(_fx.WindowsRoot, "WinSxS");

        Assert.Equal(PathGuardDecision.Allowed, _guard.EvaluateTarget(
            new PathGuardRequest(winSxs, TargetOrigin.CatalogRule, dismRule),
            Array.Empty<InstalledSoftwareEntry>(), envC).Decision);

        Assert.Equal(PathGuardDecision.BlockedWrongDrive, _guard.EvaluateTarget(
            new PathGuardRequest(winSxs, TargetOrigin.CatalogRule, dismRule),
            Array.Empty<InstalledSoftwareEntry>(), envD).Decision);
    }

    [Fact]
    public void EvaluateTarget_BlocksNtfsJunctionDirectAndNestedTargets()
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        string safeTarget = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "JunctionTarget"));
        string tempParent = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Temp");
        string junctionDir = _fx.CreateJunction(Path.Combine(tempParent, "linked_cache"), safeTarget);
        string nestedFile = _fx.CreateFile(Path.Combine(junctionDir, "sub", "item.tmp"), 64);

        Assert.True(_guard.IsReparsePointOrInsideReparsePoint(junctionDir, env.TargetDriveRoot));
        Assert.True(_guard.IsReparsePointOrInsideReparsePoint(nestedFile, env.TargetDriveRoot));
        Assert.False(_guard.IsReparsePointOrInsideReparsePoint(tempParent, env.TargetDriveRoot));

        PathGuardResult directResult = _guard.EvaluateTarget(
            new PathGuardRequest(junctionDir, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(),
            env);
        Assert.Equal(PathGuardDecision.BlockedReparsePoint, directResult.Decision);

        PathGuardResult nestedResult = _guard.EvaluateTarget(
            new PathGuardRequest(nestedFile, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(),
            env);
        Assert.Equal(PathGuardDecision.BlockedReparsePoint, nestedResult.Decision);
    }

    [Fact]
    public void EvaluateTarget_ManualConfirmationAndWhitelistGates()
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        string customScratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "StaleDump"));

        // Manual candidate without confirmation -> BlockedHighRiskManualOnly
        Assert.Equal(PathGuardDecision.BlockedHighRiskManualOnly, _guard.EvaluateTarget(
            new PathGuardRequest(customScratch, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: false),
            Array.Empty<InstalledSoftwareEntry>(),
            env).Decision);

        // Manual candidate with confirmation -> Allowed
        Assert.Equal(PathGuardDecision.Allowed, _guard.EvaluateTarget(
            new PathGuardRequest(customScratch, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(),
            env).Decision);

        // CatalogRule on non-whitelisted path -> BlockedNotWhitelisted
        Assert.Equal(PathGuardDecision.BlockedNotWhitelisted, _guard.EvaluateTarget(
            new PathGuardRequest(customScratch, TargetOrigin.CatalogRule, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(),
            env).Decision);
    }

    [Fact]
    public void EvaluateTarget_SupportsLongPathsOver260Chars()
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        string tempDir = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Temp");
        string deepFile = _fx.CreateLongPathFile(tempDir, "very_deep_cache_file.tmp", targetTotalLength: 310);

        Assert.True(deepFile.Length > 260, $"Expected >260 char path, got {deepFile.Length}");

        string longIoInput = ProtectedPathCatalog.ToLongIoPath(deepFile);
        PathGuardResult result = _guard.EvaluateTarget(
            new PathGuardRequest(longIoInput, TargetOrigin.ManualHeuristicCandidate, null, ExplicitUserConfirmed: true),
            Array.Empty<InstalledSoftwareEntry>(),
            env);

        Assert.Equal(PathGuardDecision.Allowed, result.Decision);
        Assert.Equal(deepFile, result.NormalizedPath);
        Assert.StartsWith(@"\\?\", result.LongIoPath, StringComparison.Ordinal);
        Assert.True(File.Exists(result.LongIoPath));
    }
}

using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class ExternalToolDetectorTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Fact]
    public void Detect_FindsMicrosoftPcManager_ViaHkcuAppxPackage()
    {
        const string hkcuAppx = @"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        const string pkgName = "Microsoft.MicrosoftPCManager_3.23.7.0_x64__8wekyb3d8bbwe";

        var reg = new MockRegistryReader()
            .SetSubKeyNames(hkcuAppx, "SomeOtherPkg_1.0.0.0_x64__abc", pkgName)
            .SetStringValue($@"{hkcuAppx}\{pkgName}", "PackageRootFolder", @"C:\Program Files\WindowsApps\Microsoft.MicrosoftPCManager");

        ScanEnvironmentContext env = _fx.CreateEnvironment();
        var detector = new ExternalToolDetector(
            reg,
            fileExists: _ => false,
            directoryExists: _ => false,
            resolveSpaceSniffer: () => null);

        IReadOnlyList<ExternalToolInfo> tools = detector.Detect(env, Array.Empty<InstalledSoftwareEntry>());
        ExternalToolInfo? pcMgr = tools.FirstOrDefault(t => t.Id == "microsoft-pc-manager");

        Assert.NotNull(pcMgr);
        Assert.True(pcMgr!.IsInstalled);
        Assert.Equal("3.23.7.0", pcMgr.Version);
        Assert.False(pcMgr.SupportsHeadlessCli);
        Assert.Contains("shell:AppsFolder\\Microsoft.MicrosoftPCManager_8wekyb3d8bbwe!App", pcMgr.LaunchUriOrCommand);
    }

    [Fact]
    public void Detect_FindsMicrosoftPcManager_ViaHklmAppxAllUserStoreOrProgramFiles()
    {
        const string hklmAppx = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";
        const string pkgName = "Microsoft.MicrosoftPCManager_3.20.1.0_x64__8wekyb3d8bbwe";

        var reg = new MockRegistryReader().SetSubKeyNames(hklmAppx, pkgName);
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        var detector = new ExternalToolDetector(reg, _ => false, _ => false, () => null);

        ExternalToolInfo pcMgr = detector.Detect(env, Array.Empty<InstalledSoftwareEntry>())
            .Single(t => t.Id == "microsoft-pc-manager");

        Assert.True(pcMgr.IsInstalled);
        Assert.Equal("3.20.1.0", pcMgr.Version);

        // Also test Program Files fallback when registry has nothing
        string pfPcMgr = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Program Files", "Microsoft PC Manager"));
        var emptyReg = new MockRegistryReader();
        var pfDetector = new ExternalToolDetector(
            emptyReg,
            fileExists: _ => false,
            directoryExists: p => string.Equals(p.TrimEnd('\\'), pfPcMgr, StringComparison.OrdinalIgnoreCase),
            resolveSpaceSniffer: () => null);

        ExternalToolInfo pfResult = pfDetector.Detect(env, Array.Empty<InstalledSoftwareEntry>())
            .Single(t => t.Id == "microsoft-pc-manager");

        Assert.True(pfResult.IsInstalled);
        Assert.Equal(pfPcMgr, pfResult.InstallOrExecutablePath);
    }

    [Fact]
    public void Detect_FallsBackCleanlyWhenToolsAbsent_AndDetectsThirdPartyAndBuiltInTools()
    {
        ScanEnvironmentContext env = _fx.CreateEnvironment();
        var emptyReg = new MockRegistryReader();

        // All absent
        var absentDetector = new ExternalToolDetector(emptyReg, _ => false, _ => false, () => null);
        IReadOnlyList<ExternalToolInfo> absentTools = absentDetector.Detect(env, Array.Empty<InstalledSoftwareEntry>());

        Assert.Contains(absentTools, t => t.Id == "microsoft-pc-manager" && !t.IsInstalled);
        Assert.Contains(absentTools, t => t.Id == "spacesniffer" && !t.IsInstalled);
        Assert.Contains(absentTools, t => t.Id == "dismpp" && !t.IsInstalled);

        // Built-in + third-party installed
        string dismExe = Path.Combine(_fx.WindowsRoot, "System32", "dism.exe");
        string cleanmgrExe = Path.Combine(_fx.WindowsRoot, "System32", "cleanmgr.exe");
        string vssExe = Path.Combine(_fx.WindowsRoot, "System32", "vssadmin.exe");
        string wizTreeExe = Path.Combine(_fx.SystemDriveRoot, "Program Files", "WizTree", "WizTree64.exe");

        var installedApps = new List<InstalledSoftwareEntry>
        {
            new("火绒安全软件", "6.0.1", "Huorong", @"C:\Program Files\Huorong\Sysdiag", null, null, "HKLM64", true),
            new("CCleaner", "6.22", "Piriform", @"C:\Program Files\CCleaner", null, null, "HKLM64", false)
        };

        var presentDetector = new ExternalToolDetector(
            emptyReg,
            fileExists: p =>
                string.Equals(p, dismExe, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(p, cleanmgrExe, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(p, vssExe, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(p, wizTreeExe, StringComparison.OrdinalIgnoreCase),
            directoryExists: _ => false,
            resolveSpaceSniffer: () => null);

        IReadOnlyList<ExternalToolInfo> presentTools = presentDetector.Detect(env, installedApps);

        Assert.True(presentTools.Single(t => t.Id == "dism").IsInstalled);
        Assert.True(presentTools.Single(t => t.Id == "cleanmgr").IsInstalled);
        Assert.True(presentTools.Single(t => t.Id == "vssadmin").IsInstalled);
        Assert.True(presentTools.Single(t => t.Id == "wiztree").IsInstalled);
        Assert.True(presentTools.Single(t => t.Id == "huorong").IsInstalled);
        Assert.True(presentTools.Single(t => t.Id == "ccleaner").IsInstalled);
    }

    [Theory]
    [InlineData("\"C:\\Program Files\\MyApp\\\"", @"C:\Program Files\MyApp")]
    [InlineData("  'C:\\Tools\\App'  ", @"C:\Tools\App")]
    [InlineData("", null)]
    public void WindowsRegistryReader_NormalizesQuotedInstallLocation(string raw, string? expected)
    {
        Assert.Equal(expected, WindowsRegistryReader.NormalizeInstallLocation(raw));
    }

    [Theory]
    [InlineData("\"C:\\Apps\\CustomApp\\unins000.exe\" /SILENT", null, @"C:\Apps\CustomApp")]
    [InlineData("C:\\Apps\\Unquoted App\\uninstall.exe /S", null, @"C:\Apps\Unquoted App")]
    [InlineData("MsiExec.exe /X{1234}", "\"C:\\Apps\\ViaIcon\\app.exe\",0", @"C:\Apps\ViaIcon")]
    [InlineData("MsiExec.exe /X{1234}", "C:\\Windows\\System32\\msiexec.exe,0", null)]
    [InlineData("rundll32.exe advpack.dll,LaunchINFSection", null, null)]
    public void WindowsRegistryReader_ExtractsFallbackInstallDir_IgnoringGenericSystemBinaries(
        string? uninstallString,
        string? displayIcon,
        string? expectedDir)
    {
        Assert.Equal(expectedDir, WindowsRegistryReader.ExtractFallbackInstallDir(uninstallString, displayIcon));
    }
}

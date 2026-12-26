using System.Diagnostics;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;

namespace SpaceSnifferCleaner.Core.Analyzers;

public sealed class ExternalToolDetector
{
    private readonly IRegistryReader _registryReader;
    private readonly Func<string, bool> _fileExists;
    private readonly Func<string, bool> _directoryExists;
    private readonly Func<string?> _resolveSpaceSniffer;

    public ExternalToolDetector(
        IRegistryReader? registryReader = null,
        Func<string, bool>? fileExists = null,
        Func<string, bool>? directoryExists = null,
        Func<string?>? resolveSpaceSniffer = null)
    {
        _registryReader = registryReader ?? new WindowsRegistryReader();
        _fileExists = fileExists ?? (p => File.Exists(ProtectedPathCatalog.ToLongIoPath(p)));
        _directoryExists = directoryExists ?? (p => Directory.Exists(ProtectedPathCatalog.ToLongIoPath(p)));
        _resolveSpaceSniffer = resolveSpaceSniffer ?? (() => SpaceSnifferLocator.Resolve());
    }

    public IReadOnlyList<ExternalToolInfo> Detect(
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry>? installedApps = null)
    {
        ArgumentNullException.ThrowIfNull(env);
        IReadOnlyList<InstalledSoftwareEntry> apps = installedApps ?? _registryReader.ReadInstalledSoftware();

        var tools = new List<ExternalToolInfo>
        {
            DetectMicrosoftPcManager(env),
            DetectWindowsBuiltIn(env, "cleanmgr", "Windows 磁盘清理 (cleanmgr.exe)", "cleanmgr.exe"),
            DetectWindowsBuiltIn(env, "dism", "DISM 组件存储管理工具 (dism.exe)", "dism.exe"),
            DetectWindowsBuiltIn(env, "vssadmin", "卷影副本管理工具 (vssadmin.exe)", "vssadmin.exe"),
            DetectSpaceSniffer(),
            DetectThirdPartyTool(
                id: "dismpp",
                name: "Dism++",
                apps: apps,
                nameKeywords: ["Dism++"],
                probePaths:
                [
                    Path.Combine(env.SystemDriveRoot, "Program Files", "Dism++", "Dism++x64.exe"),
                    Path.Combine(env.SystemDriveRoot, "Program Files", "Dism++", "Dism++.exe"),
                    @"D:\图吧工具箱202601\tools\系统工具\Dism++\Dism++x64.exe"
                ],
                note: "第三方系统精简与垃圾清理工具"),
            DetectThirdPartyTool(
                id: "ccleaner",
                name: "CCleaner",
                apps: apps,
                nameKeywords: ["CCleaner"],
                probePaths:
                [
                    Path.Combine(env.SystemDriveRoot, "Program Files", "CCleaner", "CCleaner64.exe"),
                    Path.Combine(env.SystemDriveRoot, "Program Files", "CCleaner", "CCleaner.exe")
                ],
                note: "第三方清理工具（仅检测，不自动调用）"),
            DetectThirdPartyTool(
                id: "wiztree",
                name: "WizTree",
                apps: apps,
                nameKeywords: ["WizTree"],
                probePaths:
                [
                    Path.Combine(env.SystemDriveRoot, "Program Files", "WizTree", "WizTree64.exe"),
                    Path.Combine(env.SystemDriveRoot, "Program Files (x86)", "WizTree", "WizTree.exe")
                ],
                note: "高速磁盘空间分析工具"),
            DetectThirdPartyTool(
                id: "treesize",
                name: "TreeSize",
                apps: apps,
                nameKeywords: ["TreeSize"],
                probePaths:
                [
                    Path.Combine(env.SystemDriveRoot, "Program Files", "JAM Software", "TreeSize Free", "TreeSizeFree.exe"),
                    Path.Combine(env.SystemDriveRoot, "Program Files", "JAM Software", "TreeSize", "TreeSize.exe")
                ],
                note: "磁盘空间树状分析工具"),
            DetectThirdPartyTool(
                id: "huorong",
                name: "火绒安全 (Huorong)",
                apps: apps,
                nameKeywords: ["火绒", "Huorong"],
                probePaths:
                [
                    Path.Combine(env.SystemDriveRoot, "Program Files", "Huorong", "Sysdiag", "bin", "HipsMain.exe"),
                    Path.Combine(env.SystemDriveRoot, "Program Files (x86)", "Huorong", "Sysdiag", "bin", "HipsMain.exe")
                ],
                note: "安全防护软件（仅检测并受保护，绝不清理其目录）"),
            DetectThirdPartyTool(
                id: "360safe",
                name: "360 安全卫士 / 360 杀毒",
                apps: apps,
                nameKeywords: ["360安全卫士", "360杀毒", "360 Total Security"],
                probePaths:
                [
                    Path.Combine(env.SystemDriveRoot, "Program Files (x86)", "360", "360Safe", "360Safe.exe"),
                    Path.Combine(env.SystemDriveRoot, "Program Files", "360", "360Safe", "360Safe.exe")
                ],
                note: "安全防护软件（仅检测并受保护，绝不清理其目录）"),
            DetectThirdPartyTool(
                id: "qqpcmgr",
                name: "腾讯电脑管家 (QQPCMgr)",
                apps: apps,
                nameKeywords: ["腾讯电脑管家", "电脑管家", "QQPCMgr"],
                probePaths:
                [
                    Path.Combine(env.SystemDriveRoot, "Program Files (x86)", "Tencent", "QQPCMgr", "QQPCTray.exe"),
                    Path.Combine(env.SystemDriveRoot, "Program Files", "Tencent", "QQPCMgr", "QQPCTray.exe")
                ],
                note: "安全/系统清理软件（仅检测并受保护）")
        };

        return tools;
    }

    private ExternalToolInfo DetectMicrosoftPcManager(ScanEnvironmentContext env)
    {
        const string hkcuAppxPath = @"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        const string hklmAppxPath = @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";

        string? pkgName = null;
        string? version = null;
        string? installDir = null;

        foreach (string subKey in _registryReader.EnumerateSubKeyNames(hkcuAppxPath))
        {
            if (subKey.StartsWith("Microsoft.MicrosoftPCManager_", StringComparison.OrdinalIgnoreCase))
            {
                pkgName = subKey;
                version = ExtractVersionFromAppxPackageName(subKey);
                installDir = _registryReader.ReadStringValue($@"{hkcuAppxPath}\{subKey}", "PackageRootFolder");
                break;
            }
        }

        if (pkgName == null)
        {
            foreach (string subKey in _registryReader.EnumerateSubKeyNames(hklmAppxPath))
            {
                if (subKey.StartsWith("Microsoft.MicrosoftPCManager_", StringComparison.OrdinalIgnoreCase))
                {
                    pkgName = subKey;
                    version = ExtractVersionFromAppxPackageName(subKey);
                    break;
                }
            }
        }

        string pfDir = Path.Combine(env.SystemDriveRoot, "Program Files", "Microsoft PC Manager");
        string pf86Dir = Path.Combine(env.SystemDriveRoot, "Program Files (x86)", "Microsoft PC Manager");
        if (string.IsNullOrEmpty(installDir))
        {
            if (_directoryExists(pfDir))
            {
                installDir = pfDir;
            }
            else if (_directoryExists(pf86Dir))
            {
                installDir = pf86Dir;
            }
        }

        bool isInstalled = pkgName != null || (!string.IsNullOrEmpty(installDir) && _directoryExists(installDir));
        string? launchCmd = isInstalled
            ? @"explorer.exe shell:AppsFolder\Microsoft.MicrosoftPCManager_8wekyb3d8bbwe!App"
            : null;

        return new ExternalToolInfo(
            Id: "microsoft-pc-manager",
            Name: "微软电脑管家 (Microsoft PC Manager)",
            IsInstalled: isInstalled,
            Version: version,
            InstallOrExecutablePath: installDir ?? pkgName,
            LaunchUriOrCommand: launchCmd,
            SupportsHeadlessCli: false,
            Note: isInstalled
                ? "已安装；无独立无头 CLI，可由技师在界面点击打开配合使用，离线引擎继续独立执行。"
                : "未检测到微软电脑管家；使用内置离线分析与安全清理引擎。");
    }

    private ExternalToolInfo DetectWindowsBuiltIn(
        ScanEnvironmentContext env,
        string id,
        string displayName,
        string exeName)
    {
        string fullPath = Path.Combine(env.WindowsRoot, "System32", exeName);
        bool exists = _fileExists(fullPath);

        return new ExternalToolInfo(
            Id: id,
            Name: displayName,
            IsInstalled: exists,
            Version: null,
            InstallOrExecutablePath: exists ? fullPath : null,
            LaunchUriOrCommand: exists ? fullPath : null,
            SupportsHeadlessCli: id is "dism" or "vssadmin",
            Note: exists ? "Windows 系统内置工具" : "未在 System32 找到");
    }

    private ExternalToolInfo DetectSpaceSniffer()
    {
        string? resolved = _resolveSpaceSniffer();
        bool installed = !string.IsNullOrEmpty(resolved) && _fileExists(resolved);
        string? version = null;

        if (installed && resolved != null)
        {
            try
            {
                version = FileVersionInfo.GetVersionInfo(resolved).FileVersion;
            }
            catch
            {
                // Ignore version probe errors
            }
        }

        return new ExternalToolInfo(
            Id: "spacesniffer",
            Name: "SpaceSniffer",
            IsInstalled: installed,
            Version: version,
            InstallOrExecutablePath: resolved,
            LaunchUriOrCommand: resolved,
            SupportsHeadlessCli: true,
            Note: installed ? "已集成（支持 CLI 自动导出与图形化 Treemap）" : "未找到 SpaceSniffer.exe，将回退至内置 .NET 扫描引擎");
    }

    private ExternalToolInfo DetectThirdPartyTool(
        string id,
        string name,
        IReadOnlyList<InstalledSoftwareEntry> apps,
        string[] nameKeywords,
        string[] probePaths,
        string note)
    {
        InstalledSoftwareEntry? matchedApp = apps.FirstOrDefault(a =>
            nameKeywords.Any(kw => a.DisplayName.Contains(kw, StringComparison.OrdinalIgnoreCase)));

        string? foundPath = null;
        if (matchedApp != null)
        {
            foundPath = WindowsRegistryReader.NormalizeInstallLocation(matchedApp.InstallLocation)
                        ?? WindowsRegistryReader.NormalizeInstallLocation(matchedApp.FallbackInstallDir)
                        ?? (matchedApp.InstallLocation ?? matchedApp.FallbackInstallDir)?.Trim().Trim('"', '\'');
        }

        if (string.IsNullOrEmpty(foundPath))
        {
            foreach (string probe in probePaths)
            {
                if (_fileExists(probe))
                {
                    foundPath = probe;
                    break;
                }
            }
        }

        bool isInstalled = matchedApp != null || !string.IsNullOrEmpty(foundPath);
        return new ExternalToolInfo(
            Id: id,
            Name: name,
            IsInstalled: isInstalled,
            Version: matchedApp?.DisplayVersion,
            InstallOrExecutablePath: foundPath,
            LaunchUriOrCommand: foundPath,
            SupportsHeadlessCli: false,
            Note: isInstalled ? note : $"未安装（{note}）");
    }

    private static string? ExtractVersionFromAppxPackageName(string packageFullName)
    {
        // Format: Microsoft.MicrosoftPCManager_3.23.7.0_x64__8wekyb3d8bbwe
        string[] parts = packageFullName.Split('_', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 ? parts[1] : null;
    }
}

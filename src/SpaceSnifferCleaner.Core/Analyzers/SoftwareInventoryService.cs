using Microsoft.Win32;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Analyzers;

public sealed class WindowsRegistryReader : IRegistryReader
{
    private const string UninstallSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string Wow64UninstallSubKey = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    private static readonly HashSet<string> GenericSystemExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "msiexec.exe",
        "rundll32.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "regsvr32.exe",
        "explorer.exe",
        "control.exe",
        "wscript.exe",
        "cscript.exe",
        "svchost.exe",
        "setup.exe",
        "uninst.exe"
    };

    public IReadOnlyList<InstalledSoftwareEntry> ReadInstalledSoftware()
    {
        var results = new List<InstalledSoftwareEntry>();
        var dedupKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        ReadUninstallHive(RegistryHive.LocalMachine, RegistryView.Registry64, UninstallSubKey, "HKLM64", results, dedupKeys);
        ReadUninstallHive(RegistryHive.LocalMachine, RegistryView.Registry32, UninstallSubKey, "HKLM32", results, dedupKeys);
        ReadUninstallHive(RegistryHive.LocalMachine, RegistryView.Registry64, Wow64UninstallSubKey, "HKLM64-WOW6432", results, dedupKeys);
        ReadUninstallHive(RegistryHive.CurrentUser, RegistryView.Registry64, UninstallSubKey, "HKCU64", results, dedupKeys);
        ReadUninstallHive(RegistryHive.CurrentUser, RegistryView.Registry32, UninstallSubKey, "HKCU32", results, dedupKeys);

        return results;
    }

    public string? ReadStringValue(string hiveAndSubKey, string valueName)
    {
        if (!TryParseHiveAndSubKey(hiveAndSubKey, out RegistryHive hive, out string subKey))
        {
            return null;
        }

        foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view);
                using RegistryKey? key = baseKey.OpenSubKey(subKey, writable: false);
                if (key == null)
                {
                    continue;
                }

                object? val = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames) ?? key.GetValue(valueName);
                if (val is string s && !string.IsNullOrWhiteSpace(s))
                {
                    return s;
                }
            }
            catch
            {
                // Ignore inaccessible registry keys
            }
        }

        return null;
    }

    public IReadOnlyList<string> EnumerateSubKeyNames(string hiveAndSubKey)
    {
        if (!TryParseHiveAndSubKey(hiveAndSubKey, out RegistryHive hive, out string subKey))
        {
            return [];
        }

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view);
                using RegistryKey? key = baseKey.OpenSubKey(subKey, writable: false);
                if (key == null)
                {
                    continue;
                }

                foreach (string name in key.GetSubKeyNames())
                {
                    names.Add(name);
                }
            }
            catch
            {
                // Ignore inaccessible registry keys
            }
        }

        return names.OrderBy(n => n, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static void ReadUninstallHive(
        RegistryHive hive,
        RegistryView view,
        string subKeyPath,
        string sourceLabel,
        List<InstalledSoftwareEntry> results,
        HashSet<string> dedupKeys)
    {
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view);
            using RegistryKey? uninstallKey = baseKey.OpenSubKey(subKeyPath, writable: false);
            if (uninstallKey == null)
            {
                return;
            }

            foreach (string appKeyName in uninstallKey.GetSubKeyNames())
            {
                try
                {
                    using RegistryKey? appKey = uninstallKey.OpenSubKey(appKeyName, writable: false);
                    if (appKey == null)
                    {
                        continue;
                    }

                    string? displayName = (appKey.GetValue("DisplayName") as string)?.Trim();
                    if (string.IsNullOrWhiteSpace(displayName))
                    {
                        continue;
                    }

                    int systemComponent = 0;
                    object? sysCompObj = appKey.GetValue("SystemComponent");
                    if (sysCompObj is int i)
                    {
                        systemComponent = i;
                    }

                    string? releaseType = appKey.GetValue("ReleaseType") as string;
                    if (systemComponent == 1 && !string.IsNullOrWhiteSpace(releaseType))
                    {
                        // Skip pure hidden Windows hotfix sub-entries without meaningful install locations
                        string? rawLocCheck = appKey.GetValue("InstallLocation") as string;
                        if (string.IsNullOrWhiteSpace(rawLocCheck))
                        {
                            continue;
                        }
                    }

                    string displayVersion = (appKey.GetValue("DisplayVersion") as string)?.Trim() ?? string.Empty;
                    string publisher = (appKey.GetValue("Publisher") as string)?.Trim() ?? string.Empty;
                    string? rawInstallLocation = appKey.GetValue("InstallLocation") as string;
                    string? uninstallString = (appKey.GetValue("UninstallString") as string)?.Trim();
                    string? displayIcon = (appKey.GetValue("DisplayIcon") as string)?.Trim();

                    string? installLocation = NormalizeInstallLocation(rawInstallLocation);
                    string? fallbackInstallDir = string.IsNullOrWhiteSpace(installLocation)
                        ? ExtractFallbackInstallDir(uninstallString, displayIcon)
                        : null;

                    string dedupKey = $"{displayName}|{displayVersion}|{installLocation ?? fallbackInstallDir ?? appKeyName}";
                    if (!dedupKeys.Add(dedupKey))
                    {
                        continue;
                    }

                    bool isSecurityOrCore = ProtectedPathCatalog.IsSecurityOrCoreSoftware(
                        displayName,
                        publisher,
                        installLocation ?? fallbackInstallDir);

                    results.Add(new InstalledSoftwareEntry(
                        DisplayName: displayName,
                        DisplayVersion: displayVersion,
                        Publisher: publisher,
                        InstallLocation: installLocation,
                        FallbackInstallDir: fallbackInstallDir,
                        UninstallString: uninstallString,
                        RegistrySource: $"{sourceLabel}\\{appKeyName}",
                        IsSecurityOrCoreSystem: isSecurityOrCore));
                }
                catch
                {
                    // Skip single inaccessible subkey
                }
            }
        }
        catch
        {
            // Skip inaccessible registry hive/view
        }
    }

    public static string? NormalizeInstallLocation(string? rawInstallLocation)
    {
        if (string.IsNullOrWhiteSpace(rawInstallLocation))
        {
            return null;
        }

        string cleaned = Environment.ExpandEnvironmentVariables(rawInstallLocation.Trim());
        cleaned = cleaned.Trim().Trim('"', '\'').Trim();
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            return null;
        }

        string canonical = ProtectedPathCatalog.CanonicalizePath(cleaned);
        return string.IsNullOrEmpty(canonical) ? null : canonical;
    }

    public static string? ExtractFallbackInstallDir(string? uninstallString, string? displayIcon)
    {
        string? fromUninstall = ExtractInstallDirFromCommandOrIcon(uninstallString, isDisplayIcon: false);
        if (!string.IsNullOrEmpty(fromUninstall))
        {
            return fromUninstall;
        }

        return ExtractInstallDirFromCommandOrIcon(displayIcon, isDisplayIcon: true);
    }

    private static string? ExtractInstallDirFromCommandOrIcon(string? rawValue, bool isDisplayIcon)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            return null;
        }

        string value = Environment.ExpandEnvironmentVariables(rawValue.Trim());
        if (value.Contains('%'))
        {
            return null;
        }

        string? exePath = null;
        if (value.StartsWith('"'))
        {
            int endQuote = value.IndexOf('"', 1);
            if (endQuote > 1)
            {
                exePath = value.Substring(1, endQuote - 1);
            }
        }
        else if (isDisplayIcon)
        {
            int commaIdx = value.LastIndexOf(',');
            string withoutIconIndex = commaIdx > 0 && int.TryParse(value.Substring(commaIdx + 1).Trim(), out _)
                ? value.Substring(0, commaIdx)
                : value;
            exePath = withoutIconIndex.Trim();
        }
        else
        {
            // Unquoted UninstallString: check for .exe / .bat / .cmd / .msi boundary
            int exeIdx = IndexOfExecutableExtension(value);
            if (exeIdx > 0)
            {
                exePath = value.Substring(0, exeIdx);
            }
            else
            {
                int spaceIdx = value.IndexOf(' ');
                exePath = spaceIdx > 0 ? value.Substring(0, spaceIdx) : value;
            }
        }

        if (string.IsNullOrWhiteSpace(exePath))
        {
            return null;
        }

        exePath = exePath.Trim().Trim('"', '\'');
        if (isDisplayIcon)
        {
            int commaIdx = exePath.LastIndexOf(',');
            if (commaIdx > 0 && int.TryParse(exePath.Substring(commaIdx + 1).Trim(), out _))
            {
                exePath = exePath.Substring(0, commaIdx).Trim();
            }
        }

        if (!Path.IsPathRooted(exePath))
        {
            return null;
        }

        string fileName = Path.GetFileName(exePath);
        if (GenericSystemExecutables.Contains(fileName))
        {
            return null;
        }

        string? dir = Path.GetDirectoryName(exePath);
        string canonicalDir = ProtectedPathCatalog.CanonicalizePath(dir);
        if (string.IsNullOrEmpty(canonicalDir) || canonicalDir.Length <= 3)
        {
            return null;
        }

        if (IsGenericSystemOrRootContainer(canonicalDir))
        {
            return null;
        }

        return canonicalDir;
    }

    private static int IndexOfExecutableExtension(string text)
    {
        foreach (string ext in new[] { ".exe", ".msi", ".cmd", ".bat" })
        {
            int idx = text.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
            if (idx > 0)
            {
                int end = idx + ext.Length;
                if (end == text.Length || char.IsWhiteSpace(text[end]) || text[end] == '"')
                {
                    return end;
                }
            }
        }

        return -1;
    }

    private static bool IsGenericSystemOrRootContainer(string canonicalDir)
    {
        string drive = ProtectedPathCatalog.GetDriveRoot(canonicalDir);
        if (string.IsNullOrEmpty(drive))
        {
            return true;
        }

        string winDir = ProtectedPathCatalog.CanonicalizePath(Path.Combine(drive, "Windows"));
        string progFiles = ProtectedPathCatalog.CanonicalizePath(Path.Combine(drive, "Program Files"));
        string progFiles86 = ProtectedPathCatalog.CanonicalizePath(Path.Combine(drive, "Program Files (x86)"));
        string progData = ProtectedPathCatalog.CanonicalizePath(Path.Combine(drive, "ProgramData"));

        return ProtectedPathCatalog.IsEqualOrDescendant(canonicalDir, winDir) ||
               string.Equals(canonicalDir, progFiles, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(canonicalDir, progFiles86, StringComparison.OrdinalIgnoreCase) ||
               string.Equals(canonicalDir, progData, StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryParseHiveAndSubKey(string hiveAndSubKey, out RegistryHive hive, out string subKey)
    {
        hive = RegistryHive.LocalMachine;
        subKey = string.Empty;

        if (string.IsNullOrWhiteSpace(hiveAndSubKey))
        {
            return false;
        }

        string trimmed = hiveAndSubKey.Trim();
        int sep = trimmed.IndexOf('\\');
        if (sep <= 0 || sep >= trimmed.Length - 1)
        {
            return false;
        }

        string hiveName = trimmed.Substring(0, sep);
        subKey = trimmed.Substring(sep + 1);

        if (hiveName.Equals("HKLM", StringComparison.OrdinalIgnoreCase) ||
            hiveName.Equals("HKEY_LOCAL_MACHINE", StringComparison.OrdinalIgnoreCase))
        {
            hive = RegistryHive.LocalMachine;
            return true;
        }

        if (hiveName.Equals("HKCU", StringComparison.OrdinalIgnoreCase) ||
            hiveName.Equals("HKEY_CURRENT_USER", StringComparison.OrdinalIgnoreCase))
        {
            hive = RegistryHive.CurrentUser;
            return true;
        }

        if (hiveName.Equals("HKCR", StringComparison.OrdinalIgnoreCase) ||
            hiveName.Equals("HKEY_CLASSES_ROOT", StringComparison.OrdinalIgnoreCase))
        {
            hive = RegistryHive.ClassesRoot;
            return true;
        }

        return false;
    }
}

public sealed class SoftwareInventoryService
{
    private readonly IRegistryReader _registryReader;

    public SoftwareInventoryService(IRegistryReader? registryReader = null)
    {
        _registryReader = registryReader ?? new WindowsRegistryReader();
    }

    public IRegistryReader RegistryReader => _registryReader;

    public IReadOnlyList<InstalledSoftwareEntry> GetInstalledSoftware()
    {
        return _registryReader.ReadInstalledSoftware();
    }

    public IReadOnlyList<string> GetProtectedInstallDirectories(
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        ScanEnvironmentContext env)
    {
        var dirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (InstalledSoftwareEntry app in installedApps)
        {
            foreach (string? raw in new[] { app.InstallLocation, app.FallbackInstallDir })
            {
                string? canonical = WindowsRegistryReader.NormalizeInstallLocation(raw);
                if (string.IsNullOrEmpty(canonical) || ProtectedPathCatalog.IsOverlyBroadContainer(canonical, env))
                {
                    continue;
                }

                dirs.Add(canonical);
            }
        }

        return dirs.OrderBy(d => d, StringComparer.OrdinalIgnoreCase).ToArray();
    }
}

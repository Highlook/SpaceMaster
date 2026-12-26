using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;

namespace SpaceSnifferCleaner.Core.Execution;

public static class ElevationHelper
{
    public static bool IsProcessElevated()
    {
        try
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool RestartElevated(
        string? targetDrive = null,
        string? executablePath = null,
        string? extraArguments = null)
    {
        string? exe = executablePath;
        if (string.IsNullOrWhiteSpace(exe))
        {
            exe = Environment.ProcessPath;
        }

        if (string.IsNullOrWhiteSpace(exe) || !File.Exists(exe))
        {
            return false;
        }

        var args = new List<string>();
        if (!string.IsNullOrWhiteSpace(targetDrive))
        {
            string driveArg = targetDrive.Trim();
            if (driveArg.Length >= 1 && char.IsLetter(driveArg[0]))
            {
                args.Add($"--drive {char.ToUpperInvariant(driveArg[0])}");
            }
        }

        if (!string.IsNullOrWhiteSpace(extraArguments))
        {
            args.Add(extraArguments.Trim());
        }

        var psi = new ProcessStartInfo
        {
            FileName = exe,
            Arguments = string.Join(" ", args),
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = Path.GetDirectoryName(exe) ?? AppContext.BaseDirectory
        };

        try
        {
            using var proc = Process.Start(psi);
            return proc != null;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // User cancelled UAC prompt
            return false;
        }
        catch
        {
            return false;
        }
    }
}

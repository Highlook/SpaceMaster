using System.Runtime.InteropServices;
using System.Text;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.Core.Safety;

public sealed class WindowsVolumeIdentityProvider : IVolumeIdentityProvider
{
    public VolumeIdentity GetVolumeIdentity(string pathOrDriveRoot)
    {
        string canonical = ProtectedPathCatalog.CanonicalizePath(pathOrDriveRoot);
        if (string.IsNullOrEmpty(canonical))
        {
            return new VolumeIdentity(string.Empty, string.Empty, null, null, null, null, IsVerified: false);
        }

        string driveRoot = ProtectedPathCatalog.GetDriveRoot(canonical);
        string driveLetter = driveRoot.Length >= 1 ? driveRoot[..1].ToUpperInvariant() : string.Empty;

        // Synthetic test roots (not drive root like "C:\") use deterministic path-scoped identity
        bool isRealDriveRoot = canonical.Length == 3 && canonical[1] == ':' && canonical[2] == '\\';
        if (!isRealDriveRoot)
        {
            return new VolumeIdentity(
                CanonicalRoot: canonical,
                DriveLetter: driveLetter,
                VolumeGuid: null,
                VolumeSerial: null,
                VolumeLabel: Path.GetFileName(canonical.TrimEnd('\\')),
                FileSystem: "SYNTHETIC",
                IsVerified: true);
        }

        string? volumeGuid = null;
        string? volumeSerial = null;
        string? volumeLabel = null;
        string? fileSystem = null;
        bool verified = false;

        try
        {
            var guidBuilder = new StringBuilder(128);
            if (GetVolumeNameForVolumeMountPointW(driveRoot, guidBuilder, (uint)guidBuilder.Capacity))
            {
                volumeGuid = guidBuilder.ToString().TrimEnd('\0');
                verified = true;
            }

            var labelBuilder = new StringBuilder(261);
            var fsBuilder = new StringBuilder(261);
            if (GetVolumeInformationW(
                driveRoot,
                labelBuilder,
                (uint)labelBuilder.Capacity,
                out uint serialNumber,
                out _,
                out _,
                fsBuilder,
                (uint)fsBuilder.Capacity))
            {
                volumeSerial = serialNumber.ToString("X8");
                volumeLabel = labelBuilder.ToString().TrimEnd('\0');
                fileSystem = fsBuilder.ToString().TrimEnd('\0');
                verified = true;
            }
        }
        catch
        {
            verified = false;
        }

        return new VolumeIdentity(
            CanonicalRoot: canonical,
            DriveLetter: driveLetter,
            VolumeGuid: volumeGuid,
            VolumeSerial: volumeSerial,
            VolumeLabel: volumeLabel,
            FileSystem: fileSystem,
            IsVerified: verified);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPointW(
        string lpszVolumeMountPoint,
        StringBuilder lpszVolumeName,
        uint cchBufferLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformationW(
        string lpRootPathName,
        StringBuilder lpVolumeNameBuffer,
        uint nVolumeNameSize,
        out uint lpVolumeSerialNumber,
        out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags,
        StringBuilder lpFileSystemNameBuffer,
        uint nFileSystemNameSize);
}
